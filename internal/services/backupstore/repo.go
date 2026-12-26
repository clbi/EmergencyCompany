package backupstore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// repository is the server side of restic's REST protocol for one repository,
// additions only (ADR 0047):
// https://restic.readthedocs.io/en/latest/100_references.html#rest-backend
//
// A file is named after the SHA-256 of its contents, and what does not match
// its name is refused. The files are where restic itself puts them, so restic
// can also use the directory without the server.
type repository struct {
	dir string
	log *slog.Logger
	// add is held when a file gets its name, so that two that are sent at the
	// same time cannot replace each other.
	add sync.Mutex
}

const (
	// listType is version 2 of the protocol's list: names with sizes.
	listType = "application/vnd.x.restic.rest.v2"
	// maxConfig is far more than the repository's config file needs (a few hundred bytes).
	maxConfig = 64 << 10
	// uploadDir is where a file is until all of it has arrived. restic does
	// not look there.
	uploadDir = "tmp"
	// staleUpload is when an upload that never finished can be removed.
	staleUpload = 24 * time.Hour
)

var (
	fileTypes  = []string{"data", "index", "keys", "locks", "snapshots"}
	filePath   = regexp.MustCompile(`^(data|index|keys|locks|snapshots)/([0-9a-f]{64})?$`)
	fileID     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errContent = errors.New("the contents do not match the name")
)

func (p *repository) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/"+RepoName+"/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if path == "" {
		if r.Method != http.MethodPost {
			notAllowed(w, "POST")
		} else if r.URL.Query().Get("create") != "true" {
			http.Error(w, "create=true is missing", http.StatusBadRequest)
		} else if err := p.create(); err != nil {
			p.fail(w, r, err)
		}
		return
	}
	if path == "config" {
		p.serveFile(w, r, "config", "")
		return
	}
	m := filePath.FindStringSubmatch(path)
	switch {
	case m == nil:
		http.NotFound(w, r)
	case m[2] == "":
		if r.Method != http.MethodGet {
			notAllowed(w, "GET")
			return
		}
		p.list(w, r, m[1])
	default:
		p.serveFile(w, r, m[1], m[2])
	}
}

// file is where a file in the repository is. The id is empty for config.
func (p *repository) file(kind, id string) string {
	if kind == "data" {
		return filepath.Join(p.dir, kind, id[:2], id)
	}
	return filepath.Join(p.dir, kind, id)
}

func (p *repository) serveFile(w http.ResponseWriter, r *http.Request, kind, id string) {
	name := p.file(kind, id)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		f, err := os.Open(name)
		if err != nil {
			p.fail(w, r, err)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", time.Time{}, f)
	case http.MethodPost:
		if kind == "config" {
			r.Body = http.MaxBytesReader(w, r.Body, maxConfig)
		}
		if err := p.save(name, id, r.Body); err != nil {
			p.fail(w, r, err)
		}
	case http.MethodDelete:
		// restic removes its own locks after each run. Nothing else is
		// ever deleted from here.
		if kind != "locks" {
			http.Error(w, "the backup store only takes additions", http.StatusForbidden)
			return
		}
		// A request that is sent again finds the lock gone already.
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			p.fail(w, r, err)
		}
	default:
		notAllowed(w, "GET, HEAD, POST, DELETE")
	}
}

// create makes the directories. Those that are there already are left alone.
func (p *repository) create() error {
	for _, t := range fileTypes {
		if err := os.MkdirAll(filepath.Join(p.dir, t), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// save writes a file that is not there already. It gets its name when all of
// it is on the disk, so a disk that is pulled out or a connection that breaks
// never leaves half a file.
func (p *repository) save(name, id string, body io.Reader) error {
	if _, err := os.Lstat(name); err == nil {
		return fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// The repository's own directory is not created here: without it there is no
	// repository.
	tmp := filepath.Join(p.dir, uploadDir)
	if err := os.Mkdir(tmp, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	f, err := os.CreateTemp(tmp, "upload-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), body)
	if err == nil && id != "" && hex.EncodeToString(h.Sum(nil)) != id {
		err = errContent
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}

	p.add.Lock()
	defer p.add.Unlock()
	if _, err := os.Lstat(name); err == nil {
		return fs.ErrExist
	}
	dir := filepath.Dir(name)
	if err := os.Mkdir(dir, 0o700); err == nil {
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Rename(f.Name(), name); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir makes sure that new names in the directory are on the disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// list answers with the names and sizes of all files of one type.
func (p *repository) list(w http.ResponseWriter, r *http.Request, kind string) {
	type file struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	files := []file{}
	root := filepath.Join(p.dir, kind)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() || !fileID.MatchString(d.Name()) || path != p.file(kind, d.Name()) {
			return nil
		}
		fi, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil // a lock that was removed just now
		}
		if err != nil {
			return err
		}
		files = append(files, file{d.Name(), fi.Size()})
		return nil
	})
	if err != nil {
		p.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", listType)
	_ = json.NewEncoder(w).Encode(files)
}

// removeStale removes what is left of uploads that never finished, for
// example because the backup host lost its power.
func (p *repository) removeStale(now time.Time) {
	tmp := filepath.Join(p.dir, uploadDir)
	entries, _ := os.ReadDir(tmp)
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > staleUpload {
			_ = os.Remove(filepath.Join(tmp, e.Name()))
		}
	}
}

func notAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// fail answers with the status that fits the error. Errors that are the disk's
// are logged; restic only shows the status.
func (p *repository) fail(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		code = http.StatusNotFound
	case errors.Is(err, fs.ErrExist):
		code = http.StatusForbidden
	case errors.Is(err, errContent), errors.Is(err, io.ErrUnexpectedEOF):
		code = http.StatusBadRequest
	case errors.As(err, &tooLarge):
		code = http.StatusRequestEntityTooLarge
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		code = http.StatusInsufficientStorage
	}
	if code >= 500 && r.Context().Err() == nil {
		p.log.Error("the backup disk could not be used", "method", r.Method, "path", r.URL.Path, "error", err)
	}
	http.Error(w, http.StatusText(code), code)
}
