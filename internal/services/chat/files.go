package chat

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/weblogin"
	"golang.org/x/text/unicode/norm"
)

const (
	// maxFile is the largest file.
	maxFile = 100 << 20
	// maxImage is the largest picture that is shown in the chat. Larger ones
	// are files to download.
	maxImage = 25 << 20
	// maxFiles is how many files a message can have, and maxUnsent how many
	// someone can have uploaded without sending them.
	maxFiles  = 10
	maxUnsent = 50
	// minFree is what must be left on the disk after an upload, since the
	// messages, and other services, need room too.
	minFree = 1 << 30
	// unsentFor is how long a file that is not sent is kept.
	unsentFor = 24 * time.Hour
	// sweepEvery is how often files that nobody can see any more are removed.
	sweepEvery = time.Hour
	// maxUpload is how long an upload may take.
	maxUpload   = 2 * time.Hour
	maxFileName = 150
)

// images are the kinds of pictures that are shown. Everything else is
// downloaded. SVG is not here, since it can contain scripts.
var images = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}

// File is a file in a message.
type File struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
	// Image says whether it is a picture that can be shown. Width and Height
	// are then its size, if the sender's browser could tell.
	Image  bool `json:"image,omitempty"`
	Width  int  `json:"width,omitempty"`
	Height int  `json:"height,omitempty"`

	image string // the content type of a picture
}

const fileColumns = "SELECT id, name, size, image, width, height, coalesce(message, 0) FROM files "

func scanFile(row interface{ Scan(...any) error }) (f File, message int64, err error) {
	err = row.Scan(&f.ID, &f.Name, &f.Size, &f.image, &f.Width, &f.Height, &message)
	f.Image = f.image != ""
	return f, message, err
}

// withFiles fills in the files of the messages, and of the ones they answer.
func withFiles(q querier, ms []Message) error {
	ids := []int64{}
	for _, m := range ms {
		ids = append(ids, m.ID)
		if m.ReplyTo != nil {
			ids = append(ids, m.ReplyTo.ID)
		}
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	type row struct {
		f       File
		message int64
	}
	rows, err := q.Query(fileColumns+"WHERE message IN (SELECT value FROM json_each(?)) ORDER BY message, position", string(list))
	found, err := collect(rows, err, func(r *sql.Rows) (v row, err error) {
		v.f, v.message, err = scanFile(r)
		return v, err
	})
	if err != nil {
		return err
	}
	of := map[int64][]File{}
	for _, v := range found {
		of[v.message] = append(of[v.message], v.f)
	}
	for i := range ms {
		ms[i].Files = of[ms[i].ID]
		if r := ms[i].ReplyTo; r != nil && len(of[r.ID]) > 0 {
			r.File = of[r.ID][0].Name
		}
	}
	return nil
}

// fileName cleans the name of a file. It is only shown and given to the
// browser; on the disk the file has its id.
func fileName(s string) string {
	s = oneLine(norm.NFC.String(strings.ToValidUTF8(s, "\uFFFD")))
	s = strings.TrimSpace(s[strings.LastIndexAny(s, `/\`)+1:])
	if r := []rune(s); len(r) > maxFileName {
		// The end says what kind of file it is.
		s = string(r[:maxFileName-20]) + "…" + string(r[len(r)-19:])
	}
	if strings.Trim(s, ".") == "" {
		return "file"
	}
	return s
}

func (s *store) path(id string) string { return filepath.Join(s.files, id) }

// remove removes files from the disk. If it does not work Sweep does it later.
func (s *store) remove(ids []string) {
	for _, id := range ids {
		_ = os.Remove(s.path(id))
	}
}

// errFull says that there is no room for the file.
var errFull = badRequest("The chat's disk is almost full, so the file could not be saved. Tell an administrator.")

var errManyFiles = badRequest("You have uploaded many files without sending them. Send or remove some first.")

// claim keeps room on the disk for a file that uid is about to upload, until
// release is called. Without it many uploads at the same time could together
// fill the disk, since each of them would see the same free space.
func (s *store) claim(uid string, size int64) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.coming[uid] >= maxUnsent {
		return nil, errManyFiles
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(s.files, &st); err != nil {
		return nil, err
	}
	// What has already been written of the other files is counted twice, which
	// is on the safe side.
	if free := st.Bavail * uint64(st.Bsize); free < s.claimed+uint64(size)+s.minFree {
		return nil, errFull
	}
	s.coming[uid]++
	s.claimed += uint64(size)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.claimed -= uint64(size)
		if s.coming[uid]--; s.coming[uid] == 0 {
			delete(s.coming, uid)
		}
	}, nil
}

func mayUpload(q querier, uid string, channelID int64) error {
	c, err := channel(q, uid, channelID)
	if err != nil {
		return err
	}
	if !c.CanWrite {
		return errForbidden
	}
	var n int
	if err := q.QueryRow("SELECT count(*) FROM files WHERE uploader = ? AND message IS NULL", uid).Scan(&n); err != nil {
		return err
	}
	if n >= maxUnsent {
		return errManyFiles
	}
	return nil
}

// SaveFile stores a file that uid is about to send in a channel. Until then
// only uid can see it.
func (s *store) SaveFile(uid string, channelID int64, name string, size int64, width, height int, body io.Reader) (f File, err error) {
	if size < 0 || size > maxFile {
		return f, badRequest(fmt.Sprintf("The file is larger than %d MB.", maxFile>>20))
	}
	// Asked before the file is received, and again when it is there.
	if err := s.tx(func(tx *sql.Tx) error { return mayUpload(tx, uid, channelID) }); err != nil {
		return f, err
	}
	release, err := s.claim(uid, size)
	if err != nil {
		return f, err
	}
	defer release()
	f = File{ID: rand.Text(), Name: fileName(name), Size: size}
	out, err := os.OpenFile(s.path(f.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return f, err
	}
	defer func() {
		if err != nil {
			s.remove([]string{f.ID})
		}
	}()
	in := &source{r: body}
	head := &beginning{}
	n, err := io.Copy(io.MultiWriter(out, head), io.LimitReader(in, size+1))
	if err == nil {
		err = out.Sync()
	}
	err = errors.Join(err, out.Close())
	if in.err != nil || (err == nil && n != size) {
		return f, badRequest("The upload was interrupted. Try again.")
	}
	if errors.Is(err, syscall.ENOSPC) {
		return f, errFull
	}
	if err != nil {
		return f, err
	}
	if t := http.DetectContentType(head.b); images[t] && size <= maxImage {
		f.image, f.Image = t, true
		if width > 0 && height > 0 && width <= 1<<16 && height <= 1<<16 {
			f.Width, f.Height = width, height
		}
	}
	return f, s.tx(func(tx *sql.Tx) error {
		if err := mayUpload(tx, uid, channelID); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO files (id, channel, uploader, name, size, image, width, height, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			f.ID, channelID, uid, f.Name, f.Size, f.image, f.Width, f.Height, s.now().UnixMilli())
		return err
	})
}

// source remembers whether the file could not be read, as opposed to written.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// beginning keeps the first bytes, which tell what kind of file it is.
type beginning struct{ b []byte }

func (h *beginning) Write(p []byte) (int, error) {
	h.b = append(h.b, p[:min(len(p), 512-len(h.b))]...)
	return len(p), nil
}

// attach puts uid's uploaded files in a message in the same channel.
func attach(tx *sql.Tx, uid string, channelID, message int64, files []string) error {
	for i, id := range files {
		res, err := tx.Exec("UPDATE files SET message = ?, position = ? WHERE id = ? AND uploader = ? AND channel = ? AND message IS NULL", message, i, id, uid, channelID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return badRequest("One of the files is no longer there. Attach it again.")
		}
	}
	return nil
}

// File returns a file that uid may see: one in a channel uid may see, or one
// that uid has uploaded but not sent.
func (s *store) File(uid, id string) (f File, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		var message int64
		if f, message, err = scanFile(tx.QueryRow(fileColumns+"WHERE id = ? AND (message IS NOT NULL OR uploader = ?)", id, uid)); errors.Is(err, sql.ErrNoRows) {
			return errNotFound
		} else if err != nil || message == 0 {
			return err
		}
		m, _, err := messageIn(tx, uid, message)
		if err == nil && m.Deleted {
			return errNotFound
		}
		return err
	})
	return f, err
}

// DropFile removes a file that uid has uploaded but not sent.
func (s *store) DropFile(uid, id string) error {
	res, err := s.db.Exec("DELETE FROM files WHERE id = ? AND uploader = ? AND message IS NULL", id, uid)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, errNotFound)
	}
	s.remove([]string{id})
	return nil
}

// dropFiles takes the files from a message and returns them. Remove them from
// the disk when the transaction is done.
func dropFiles(tx *sql.Tx, message int64) ([]string, error) {
	rows, err := tx.Query("DELETE FROM files WHERE message = ? RETURNING id", message)
	return collect(rows, err, scanString)
}

// Sweep removes files that were never sent, and those on the disk that the
// database does not know, for example after a power failure.
func (s *store) Sweep() error {
	rows, err := s.db.Query("DELETE FROM files WHERE message IS NULL AND created < ? RETURNING id", s.now().Add(-unsentFor).UnixMilli())
	old, err := collect(rows, err, scanString)
	if err != nil {
		return err
	}
	s.remove(old)
	onDisk, err := os.ReadDir(s.files)
	if err != nil {
		return err
	}
	for _, e := range onDisk {
		i, err := e.Info()
		// A new file may be on its way into the database.
		if err != nil || s.now().Sub(i.ModTime()) < sweepEvery {
			continue
		}
		var known bool
		if err := s.db.QueryRow("SELECT EXISTS (SELECT 1 FROM files WHERE id = ?)", e.Name()).Scan(&known); err != nil {
			return err
		}
		if !known {
			s.remove([]string{e.Name()})
		}
	}
	return nil
}

// upload receives a file. It is the body as it is, and not a form, so that it
// is written straight to its place. The address says nothing about the channel
// in its path, so that the web application firewall can have a rule for it.
func (s *server) upload(w http.ResponseWriter, r *http.Request, uid string) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(maxUpload))
	q := r.URL.Query()
	c, _ := strconv.ParseInt(q.Get("channel"), 10, 64)
	width, _ := strconv.Atoi(q.Get("width"))
	height, _ := strconv.Atoi(q.Get("height"))
	if r.ContentLength < 0 {
		s.fail(w, badRequest("The request does not say how large the file is."))
		return
	}
	f, err := s.st.SaveFile(uid, c, q.Get("name"), r.ContentLength, width, height, r.Body)
	if err != nil {
		if errors.Is(err, errFull) {
			s.log.Error("the disk is almost full, a file was refused", "user", uid, "size", r.ContentLength)
		}
		// What is left of a refused file is not received.
		w.Header().Set("Connection", "close")
		s.fail(w, err)
		return
	}
	s.log.Info("file uploaded", "user", uid, "channel", c, "file", f.ID, "size", f.Size)
	weblogin.WriteJSON(w, http.StatusCreated, f)
}

func (s *server) dropFile(w http.ResponseWriter, r *http.Request, uid string) {
	if err := s.st.DropFile(uid, r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// file sends a file. Only pictures are shown by the browser, and with nothing
// in them allowed to run; the rest is downloaded.
func (s *server) file(w http.ResponseWriter, r *http.Request) {
	f, err := s.st.File(s.auth.User(r), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	in, err := os.Open(s.st.path(f.ID))
	if errors.Is(err, os.ErrNotExist) {
		s.log.Error("a file is missing on the disk", "file", f.ID)
		err = errNotFound
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	defer func() { _ = in.Close() }()
	how, kind := "attachment", "application/octet-stream"
	if f.Image {
		kind = f.image
		if !r.URL.Query().Has("download") {
			how = "inline"
		}
	}
	h := w.Header()
	h.Set("Content-Type", kind)
	h.Set("Content-Disposition", mime.FormatMediaType(how, map[string]string{"filename": f.Name}))
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	// The browser asks each time whether the person may still see it.
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", `"`+f.ID+`"`)
	http.ServeContent(w, r, "", time.Time{}, in)
}
