// Package media downloads and unpacks installation media on a host, for
// example a Windows ISO that both VMs and network installation use
// (see ADR 0008).
package media

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// DefaultRoot is the directory for media on a host.
const DefaultRoot = "/var/lib/emergencycompany/media"

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// Extractor unpacks iso to dir. Default is 7z, which reads UDF.
type Extractor func(ctx context.Context, iso, dir string) error

// Store keeps track of the media.
type Store struct {
	Root    string
	Extract Extractor
	Client  *http.Client
	Log     *slog.Logger
	// EvalPage, Microsoft and Ubuntu are replaced in tests; empty means the
	// real addresses.
	EvalPage  string
	Microsoft Microsoft
	Ubuntu    string

	mu     sync.Mutex
	status map[string]*agentapi.MediaStatus
}

func (s *Store) root() string {
	if s.Root == "" {
		return DefaultRoot
	}
	return s.Root
}

func (s *Store) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

func (s *Store) set(name string, f func(*agentapi.MediaStatus)) agentapi.MediaStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status == nil {
		s.status = map[string]*agentapi.MediaStatus{}
	}
	st, ok := s.status[name]
	if !ok {
		st = &agentapi.MediaStatus{Name: name}
		s.status[name] = st
	}
	f(st)
	return *st
}

func (s *Store) markerPath(name string) string {
	return filepath.Join(s.root(), name+".json")
}

// Get gives the medium's state. A finished medium remains after a restart.
func (s *Store) Get(name string) (agentapi.MediaStatus, bool) {
	s.mu.Lock()
	if st, ok := s.status[name]; ok {
		c := *st
		s.mu.Unlock()
		return c, true
	}
	s.mu.Unlock()
	b, err := os.ReadFile(s.markerPath(name))
	if err != nil {
		return agentapi.MediaStatus{}, false
	}
	var st agentapi.MediaStatus
	if json.Unmarshal(b, &st) != nil {
		return agentapi.MediaStatus{}, false
	}
	return s.set(name, func(m *agentapi.MediaStatus) { *m = st }), true
}

// Prepare starts download and unpacking in the background. If the medium is already
// done from the same source, or is being prepared, nothing happens.
func (s *Store) Prepare(ctx context.Context, name string, req agentapi.MediaRequest) (agentapi.MediaStatus, error) {
	if !validName.MatchString(name) {
		return agentapi.MediaStatus{}, fmt.Errorf("invalid name %q", name)
	}
	src := strings.TrimSpace(req.Source)
	if !strings.HasPrefix(src, "https://") && !strings.HasPrefix(src, "/") && !IsMicrosoftSource(src) && src != SourceUbuntu {
		return agentapi.MediaStatus{}, errors.New("enter an https link or a path on the host")
	}
	if req.SHA256 != "" {
		if b, err := hex.DecodeString(req.SHA256); err != nil || len(b) != sha256.Size {
			return agentapi.MediaStatus{}, errors.New("invalid SHA-256")
		}
	}
	if st, ok := s.Get(name); ok && st.Source == src && st.State != agentapi.MediaFailed {
		return st, nil
	}
	st := s.set(name, func(m *agentapi.MediaStatus) {
		*m = agentapi.MediaStatus{Name: name, Source: src, State: agentapi.MediaPreparing, Detail: "starting"}
	})
	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.prepare(ctx, name, src, req.SHA256); err != nil {
			s.log().Error("the media could not be prepared", "name", name, "error", err)
			s.set(name, func(m *agentapi.MediaStatus) { m.State, m.Detail = agentapi.MediaFailed, err.Error() })
		}
	}()
	return st, nil
}

func (s *Store) prepare(ctx context.Context, name, src, sum string) error {
	if err := os.MkdirAll(s.root(), 0o755); err != nil {
		return err
	}
	iso, link := src, src
	if IsMicrosoftSource(src) {
		s.set(name, func(m *agentapi.MediaStatus) { m.Detail = "fetching the download link from Microsoft" })
		u, err := s.resolve(ctx, src)
		if err != nil {
			return fmt.Errorf("no download link from Microsoft: %w", err)
		}
		link = u
	}
	if src == SourceUbuntu {
		s.set(name, func(m *agentapi.MediaStatus) { m.Detail = "looking for the latest Ubuntu" })
		u, h, err := s.ubuntuLink(ctx, s.Ubuntu)
		if err != nil {
			return fmt.Errorf("no download link from Ubuntu: %w", err)
		}
		link, sum = u, h
	}
	if strings.HasPrefix(link, "https://") {
		iso = filepath.Join(s.root(), name+".iso")
		if err := s.download(ctx, name, link, iso); err != nil {
			return err
		}
		if src == SourceUbuntu {
			// Only the unpacked directory is used, so the ISO is removed.
			defer func() { _ = os.Remove(iso) }()
		}
	} else if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("cannot find %s on the host", src)
	}
	if sum != "" {
		s.set(name, func(m *agentapi.MediaStatus) { m.Detail = "kontrollerar SHA-256" })
		got, err := fileSHA256(iso)
		if err != nil {
			return err
		}
		if !strings.EqualFold(got, sum) {
			return fmt.Errorf("wrong SHA-256: %s", got)
		}
	}
	s.set(name, func(m *agentapi.MediaStatus) { m.Detail, m.Progress = "packar upp", 1 })
	dir := filepath.Join(s.root(), name)
	tmp := dir + ".tmp"
	_ = os.RemoveAll(tmp)
	extract := s.Extract
	if extract == nil {
		extract = SevenZip
	}
	if err := extract(ctx, iso, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("packa upp: %w", err)
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	lang := WindowsLanguage(dir)
	kept := iso
	if src == SourceUbuntu {
		kept = ""
	}
	st := s.set(name, func(m *agentapi.MediaStatus) {
		m.State, m.Detail, m.ISO, m.Dir, m.Language = agentapi.MediaReady, "done", kept, dir, lang
	})
	b, _ := json.Marshal(st)
	s.log().Info("the media is ready", "name", name, "directory", dir, "language", lang)
	return os.WriteFile(s.markerPath(name), b, 0o644)
}

func (s *Store) download(ctx context.Context, name, url, dst string) error {
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Hour}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: %s (links from Microsoft are only valid for a day)", resp.Status)
	}
	f, err := os.Create(dst + ".part")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	pr := &progressReader{r: resp.Body, total: resp.ContentLength, report: func(p float64) {
		s.set(name, func(m *agentapi.MediaStatus) {
			m.Progress = p
			m.Detail = fmt.Sprintf("downloading, %.0f %%", p*100)
		})
	}}
	if _, err := io.Copy(f, pr); err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(dst+".part", dst)
}

type progressReader struct {
	r      io.Reader
	n      int64
	total  int64
	last   time.Time
	report func(float64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if p.total > 0 && time.Since(p.last) > time.Second {
		p.last = time.Now()
		p.report(float64(p.n) / float64(p.total))
	}
	return n, err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SevenZip unpacks with 7z, which reads both ISO 9660 and UDF.
func SevenZip(ctx context.Context, iso, dir string) error {
	out, err := exec.CommandContext(ctx, "7z", "x", "-y", "-o"+dir, iso).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

// WindowsLanguage reads the medium's language from sources/lang.ini, or gives "".
func WindowsLanguage(dir string) string {
	f, err := os.Open(filepath.Join(dir, "sources", "lang.ini"))
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	in := false
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		switch {
		case strings.HasPrefix(line, "["):
			in = strings.EqualFold(line, "[Available UI Languages]")
		case in && strings.Contains(line, "="):
			return strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
		}
	}
	return ""
}
