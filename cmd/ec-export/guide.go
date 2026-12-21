package main

// The guide: a small web page on the computer itself that leads through the
// export and collects documents that are good to have in a crisis. Everything
// stays in this process until the package is saved.

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/collector"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/export/network"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/version"
)

//go:embed guide
var guideFiles embed.FS

// guideSource is one source in the guide: ad, entra, dhcp or dns.
type guideSource struct {
	// State is "", running, done or failed.
	State   string   `json:"state"`
	Log     []string `json:"log"`
	Error   string   `json:"error,omitempty"`
	Summary string   `json:"summary,omitempty"`
	// CodeURL and Code are the device sign-in for Entra ID.
	CodeURL string `json:"codeUrl,omitempty"`
	Code    string `json:"code,omitempty"`

	bundle *export.Bundle
	cancel context.CancelFunc
}

type guide struct {
	ctx  context.Context
	quit context.CancelFunc
	// collect runs a source; replaced in the tests.
	collect func(ctx context.Context, source string, req runRequest, o options) (*export.Bundle, error)

	collector *collector.Collector
	// turnOnSchedule and turnOffSchedule are replaced in the tests.
	turnOnSchedule  func(collector.Config) error
	turnOffSchedule func() error

	mu         sync.Mutex
	auto       autoState
	autoConfig collector.Config
	sources    map[string]*guideSource
	previous   *export.Bundle
	docs       []export.Document
	company    string
	unsaved    bool
	saved      string
}

// guideSources are the sources in the order they are merged.
var guideSources = []string{"ad", "entra", "dhcp", "dns"}

func newGuide(ctx context.Context) *guide {
	c := newCollector()
	g := &guide{collect: collect, sources: map[string]*guideSource{}, collector: c, turnOnSchedule: c.TurnOn, turnOffSchedule: c.TurnOff}
	g.auto.Allowed = collector.IsAdmin()
	g.ctx, g.quit = context.WithCancel(ctx)
	for _, s := range guideSources {
		g.sources[s] = &guideSource{}
	}
	return g
}

func runGuide(ctx context.Context, o options) error {
	// Only this computer can reach the guide, and only with the random path.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	token := hex.EncodeToString(secret)
	g := newGuide(ctx)
	defer g.quit()
	if err := g.loadAuto(); err != nil {
		say("The automatic collection on this computer could not be read: %v", err)
	}
	srv := &http.Server{Handler: g.handler(ln.Addr().String(), token), ReadHeaderTimeout: 10 * time.Second}
	addr := "http://" + ln.Addr().String() + "/" + token + "/"
	say("The guide is open in the web browser. If it isn't, open this address on this computer:")
	say("")
	say("  %s", addr)
	say("")
	say("Keep this window open until you have saved the package.")
	if !o.noBrowser {
		if err := openBrowser(addr); err != nil {
			say("The browser could not be opened (%v).", err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-g.ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(stop)
	return nil
}

func openBrowser(addr string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", addr)
	case "darwin":
		cmd = exec.Command("open", addr)
	default:
		cmd = exec.Command("xdg-open", addr)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func (g *guide) handler(host, token string) http.Handler {
	static, err := fs.Sub(guideFiles, "guide")
	if err != nil {
		panic(err) // the files are built in
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, _ *http.Request) { g.writeState(w) })
	mux.HandleFunc("POST /api/previous", g.openPrevious)
	mux.HandleFunc("POST /api/run/{source}", g.run)
	mux.HandleFunc("DELETE /api/run/{source}", g.forget)
	mux.HandleFunc("POST /api/documents", g.addDocument)
	mux.HandleFunc("GET /api/documents/{id}", g.getDocument)
	mux.HandleFunc("PUT /api/documents/{id}", g.changeDocument)
	mux.HandleFunc("DELETE /api/documents/{id}", g.removeDocument)
	mux.HandleFunc("POST /api/save", g.save)
	mux.HandleFunc("PUT /api/auto", g.setAuto)
	mux.HandleFunc("DELETE /api/auto", g.removeAuto)
	mux.HandleFunc("POST /api/auto/run", func(w http.ResponseWriter, _ *http.Request) {
		g.runAuto()
		g.writeState(w)
	})
	mux.HandleFunc("POST /api/quit", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		time.AfterFunc(200*time.Millisecond, g.quit)
	})
	inner := http.StripPrefix("/"+token, mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The Host check stops other web pages from reaching the guide by
		// pointing their own name to 127.0.0.1.
		if r.Host != host || !strings.HasPrefix(r.URL.Path, "/"+token+"/") {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		inner.ServeHTTP(w, r)
	})
}

type guideState struct {
	Version   string                  `json:"version"`
	Windows   bool                    `json:"windows"`
	Domain    string                  `json:"domain"`
	Folder    string                  `json:"folder"`
	FileName  string                  `json:"fileName"`
	Company   string                  `json:"company"`
	Previous  string                  `json:"previous,omitempty"`
	Sources   map[string]*guideSource `json:"sources"`
	Kinds     []export.DocumentKind   `json:"kinds"`
	Documents []export.Document       `json:"documents"`
	Checklist []string                `json:"checklist"`
	Warnings  []string                `json:"warnings"`
	Users     int                     `json:"users"`
	Groups    int                     `json:"groups"`
	Computers int                     `json:"computers"`
	Zones     int                     `json:"zones"`
	Scopes    int                     `json:"scopes"`
	Unsaved   bool                    `json:"unsaved"`
	Saved     string                  `json:"saved,omitempty"`
	Auto      autoState               `json:"auto"`
}

func (g *guide) writeState(w http.ResponseWriter) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.bundle()
	s := guideState{Version: version.Version, Windows: runtime.GOOS == "windows", Domain: adDomain(""),
		FileName: "emergencycompany-export-" + time.Now().Format("20060102"), Company: b.Manifest.Suggestions.Company,
		Sources: g.sources, Kinds: export.DocumentKinds, Documents: append([]export.Document{}, g.docs...),
		Checklist: export.Checklist(g.docs), Warnings: append([]string{}, b.Manifest.Warnings...),
		Users: len(export.ImportableUsers(b)), Groups: len(export.ImportableGroups(b)), Computers: len(b.Computers),
		Zones: len(b.DNS), Scopes: len(b.DHCP), Unsaved: g.unsaved, Saved: g.saved, Auto: g.autoNow()}
	s.Folder, _ = os.Getwd()
	if g.previous != nil {
		s.Previous = g.previous.Manifest.Created.Format("2006-01-02")
	}
	httpjson.Write(w, http.StatusOK, s)
}

// bundle puts together what has been collected so far. g.mu must be held.
func (g *guide) bundle() *export.Bundle {
	b := export.New(version.Version)
	for _, name := range guideSources {
		if s := g.sources[name]; s.bundle != nil {
			b.Merge(s.bundle)
		}
	}
	if g.previous != nil {
		b.Update(g.previous)
	}
	b.Documents = g.docs
	if g.company != "" {
		b.Manifest.Suggestions.Company = g.company
	}
	return b
}

func fail(w http.ResponseWriter, code int, err error) {
	httpjson.Write(w, code, map[string]string{"error": err.Error()})
}

func body(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			err = fmt.Errorf("the file is larger than %d MB", limit>>20)
		}
		fail(w, http.StatusBadRequest, err)
		return nil, false
	}
	return data, true
}

func (g *guide) openPrevious(w http.ResponseWriter, r *http.Request) {
	data, ok := body(w, r, export.MaxSize)
	if !ok {
		return
	}
	pass, _ := url.PathUnescape(r.Header.Get("X-Passphrase"))
	b, err := export.Read(data, pass)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, export.ErrPassphrase) {
			code = http.StatusUnauthorized
		}
		fail(w, code, err)
		return
	}
	g.mu.Lock()
	// Documents that were added before the package was opened are kept.
	docs := slices.Clone(b.Documents)
	for _, d := range g.docs {
		if !slices.ContainsFunc(docs, func(o export.Document) bool { return o.ID == d.ID }) {
			docs = append(docs, d)
		}
	}
	if err := export.CheckTotal(docs); err != nil {
		g.mu.Unlock()
		fail(w, http.StatusBadRequest, err)
		return
	}
	g.docs = docs
	b.Documents = nil // the guide's own list applies
	g.previous = b
	g.mu.Unlock()
	g.writeState(w)
}

// runRequest is what the page sends to run a source.
type runRequest struct {
	Server   string `json:"server"`
	User     string `json:"user"`
	Password string `json:"password"`
	TLS      string `json:"tls"`
	Insecure bool   `json:"insecure"`
	Tenant   string `json:"tenant"`
	// XML is the content of a file from Export-DhcpServer.
	XML string `json:"xml"`
	// Zones are zone@server, one per line.
	Zones string `json:"zones"`
}

func collect(ctx context.Context, source string, req runRequest, o options) (*export.Bundle, error) {
	b := export.New(version.Version)
	switch source {
	case "ad":
		o.adServer, o.adUser, o.adPassword, o.adTLS, o.adInsec = req.Server, req.User, req.Password, req.TLS, req.Insecure
		if o.adTLS == "" {
			o.adTLS = "ldaps"
		}
		if o.adUser != "" && o.adPassword == "" {
			return nil, errors.New("enter the account's password")
		}
		return exportAD(o)
	case "entra":
		if o.tenant = req.Tenant; o.tenant == "" {
			o.tenant = "organizations"
		}
		return exportEntra(ctx, o)
	case "dhcp":
		if req.XML == "" {
			if req.Server == "" {
				return nil, errors.New("enter the DHCP server or choose the file from Export-DhcpServer")
			}
			o.dhcpSrv = req.Server
			scopes, src, err := exportDHCP(o)
			if err != nil {
				return nil, err
			}
			b.DHCP, b.Manifest.Sources = scopes, []string{src}
			return b, nil
		}
		scopes, err := network.ParseWindowsDHCP(strings.NewReader(req.XML))
		if err != nil {
			return nil, err
		}
		b.DHCP, b.Manifest.Sources = scopes, []string{"dhcp:file"}
		return b, nil
	case "dns":
		for _, spec := range strings.Fields(req.Zones) {
			zone, server, ok := strings.Cut(spec, "@")
			if !ok || zone == "" || server == "" {
				return nil, fmt.Errorf("write zone@server, not %q", spec)
			}
			o.say("  zone transfer of %s from %s", zone, server)
			z, err := network.AXFR(zone, server)
			if err != nil {
				return nil, err
			}
			b.DNS = append(b.DNS, z)
			b.Manifest.Sources = append(b.Manifest.Sources, z.Source)
		}
		if len(b.DNS) == 0 {
			return nil, errors.New("enter at least one zone")
		}
		return b, nil
	}
	return nil, fmt.Errorf("unknown source %q", source)
}

func summary(source string, b *export.Bundle) string {
	switch source {
	case "ad":
		return fmt.Sprintf("%d users, %d groups, %d computers, %d DNS zones", len(b.Users), len(b.Groups), len(b.Computers), len(b.DNS))
	case "entra":
		return fmt.Sprintf("%d users, %d groups, %d devices, %d domains", len(b.Users), len(b.Groups), len(b.Computers), len(b.Domains))
	case "dhcp":
		return fmt.Sprintf("%d address range(s)", len(b.DHCP))
	}
	return fmt.Sprintf("%d zone(s)", len(b.DNS))
}

func (g *guide) run(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("source")
	if !slices.Contains(guideSources, name) {
		http.NotFound(w, r)
		return
	}
	data, ok := body(w, r, 32<<20)
	if !ok {
		return
	}
	var req runRequest
	if err := json.Unmarshal(data, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	req.Server, req.User, req.Tenant = strings.TrimSpace(req.Server), strings.TrimSpace(req.User), strings.TrimSpace(req.Tenant)

	ctx, cancel := context.WithCancel(g.ctx)
	g.mu.Lock()
	old := g.sources[name]
	if old.cancel != nil {
		old.cancel()
	}
	// A failed new attempt must not lose what the earlier one gave.
	s := &guideSource{State: "running", Log: []string{}, bundle: old.bundle, cancel: cancel}
	g.sources[name] = s
	g.mu.Unlock()

	o := options{say: func(format string, a ...any) {
		line := strings.TrimSpace(fmt.Sprintf(format, a...))
		say("%s: %s", name, line)
		g.mu.Lock()
		s.Log = append(s.Log, line)
		g.mu.Unlock()
	}, device: func(uri, code string) {
		g.mu.Lock()
		s.CodeURL, s.Code = uri, code
		g.mu.Unlock()
	}}
	go func() {
		defer cancel()
		b, err := g.collect(ctx, name, req, o)
		g.mu.Lock()
		defer g.mu.Unlock()
		s.CodeURL, s.Code = "", ""
		if err != nil {
			s.State, s.Error = "failed", err.Error()
			return
		}
		s.State, s.Summary, s.bundle = "done", summary(name, b), b
		if g.sources[name] == s {
			g.unsaved = true
		}
	}()
	g.writeState(w)
}

// forget stops a source and drops what it gave.
func (g *guide) forget(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("source")
	g.mu.Lock()
	s, ok := g.sources[name]
	if ok {
		if s.cancel != nil {
			s.cancel()
		}
		g.sources[name] = &guideSource{}
	}
	g.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	g.writeState(w)
}

func (g *guide) addDocument(w http.ResponseWriter, r *http.Request) {
	data, ok := body(w, r, export.MaxDocument)
	if !ok {
		return
	}
	q := r.URL.Query()
	d, err := export.NewDocument(q.Get("kind"), q.Get("title"), q.Get("name"), data)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	g.mu.Lock()
	docs := append(slices.Clone(g.docs), d)
	if err := export.CheckTotal(docs); err != nil {
		g.mu.Unlock()
		fail(w, http.StatusBadRequest, err)
		return
	}
	g.docs, g.unsaved = docs, true
	g.mu.Unlock()
	g.writeState(w)
}

// document gives the index of the document in the request, or -1. g.mu must be held.
func (g *guide) document(r *http.Request) int {
	return slices.IndexFunc(g.docs, func(d export.Document) bool { return d.ID == r.PathValue("id") })
}

func (g *guide) getDocument(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	i := g.document(r)
	if i < 0 {
		g.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	d := g.docs[i]
	g.mu.Unlock()
	w.Header().Set("Content-Type", d.ContentType())
	w.Header().Set("Content-Disposition", d.Disposition())
	http.ServeContent(w, r, "", d.Updated, bytes.NewReader(d.Data))
}

func (g *guide) changeDocument(w http.ResponseWriter, r *http.Request) {
	data, ok := body(w, r, export.MaxDocument)
	if !ok {
		return
	}
	var req struct {
		Title   *string `json:"title"`
		Publish *bool   `json:"publish"`
		Text    *string `json:"text"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if req.Text != nil && strings.TrimSpace(*req.Text) == "" {
		fail(w, http.StatusBadRequest, errors.New("the document is empty"))
		return
	}
	g.mu.Lock()
	i := g.document(r)
	if i < 0 {
		g.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	docs := slices.Clone(g.docs)
	d := &docs[i]
	if req.Title != nil {
		d.SetTitle(*req.Title)
	}
	if req.Publish != nil {
		d.Publish = *req.Publish
	}
	if req.Text != nil {
		d.SetData([]byte(*req.Text))
	}
	if err := export.CheckTotal(docs); err != nil {
		g.mu.Unlock()
		fail(w, http.StatusBadRequest, err)
		return
	}
	g.docs, g.unsaved = docs, true
	g.mu.Unlock()
	g.writeState(w)
}

func (g *guide) removeDocument(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	if i := g.document(r); i >= 0 {
		g.docs, g.unsaved = slices.Delete(slices.Clone(g.docs), i, i+1), true
	}
	g.mu.Unlock()
	g.writeState(w)
}

func (g *guide) save(w http.ResponseWriter, r *http.Request) {
	data, ok := body(w, r, 1<<20)
	if !ok {
		return
	}
	var req struct {
		Folder     string `json:"folder"`
		FileName   string `json:"fileName"`
		Company    string `json:"company"`
		Passphrase string `json:"passphrase"`
		// Plain saves without encryption.
		Plain     bool `json:"plain"`
		Overwrite bool `json:"overwrite"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !req.Plain && len([]rune(req.Passphrase)) < 12 {
		fail(w, http.StatusBadRequest, errors.New("the passphrase must have at least 12 characters"))
		return
	}
	pass, ext := req.Passphrase, ".ecx"
	if req.Plain {
		pass, ext = "", ".zip"
	}
	name := export.FileName(req.FileName)
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".ecx"), ".zip") + ext
	file, err := filepath.Abs(filepath.Join(strings.TrimSpace(req.Folder), name))
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}

	if code, err := g.saveTo(file, strings.TrimSpace(req.Company), pass, req.Overwrite); err != nil {
		fail(w, code, err)
		return
	}
	say("The export package is saved in %s", file)
	g.writeState(w)
}

func (g *guide) saveTo(file, company, pass string, overwrite bool) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.sources {
		if s.State == "running" {
			return http.StatusConflict, errors.New("wait until all sources are read, or stop them")
		}
	}
	b := g.bundle()
	if len(b.Users) == 0 && len(b.Documents) == 0 && len(b.DNS) == 0 && len(b.DHCP) == 0 {
		return http.StatusBadRequest, errors.New("nothing has been collected yet")
	}
	if company != "" {
		g.company, b.Manifest.Suggestions.Company = company, company
	}
	err := save(file, b, pass, overwrite)
	if errors.Is(err, os.ErrExist) {
		return http.StatusConflict, fmt.Errorf("%s already exists", file)
	}
	if err != nil {
		return http.StatusBadRequest, err
	}
	g.saved, g.unsaved = file, false
	return 0, nil
}
