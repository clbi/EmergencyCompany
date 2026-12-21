package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

// miljoDir is the environment repo in the conductor's state (ADR 0022).
const miljoDir = "miljo.git"

// dirigentenForfattare is the author of changes the plan makes itself.
var dirigentenForfattare = miljo.Forfattare{Namn: "Conductor", Epost: "dirigenten@emergencycompany.invalid"}

// miljoStore keeps foretaget.yaml in the environment repo in step with the
// conductor's state. Every change in the GUI becomes a commit with the
// signed-in person as author (ADR 0022).
type miljoStore struct {
	repo *miljo.Repo
	env  *Env
	log  *slog.Logger
	mu   sync.Mutex // one commit at a time
	now  func() time.Time
	// changed wakes the background sync when the plan has finished a step.
	changed chan struct{}
	// eng is the plan engine the reconciliation reruns steps in. Nil in some tests.
	eng reconciler
	// kick wakes the reconciliation when main has changed.
	kick chan struct{}
	// poll is how often the reconciliation checks whether the steps are done.
	poll time.Duration
	avst avstamningar
	// kickRemote wakes the sync with the git server.
	kickRemote chan struct{}
	remote     remoteState
	// apiClient replaces the client for the git server's API in tests.
	apiClient *http.Client
	// Avvikelser (#153).
	drift     avvikelseState
	checkNow  chan struct{}
	checks    []kontroll // replaces the checks in tests
	dnsServer string     // replaces the company's DNS in tests
	// usbFil replaces reading foretaget.yaml from the USB stick in tests.
	usbFil func(context.Context) ([]byte, error)
}

func openMiljo(env *Env, log *slog.Logger) (*miljoStore, error) {
	repo, err := miljo.OpenRepo(filepath.Join(env.StateDir, miljoDir))
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &miljoStore{repo: repo, env: env, log: log, now: time.Now, changed: make(chan struct{}, 1),
		kick: make(chan struct{}, 1), kickRemote: make(chan struct{}, 1), checkNow: make(chan struct{}, 1), poll: 500 * time.Millisecond}, nil
}

// current gives the file on main and its commit, or an empty file if the repo
// is empty.
func (m *miljoStore) current(ctx context.Context) (*miljo.Foretaget, string, error) {
	head, err := m.repo.Head(ctx, miljo.Gren)
	if errors.Is(err, miljo.ErrTomt) {
		return miljo.Ny(), "", nil
	}
	if err != nil {
		return nil, "", err
	}
	f, err := m.repo.Load(ctx, head)
	return f, head, err
}

// export fills in base with the conductor's current state. What exists
// nowhere but in the file, for example own DNS records, is left as it is.
//
// The directory is only included when katalog is true, that is after a
// change in the GUI. Otherwise the file applies for the users, and a change
// past the conductor becomes a deviation instead of being taken in silently.
func (m *miljoStore) export(ctx context.Context, base *miljo.Foretaget, katalog bool) *miljo.Foretaget {
	f := base.Kopia()
	if m.env.Answers != nil {
		f.SattSvar(m.env.Answers())
	}
	if m.env.Backup != nil {
		f.Backup.Klockslag = m.env.Backup.Get().Schedule
	}
	if disks := m.env.preparedBackupDisks(); len(disks) > 0 {
		f.Backup.Disks = disks
	}
	if m.env.stepDone("vpn") {
		// If the VPN does not answer, the devices stay as they were in the file.
		vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if devs, err := m.env.vpnDevices(vctx); err == nil {
			f.VPN.Devices = devs
		} else {
			m.log.Warn("the VPN devices could not be read into the environment repo", "error", err)
		}
		cancel()
	}
	if m.env.Hosts != nil {
		old := map[string]miljo.Vard{}
		for _, v := range base.Varder {
			old[v.Namn] = v
		}
		f.Varder = nil
		for _, h := range m.env.Hosts.List() {
			v := old[h.Name]
			v.Namn = h.Name
			if host, _, ok := strings.Cut(h.APIAddr, ":"); ok {
				v.Adress = host
			}
			f.Varder = append(f.Varder, v)
		}
		f.Varder = m.env.exportPlacement(ctx, base, f.Varder)
	}
	if m.env.Secrets != nil {
		f.Hemligheter = m.env.Secrets.names()
	}
	if m.env.Katalog != nil && katalog {
		if d, err := m.env.Katalog.Directory(); err == nil {
			users, uerr := d.Users(ctx)
			groups, gerr := d.Groups(ctx)
			if uerr == nil && gerr == nil {
				f.Grupper, f.Anvandare = nil, nil
				member := map[string][]string{}
				for _, g := range groups {
					f.Grupper = append(f.Grupper, miljo.Grupp{Namn: g.CN, Beskrivning: g.Description})
					for _, uid := range g.Members {
						member[uid] = append(member[uid], g.CN)
					}
				}
				for _, u := range users {
					f.Anvandare = append(f.Anvandare, miljo.Anvandare{Anvandarnamn: u.UID, Fornamn: u.GivenName,
						Efternamn: u.Surname, Visningsnamn: u.DisplayName, Epost: u.Mail, Avstangd: u.Disabled,
						Grupper: member[u.UID]})
				}
			} else {
				m.log.Warn("the directory could not be read into the environment repo", "error", errors.Join(uerr, gerr))
			}
		}
	}
	return f
}

// vpnDevices are the users' own devices in the VPN.
func (env *Env) vpnDevices(ctx context.Context) ([]miljo.VPNDevice, error) {
	var list []vpn.UserDevice
	if err := env.adminCall(ctx, http.MethodGet, vpnAdmin, "/v1/enheter", nil, &list); err != nil {
		return nil, err
	}
	out := []miljo.VPNDevice{}
	for _, d := range list {
		out = append(out, miljo.VPNDevice{ID: d.ID, User: d.User, Name: d.Name, PublicKey: d.PublicKey})
	}
	return out, nil
}

// removeVPNDevices removes the devices that are in old but not in cur from
// the VPN. Devices are only added on the VPN page or with a phone profile,
// where the key is made.
func (env *Env) removeVPNDevices(ctx context.Context, old, cur *miljo.Foretaget) error {
	keep := map[string]bool{}
	for _, d := range cur.VPN.Devices {
		keep[d.ID] = true
	}
	for _, d := range old.VPN.Devices {
		if keep[d.ID] {
			continue
		}
		if err := env.adminCall(ctx, http.MethodDelete, vpnAdmin, "/v1/enheter/"+url.PathEscape(d.ID), nil, nil); err != nil {
			return fmt.Errorf("removing the VPN device %s (%s): %w", d.Name, d.User, err)
		}
	}
	return nil
}

// Sync writes the conductor's state to foretaget.yaml and makes a commit if
// anything changed. It gives the commit's hash, or the current one if nothing
// changed.
//
// The state is compared with the last reconciled version, not with main: if
// main has changed without having been reconciled yet, for example by a pull
// request, the conductor's change is redone on top of main (ADR 0022) so the
// other change is not overwritten.
func (m *miljoStore) Sync(ctx context.Context, who miljo.Forfattare) (string, error) {
	return m.sync(ctx, who, true)
}

// SyncPlan is Sync for what the plan changed itself, without the directory.
func (m *miljoStore) SyncPlan(ctx context.Context) (string, error) {
	return m.sync(ctx, dirigentenForfattare, false)
}

func (m *miljoStore) sync(ctx context.Context, who miljo.Forfattare, katalog bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	head, err := m.repo.Head(ctx, miljo.Gren)
	if err != nil && !errors.Is(err, miljo.ErrTomt) {
		return "", err
	}
	base := head
	avst, err := m.repo.Head(ctx, miljo.Avstamd)
	if err == nil {
		base = avst
	}
	baseDoc := miljo.Ny()
	if base != "" {
		if baseDoc, err = m.repo.Load(ctx, base); err != nil {
			return "", err
		}
	}
	// The first time the directory is always included.
	next := m.export(ctx, baseDoc, katalog || base == "")
	if base != "" && miljo.Lika(baseDoc, next) {
		return head, nil
	}
	changes := miljo.Diff(baseDoc, next)
	msg := miljo.Meddelande(changes)
	if base == "" {
		msg = "The environment repo is created from the conductor's state"
	}
	b, err := next.Marshal()
	if err != nil {
		return "", err
	}
	// What is written must be readable again; otherwise the repo stays where it is.
	if _, err := miljo.Parse(b); err != nil {
		return "", err
	}
	c, err := m.repo.CommitOnto(ctx, miljo.Gren, base, b, who, msg, m.now())
	if err != nil {
		return "", err
	}
	// If the file was reconciled it still matches the environment.
	if base == head {
		if err := m.repo.SetRef(ctx, miljo.Avstamd, c); err != nil {
			return "", err
		}
	}
	m.KickRemote()
	m.log.Info("environment repo", "commit", c[:12], "author", who.Namn, "change", strings.SplitN(msg, "\n", 2)[0])
	return c, nil
}

// author makes an author of the person signed in to the GUI.
func (m *miljoStore) author(user string) miljo.Forfattare {
	if user == "" {
		return dirigentenForfattare
	}
	domain := ""
	if m.env.Answers != nil {
		domain = m.env.Answers()["foretag.doman"]
	}
	if domain == "" {
		domain = "emergencycompany.invalid"
	}
	local := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return -1
	}, strings.ToLower(strings.ReplaceAll(user, " ", ".")))
	if at := strings.IndexByte(user, '@'); at > 0 {
		return miljo.Forfattare{Namn: user[:at], Epost: user}
	}
	if local == "" {
		local = "admin"
	}
	return miljo.Forfattare{Namn: user, Epost: local + "@" + domain}
}

// middleware makes a commit after every successful change in the GUI, with
// the signed-in person as author.
func (m *miljoStore) middleware(user func(*http.Request) string, h http.Handler) http.Handler {
	if m == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || !strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.URL.Path, "/api/miljo") {
			h.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		h.ServeHTTP(rec, r)
		if rec.status >= 400 {
			return
		}
		if _, err := m.Sync(context.WithoutCancel(r.Context()), m.author(user(r))); err != nil {
			m.log.Error("the change could not be written to the environment repo", "error", err)
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Watch makes a commit when the plan has finished a step, with the Conductor
// as author, so that what the plan changed itself also ends up in the repo.
func (m *miljoStore) Watch(ctx context.Context, eng *plan.Engine) {
	events, cancel := eng.Subscribe()
	defer cancel()
	go func() {
		for ev := range events {
			if ev.Step.State == plan.Done {
				select {
				case m.changed <- struct{}{}:
				default:
				}
			}
		}
	}()
	m.syncNow(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.changed:
		case <-time.After(time.Hour):
		}
		m.syncNow(ctx)
	}
}

func (m *miljoStore) syncNow(ctx context.Context) {
	if _, err := m.SyncPlan(ctx); err != nil && ctx.Err() == nil {
		m.log.Error("the environment repo could not be updated", "error", err)
	}
}

var commitRE = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// api is the Environment page's API: the file and the history.
func (m *miljoStore) api(user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	if m == nil {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "the environment repo is not available (is git missing?)"})
		})
		return mux
	}
	mux.HandleFunc("GET /api/miljo", func(w http.ResponseWriter, r *http.Request) {
		head, err := m.repo.Head(r.Context(), miljo.Gren)
		if errors.Is(err, miljo.ErrTomt) {
			writeJSONResponse(w, http.StatusOK, map[string]any{"fil": "", "head": ""})
			return
		}
		b, err := m.repo.Read(r.Context(), head)
		if err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		out := map[string]any{"fil": string(b), "head": head, "giltig": true}
		if _, err := miljo.Parse(b); err != nil {
			out["giltig"], out["fel"] = false, err.Error()
		}
		writeJSONResponse(w, http.StatusOK, out)
	})
	mux.HandleFunc("GET /api/miljo/historik", func(w http.ResponseWriter, r *http.Request) {
		log, err := m.repo.Log(r.Context(), miljo.Gren, 100)
		if err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResponse(w, http.StatusOK, nonNil(log))
	})
	mux.HandleFunc("GET /api/miljo/historik/{hash}", func(w http.ResponseWriter, r *http.Request) {
		h := r.PathValue("hash")
		if !commitRE.MatchString(h) {
			writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid commit"})
			return
		}
		d, err := m.repo.Show(r.Context(), h)
		if err != nil {
			writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "the commit does not exist"})
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]string{"hash": h, "diff": d})
	})
	m.avstamningAPI(mux, user)
	m.avvikelserAPI(mux, user)
	m.lasInAPI(mux, user)
	return mux
}

func nonNil[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return slices.Clip(xs)
}
