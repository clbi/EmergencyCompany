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

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/dirfile"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

// envDir is the environment repo in the conductor's state (ADR 0022).
const envDir = "miljo.git"

// conductorAuthor is the author of changes the plan makes itself.
var conductorAuthor = company.Author{Name: "Conductor", Email: "dirigenten@emergencycompany.invalid"}

// envStore keeps company.yaml in the environment repo in step with the
// conductor's state. Every change in the GUI becomes a commit with the
// signed-in person as author (ADR 0022).
type envStore struct {
	repo *company.Repo
	env  *Env
	log  *slog.Logger
	mu   sync.Mutex // one commit on main at a time
	now  func() time.Time
	// keys and proposals are for others who help with the environment (ADR 0045).
	keys      *gitKeys
	proposals *proposals
	// changed wakes the background sync when the plan has finished a step.
	changed chan struct{}
	// eng is the plan engine the reconciliation reruns steps in. Nil in some tests.
	eng reconciler
	// kick wakes the reconciliation when main has changed.
	kick chan struct{}
	// poll is how often the reconciliation checks whether the steps are done.
	poll  time.Duration
	recon reconciliations
	// Avvikelser (#153).
	deviations deviationState
	checkNow   chan struct{}
	checks     []check // replaces the checks in tests
	dnsServer  string  // replaces the company's DNS in tests
	// usbFile replaces reading company.yaml from the USB stick in tests.
	usbFile func(context.Context) ([]byte, error)
}

func openEnv(env *Env, log *slog.Logger) (*envStore, error) {
	repo, err := company.OpenRepo(filepath.Join(env.StateDir, envDir))
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	keys, err := openGitKeys(env.StateDir)
	if err != nil {
		return nil, fmt.Errorf("the access keys for git: %w", err)
	}
	props, err := openProposals(env.StateDir)
	if err != nil {
		return nil, fmt.Errorf("the change proposals: %w", err)
	}
	return &envStore{repo: repo, env: env, log: log, now: time.Now, keys: keys, proposals: props, changed: make(chan struct{}, 1),
		kick: make(chan struct{}, 1), checkNow: make(chan struct{}, 1), poll: 500 * time.Millisecond}, nil
}

// current gives the file on main and its commit, or an empty file if the repo
// is empty.
func (m *envStore) current(ctx context.Context) (*company.Description, string, error) {
	head, err := m.repo.Head(ctx, company.Branch)
	if errors.Is(err, company.ErrEmpty) {
		return company.New(), "", nil
	}
	if err != nil {
		return nil, "", err
	}
	f, err := m.repo.Load(ctx, head)
	return f, head, err
}

// directoryTimeout is how long an answer from the directory is waited for.
const directoryTimeout = 10 * time.Second

// export fills in base with the conductor's current state. What exists
// nowhere but in the file, for example own DNS records, is left as it is.
//
// The directory is only included when katalog is true, that is after a
// change in the GUI. Otherwise the file applies for the users, and a change
// past the conductor becomes a deviation instead of being taken in silently.
func (m *envStore) export(ctx context.Context, base *company.Description, katalog bool) *company.Description {
	f := base.Copy()
	f.SetAnswers(m.env.answers())
	if m.env.Backup != nil {
		f.Backup.Time = m.env.Backup.Get().Schedule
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
		old := map[string]company.Host{}
		for _, v := range base.Hosts {
			old[v.Name] = v
		}
		f.Hosts = nil
		for _, h := range m.env.Hosts.List() {
			v := old[h.Name]
			v.Name = h.Name
			if host, _, ok := strings.Cut(h.APIAddr, ":"); ok {
				v.Address = host
			}
			f.Hosts = append(f.Hosts, v)
		}
		f.Hosts = m.env.exportPlacement(ctx, base, f.Hosts)
	}
	if m.env.Secrets != nil {
		f.Secrets = m.env.Secrets.names()
	}
	if m.env.Directory != nil && katalog {
		if d, err := m.env.Directory.Directory(); err == nil {
			// The directory may be out of reach, for example while the network is
			// being changed, and whoever made the change waits for the answer.
			dctx, cancel := context.WithTimeout(ctx, directoryTimeout)
			defer cancel()
			if g, u, err := dirfile.Read(dctx, d); err == nil {
				f.Groups, f.Users = g, u
			} else {
				m.log.Warn("the directory could not be read into the environment repo", "error", err)
			}
		}
	}
	return f
}

// vpnDevices are the users' own devices in the VPN.
func (env *Env) vpnDevices(ctx context.Context) ([]company.VPNDevice, error) {
	var list []vpn.UserDevice
	if err := env.adminCall(ctx, http.MethodGet, vpnAdmin, "/v1/enheter", nil, &list); err != nil {
		return nil, err
	}
	out := []company.VPNDevice{}
	for _, d := range list {
		out = append(out, company.VPNDevice{ID: d.ID, User: d.User, Name: d.Name, PublicKey: d.PublicKey})
	}
	return out, nil
}

// removeVPNDevices removes the devices that are in old but not in cur from
// the VPN. Devices are only added on the VPN page or with a phone profile,
// where the key is made.
func (env *Env) removeVPNDevices(ctx context.Context, old, cur *company.Description) error {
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

// Sync writes the conductor's state to company.yaml and makes a commit if
// anything changed. It gives the commit's hash, or the current one if nothing
// changed.
//
// The state is compared with the last reconciled version, not with main: if
// main has changed without having been reconciled yet, for example by a
// proposal, the conductor's change is redone on top of main (ADR 0022) so the
// other change is not overwritten. Until main is reconciled, the next change is
// compared with what the conductor wrote last (company.Exported), so that two
// changes of its own to the same item, such as the services on a host, do not
// clash with each other.
func (m *envStore) Sync(ctx context.Context, who company.Author) (string, error) {
	return m.sync(ctx, who, true)
}

// SyncPlan is Sync for what the plan changed itself, without the directory.
func (m *envStore) SyncPlan(ctx context.Context) (string, error) {
	return m.sync(ctx, conductorAuthor, false)
}

func (m *envStore) sync(ctx context.Context, who company.Author, katalog bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	head, err := m.repo.Head(ctx, company.Branch)
	if err != nil && !errors.Is(err, company.ErrEmpty) {
		return "", err
	}
	base := head
	avst, err := m.repo.Head(ctx, company.Reconciled)
	if err == nil {
		base = avst
		if exp, err := m.repo.Head(ctx, company.Exported); err == nil && avst != head && m.repo.IsAncestor(ctx, avst, exp) {
			base = exp
		}
	}
	baseDoc := company.New()
	if base != "" {
		if baseDoc, err = m.repo.Load(ctx, base); err != nil {
			return "", err
		}
	}
	// The first time the directory is always included.
	next := m.export(ctx, baseDoc, katalog || base == "")
	if base != "" && company.Equal(baseDoc, next) {
		return head, nil
	}
	changes := company.Diff(baseDoc, next)
	msg := company.CommitMessage(changes)
	if base == "" {
		msg = "The environment repo is created from the conductor's state"
	}
	b, err := next.Marshal()
	if err != nil {
		return "", err
	}
	// What is written must be readable again; otherwise the repo stays where it is.
	if _, err := company.Parse(b); err != nil {
		return "", err
	}
	c, err := m.repo.CommitOnto(ctx, company.Branch, base, b, who, msg, m.now())
	if err != nil {
		return "", err
	}
	// If the file was reconciled it still matches the environment.
	if base == head {
		if err := m.repo.SetRef(ctx, company.Reconciled, c); err != nil {
			return "", err
		}
	} else if err := m.repo.SetExported(ctx, base, b, m.now()); err != nil {
		return "", err
	}
	m.log.Info("environment repo", "commit", c[:12], "author", who.Name, "change", strings.SplitN(msg, "\n", 2)[0])
	return c, nil
}

// author makes an author of the person signed in to the GUI.
func (m *envStore) author(user string) company.Author {
	if user == "" {
		return conductorAuthor
	}
	domain := m.env.savedAnswer(conductor.QDomain)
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
		return company.Author{Name: user[:at], Email: user}
	}
	if local == "" {
		local = "admin"
	}
	return company.Author{Name: user, Email: local + "@" + domain}
}

// middleware makes a commit after every successful change in the GUI, with
// the signed-in person as author.
func (m *envStore) middleware(user func(*http.Request) string, h http.Handler) http.Handler {
	if m == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || !strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.URL.Path, "/api/miljo") || strings.HasPrefix(r.URL.Path, "/api/network/settings") {
			// The network settings go through the plan, which makes the commit itself.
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
func (m *envStore) Watch(ctx context.Context, eng *plan.Engine) {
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

func (m *envStore) syncNow(ctx context.Context) {
	if _, err := m.SyncPlan(ctx); err != nil && ctx.Err() == nil {
		m.log.Error("the environment repo could not be updated", "error", err)
	}
}

var commitRE = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// api is the Environment page's API: the file and the history.
func (m *envStore) api(user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	if m == nil {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			httpjson.Write(w, http.StatusServiceUnavailable, map[string]string{"error": "the environment repo is not available (is git missing?)"})
		})
		return mux
	}
	mux.HandleFunc("GET /api/miljo", func(w http.ResponseWriter, r *http.Request) {
		head, err := m.repo.Head(r.Context(), company.Branch)
		if errors.Is(err, company.ErrEmpty) {
			httpjson.Write(w, http.StatusOK, map[string]any{"fil": "", "head": ""})
			return
		}
		b, err := m.repo.Read(r.Context(), head)
		if err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		out := map[string]any{"fil": string(b), "head": head, "giltig": true}
		if _, err := company.Parse(b); err != nil {
			out["giltig"], out["fel"] = false, err.Error()
		}
		httpjson.Write(w, http.StatusOK, out)
	})
	mux.HandleFunc("GET /api/miljo/historik", func(w http.ResponseWriter, r *http.Request) {
		log, err := m.repo.Log(r.Context(), company.Branch, 100)
		if err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, nonNil(log))
	})
	mux.HandleFunc("GET /api/miljo/historik/{hash}", func(w http.ResponseWriter, r *http.Request) {
		h := r.PathValue("hash")
		if !commitRE.MatchString(h) {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid commit"})
			return
		}
		d, err := m.repo.Show(r.Context(), h)
		if err != nil {
			httpjson.Write(w, http.StatusNotFound, map[string]string{"error": "the commit does not exist"})
			return
		}
		httpjson.Write(w, http.StatusOK, map[string]string{"hash": h, "diff": d})
	})
	m.reconciliationAPI(mux, user)
	m.deviationsAPI(mux, user)
	m.importFileAPI(mux, user)
	m.proposalsAPI(mux, user)
	return mux
}

func nonNil[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return slices.Clip(xs)
}
