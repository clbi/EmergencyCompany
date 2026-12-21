package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
)

// miljoDir är miljörepot i dirigentens tillstånd (ADR 0022).
const miljoDir = "miljo.git"

// dirigentenForfattare är författaren till ändringar som planen själv gör.
var dirigentenForfattare = miljo.Forfattare{Namn: "Dirigenten", Epost: "dirigenten@emergencycompany.invalid"}

// miljoStore håller foretaget.yaml i miljörepot i takt med dirigentens
// tillstånd. Varje ändring i GUI:t blir en commit med den inloggade som
// författare (ADR 0022).
type miljoStore struct {
	repo *miljo.Repo
	env  *Env
	log  *slog.Logger
	mu   sync.Mutex // en commit i taget
	now  func() time.Time
	// changed väcker bakgrundssynken när planen kört klart ett steg.
	changed chan struct{}
	// eng är planmotorn som avstämningen kör om steg i. Nil i vissa tester.
	eng reconciler
	// kick väcker avstämningen när main ändrats.
	kick chan struct{}
	// poll är hur ofta avstämningen ser efter om stegen är klara.
	poll time.Duration
	avst avstamningar
	// kickRemote väcker synken mot git-servern.
	kickRemote chan struct{}
	remote     remoteState
	// apiClient ersätter klienten mot git-serverns API i tester.
	apiClient *http.Client
	// Avvikelser (#153).
	drift     avvikelseState
	checkNow  chan struct{}
	checks    []kontroll // ersätter kontrollerna i tester
	dnsServer string     // ersätter företagets DNS i tester
	// usbFil ersätter läsningen av foretaget.yaml från USB-minnet i tester.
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

// current ger filen på main och dess commit, eller en tom fil om repot är
// tomt.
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

// export fyller i base med dirigentens nuvarande tillstånd. Det som inte
// finns någon annanstans än i filen, till exempel egna DNS-poster, lämnas
// som det är.
//
// Katalogen tas bara med när katalog är sant, det vill säga efter en ändring
// i GUI:t. Annars är det filen som gäller för användarna, och en ändring
// förbi dirigenten blir en avvikelse i stället för att tas in i tysthet.
func (m *miljoStore) export(ctx context.Context, base *miljo.Foretaget, katalog bool) *miljo.Foretaget {
	f := base.Kopia()
	if m.env.Answers != nil {
		f.SattSvar(m.env.Answers())
	}
	if m.env.Backup != nil {
		f.Backup.Klockslag = m.env.Backup.Get().Schedule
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

// Sync skriver dirigentens tillstånd till foretaget.yaml och gör en commit
// om något ändrats. Den ger commitens hash, eller den nuvarande om inget
// ändrats.
//
// Tillståndet jämförs med den senast avstämda versionen, inte med main: har
// main ändrats utan att ha stämts av än, till exempel av en pull request,
// görs dirigentens ändring om ovanpå main (ADR 0022) så att den andra
// ändringen inte skrivs över.
func (m *miljoStore) Sync(ctx context.Context, who miljo.Forfattare) (string, error) {
	return m.sync(ctx, who, true)
}

// SyncPlan är Sync för det planen ändrat själv, utan katalogen.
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
	// Första gången tas katalogen alltid med.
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
	// Det som skrivs ska gå att läsa igen; annars stannar repot där det är.
	if _, err := miljo.Parse(b); err != nil {
		return "", err
	}
	c, err := m.repo.CommitOnto(ctx, miljo.Gren, base, b, who, msg, m.now())
	if err != nil {
		return "", err
	}
	// Var filen avstämd stämmer den fortfarande med miljön.
	if base == head {
		if err := m.repo.SetRef(ctx, miljo.Avstamd, c); err != nil {
			return "", err
		}
	}
	m.KickRemote()
	m.log.Info("environment repo", "commit", c[:12], "author", who.Namn, "change", strings.SplitN(msg, "\n", 2)[0])
	return c, nil
}

// author gör en författare av den inloggade i GUI:t.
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

// middleware gör en commit efter varje lyckad ändring i GUI:t, med den
// inloggade som författare.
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

// Watch gör en commit när planen kört klart ett steg, med Dirigenten som
// författare, så att det planen ändrat själv också hamnar i repot.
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

// api är sidan Miljöns API: filen och historiken.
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
