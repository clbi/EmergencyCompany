package main

// Packages from the scheduled collection in ec-export (ADR 0029). They reach
// the conductor two ways: on the USB stick it was installed from, and through
// the receiver on the router's internet side, where a collector in another
// network hands them in. They are only offered on the Export package page: a
// package is loaded when somebody chooses it and gives its passphrase.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/collector"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/intake"
)

const (
	// intakePort is open to the internet when the receiver is on.
	intakePort = 7446
	// intakeAdminPort is only reached from the company network.
	intakeAdminPort = 7447
	intakeWorkload  = "intake"
	intakeFile      = "intake.json"
	// intakeSilence is how long the receiver may be without a new package
	// before the conductor raises an alert. The collection runs every day.
	intakeSilence = 72 * time.Hour
)

// intakeSetting is the receiver as chosen on the Export package page. It is
// installed and on from the start, so that an installation on standby is
// ready to take in packages.
type intakeSetting struct {
	On bool `json:"on"`
	// Address is how collectors reach the receiver, without the port.
	Address string `json:"address,omitempty"`
}

func (env *Env) intakeSetting() intakeSetting {
	var s intakeSetting
	b, err := os.ReadFile(filepath.Join(env.StateDir, intakeFile))
	if errors.Is(err, fs.ErrNotExist) {
		return intakeSetting{On: true}
	}
	if err != nil || json.Unmarshal(b, &s) != nil {
		return intakeSetting{}
	}
	return s
}

func intakeSteps(env *Env) []plan.Step {
	return []plan.Step{{ID: "intake", Title: "Receiver for collected packages", DependsOn: []string{"router"}, Run: env.intakeStep}}
}

// intakeStep starts the receiver on the router when it is turned on, and
// removes it when it is turned off. The packages stay on the host.
func (env *Env) intakeStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	if !env.intakeSetting().On {
		list, err := s.Client.List(ctx)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(list, func(w agentapi.WorkloadStatus) bool { return w.Name == intakeWorkload }) {
			if err := s.Client.Remove(ctx, intakeWorkload); err != nil {
				return err
			}
		}
		sc.Progress(1, "turned off under Export package.")
		return nil
	}
	crt, key, err := env.intakeCert()
	if err != nil {
		return err
	}
	token, err := env.Secrets.get("intake.token", conductor.RandomSecret)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(token))
	cfg := intake.Config{
		Listen:      fmt.Sprintf(":%d", intakePort),
		Admin:       net.JoinHostPort(s.HostIP, fmt.Sprint(intakeAdminPort)),
		TokenSHA256: hex.EncodeToString(sum[:]),
	}
	sc.Progress(0.3, fmt.Sprintf("starting the receiver on TCP %d", intakePort))
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: intakeWorkload, Service: "intake", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: agentapi.TCP(intakePort, intakeAdminPort)},
		Files: map[string]string{"config.json": conductor.MustJSON(cfg), "tls.crt": crt, "tls.key": key,
			"admin-ca.crt": env.hostsCAPEM()},
	}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("the receiver is running. The firewall lets TCP %d in to it from the internet; it only accepts new packages. The code for the collector is under Export package.", intakePort))
	return nil
}

// intakeCert is the receiver's own certificate. The collectors recognise it
// by its fingerprint, so it is self-signed, says nothing about the company
// and is never replaced.
func (env *Env) intakeCert() (crt, key string, err error) {
	if c, k := env.Secrets.value("intake.crt"), env.Secrets.value("intake.key"); c != "" && k != "" {
		return c, k, nil
	}
	ca, err := pki.NewCA("receiver")
	if err != nil {
		return "", "", err
	}
	k, err := pki.EncodeKey(ca.Key)
	if err != nil {
		return "", "", err
	}
	return env.storePair("intake", string(pki.EncodeCert(ca.Cert)), string(k))
}

func (env *Env) intakeFingerprint() (string, error) {
	crt, _, err := env.intakeCert()
	if err != nil {
		return "", err
	}
	c, err := pki.DecodeCert([]byte(crt))
	if err != nil {
		return "", err
	}
	return intake.Fingerprint(c), nil
}

// intakeAdmin is the way to the received packages.
func (env *Env) intakeAdmin() (intake.Admin, error) {
	h, ok := env.Hosts.Primary()
	if !ok {
		return intake.Admin{}, errors.New("no host is paired")
	}
	ip, _, err := net.SplitHostPort(h.APIAddr)
	if err != nil {
		return intake.Admin{}, err
	}
	fp, err := env.intakeFingerprint()
	if err != nil {
		return intake.Admin{}, err
	}
	return intake.Admin{Addr: net.JoinHostPort(ip, fmt.Sprint(intakeAdminPort)), Fingerprint: fp,
		Certificates: env.Hosts.ClientTLS().Certificates}, nil
}

// collected are the packages the conductor can load without an upload.
type collected struct {
	env   *Env
	log   *slog.Logger
	going *getGoing
	// receiver is how the received packages are reached; replaced in the tests.
	receiver func() (receivedPackages, error)
	// stick runs f with the visible partition of the USB stick, or of the
	// disk it was installed to; replaced in the tests.
	stick func(ctx context.Context, f func(dir string) (done bool, err error)) error

	mu     sync.Mutex // one change of the setting at a time
	stickN struct {
		sync.Mutex
		list []collectedPackage
	}
}

type receivedPackages interface {
	List(ctx context.Context) ([]intake.Package, error)
	Get(ctx context.Context, name string) ([]byte, error)
}

func newCollected(env *Env, log *slog.Logger, going *getGoing) *collected {
	return &collected{env: env, log: log, going: going, stick: withESP,
		receiver: func() (receivedPackages, error) { return env.intakeAdmin() }}
}

// collectedPackage is a package on the Export package page.
type collectedPackage struct {
	// From is "stick" or "receiver".
	From string    `json:"from"`
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

// lookAtStick finds the packages on the USB stick. It mounts the partition,
// so it is done once at the start.
func (c *collected) lookAtStick(ctx context.Context) {
	var list []collectedPackage
	err := c.stick(ctx, func(dir string) (bool, error) {
		names, err := collector.Packages(dir)
		if err != nil {
			return false, err
		}
		for _, n := range names {
			i, err := os.Stat(filepath.Join(dir, n))
			if err != nil {
				return false, err
			}
			t, err := collector.PackageTime(n)
			if err != nil {
				continue
			}
			list = append(list, collectedPackage{From: "stick", Name: n, Size: i.Size(), Time: t})
		}
		return false, nil
	})
	if err != nil {
		c.log.Warn("the USB stick could not be searched for collected packages", "error", err)
	}
	slices.Reverse(list) // newest first
	c.stickN.Lock()
	c.stickN.list = list
	c.stickN.Unlock()
}

// fetch reads a package.
func (c *collected) fetch(ctx context.Context, from, name string) ([]byte, error) {
	switch from {
	case "receiver":
		r, err := c.receiver()
		if err != nil {
			return nil, err
		}
		return r.Get(ctx, name)
	case "stick":
		var data []byte
		found := false
		err := c.stick(ctx, func(dir string) (bool, error) {
			names, err := collector.Packages(dir)
			if err != nil || !slices.Contains(names, name) {
				return false, err
			}
			data, err = os.ReadFile(filepath.Join(dir, name))
			found = err == nil
			return found, err
		})
		if err == nil && !found {
			err = fs.ErrNotExist
		}
		return data, err
	}
	return nil, fs.ErrNotExist
}

// intakeState is the receiver and the packages on the Export package page.
type intakeState struct {
	On      bool   `json:"on"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	// Code is pasted into the guide in ec-export.
	Code string `json:"code,omitempty"`
	// Waiting says why the receiver does not accept packages yet.
	Waiting  string             `json:"waiting,omitempty"`
	Packages []collectedPackage `json:"packages"`
	// Going is how it goes to get going from a package.
	Going *goingState `json:"going,omitempty"`
}

func (c *collected) state(ctx context.Context) (intakeState, error) {
	set := c.env.intakeSetting()
	s := intakeState{On: set.On, Address: set.Address, Port: intakePort, Packages: []collectedPackage{}, Going: c.going.get()}
	c.stickN.Lock()
	s.Packages = append(s.Packages, c.stickN.list...)
	c.stickN.Unlock()
	if s.Address == "" {
		s.Address = c.env.publicAddress(ctx)
	}
	if !set.On {
		return s, nil
	}
	fp, err := c.env.intakeFingerprint()
	if err != nil {
		return s, err
	}
	token, err := c.env.Secrets.get("intake.token", conductor.RandomSecret)
	if err != nil {
		return s, err
	}
	if s.Address != "" {
		s.Code = intake.Code{Addr: net.JoinHostPort(s.Address, fmt.Sprint(intakePort)), Fingerprint: fp, Token: token}.String()
	}
	if !c.env.stepDone("router") || !c.env.stepDone("intake") {
		s.Waiting = "The receiver is being started. Follow it on the Plan page."
		return s, nil
	}
	list, err := c.received(ctx)
	if err != nil {
		s.Waiting = "The receiver is not answering: " + err.Error()
		return s, nil
	}
	for _, p := range list {
		s.Packages = append(s.Packages, collectedPackage{From: "receiver", Name: p.Name, Size: p.Size, Time: p.Received})
	}
	slices.SortStableFunc(s.Packages, func(a, b collectedPackage) int { return b.Time.Compare(a.Time) })
	return s, nil
}

func (c *collected) received(ctx context.Context) ([]intake.Package, error) {
	r, err := c.receiver()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return r.List(ctx)
}

// publicAddress suggests how the router is reached from the internet: the
// address chosen for the VPN, otherwise the one on the WAN card.
func (env *Env) publicAddress(ctx context.Context) string {
	if a := strings.TrimSpace(env.savedAnswer("vpn.adress")); a != "" {
		if h, _, err := net.SplitHostPort(a); err == nil {
			return h
		}
		return a
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if env.Hosts == nil || !env.stepDone("router") {
		return ""
	}
	s, err := env.savedSite(ctx, true)
	if err != nil {
		return ""
	}
	return wanAddress(s)
}

// turn saves the setting. The firewall and the receiver follow it by running
// their steps again; steps that have not run yet do it in their turn.
func (c *collected) turn(on bool, address string) error {
	address = strings.TrimSpace(address)
	if on && (address == "" || strings.ContainsAny(address, " /") || (strings.Contains(address, ":") && net.ParseIP(address) == nil)) {
		return errors.New("enter the address that reaches the router from the internet, without a port, for example 203.0.113.7 or vpn.example.com")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.env.intakeSetting()
	next := intakeSetting{On: on, Address: address}
	if err := writeJSONFile(filepath.Join(c.env.StateDir, intakeFile), next); err != nil {
		return err
	}
	if old.On == on {
		return nil
	}
	c.log.Info("the receiver for collected packages was changed", "on", on)
	if err := c.env.rerun([]string{"router", "intake"}); err != nil && !errors.Is(err, errNoPlan) {
		return err
	}
	return nil
}

// Run looks at the USB stick once and then checks every day that the
// receiver still gets packages.
func (c *collected) Run(ctx context.Context) {
	c.lookAtStick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
		c.checkSilence(ctx, time.Now())
	}
}

// checkSilence logs an error, which becomes an alert in socd, when the
// collection has stopped. Otherwise nobody notices until it is needed. An
// installation that has never got a package is not on standby for anybody.
func (c *collected) checkSilence(ctx context.Context, now time.Time) {
	set := c.env.intakeSetting()
	if !set.On || !c.env.stepDone("intake") {
		return
	}
	list, err := c.received(ctx)
	if err != nil {
		c.log.Error("the receiver for collected packages is not answering", "error", err)
		return
	}
	if len(list) > 0 && now.Sub(list[0].Received) > intakeSilence {
		c.log.Error("no collected package has arrived", "since", list[0].Received.Format(time.RFC3339))
	}
}

// api is /api/intake.
func (c *collected) api(domain func() string, user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	state := func(w http.ResponseWriter, r *http.Request) {
		s, err := c.state(r.Context())
		if err != nil {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		httpjson.Write(w, http.StatusOK, s)
	}
	mux.HandleFunc("GET /api/intake", state)
	mux.HandleFunc("PUT /api/intake", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			On      bool   `json:"on"`
			Address string `json:"address"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
			httpjson.Error(w, http.StatusBadRequest, err)
			return
		}
		if err := c.turn(req.On, req.Address); err != nil {
			httpjson.Error(w, http.StatusBadRequest, err)
			return
		}
		state(w, r)
	})
	mux.HandleFunc("DELETE /api/intake/passwords", c.going.done)
	// Loading a collected package is the same as uploading it. With start it
	// is also put to use.
	mux.HandleFunc("POST /api/intake/{from}/{name}", func(w http.ResponseWriter, r *http.Request) {
		start := r.URL.Query().Has("start")
		if g := c.going.get(); start && g != nil && g.Accounts != nil && len(g.Accounts.Created) > 0 {
			httpjson.Error(w, http.StatusConflict, errPasswordsLeft)
			return
		}
		data, err := c.fetch(r.Context(), r.PathValue("from"), r.PathValue("name"))
		if errors.Is(err, fs.ErrNotExist) {
			httpjson.Error(w, http.StatusNotFound, errors.New("the package is no longer there"))
			return
		}
		if err != nil {
			httpjson.Error(w, http.StatusBadGateway, err)
			return
		}
		who, ok := c.env.loadExport(w, r, data, user)
		if !ok {
			return
		}
		if start {
			if err := c.going.start(who); err != nil {
				httpjson.Error(w, http.StatusInternalServerError, err)
				return
			}
		}
		httpjson.Write(w, http.StatusOK, c.env.exportSummary(domain()))
	})
	return mux
}

// loadExport reads in a package with the passphrase in the request and
// says who did it. When it fails it has answered the request.
func (env *Env) loadExport(w http.ResponseWriter, r *http.Request, data []byte, user func(*http.Request) string) (who company.Author, ok bool) {
	who = conductorAuthor
	if user != nil && env.Env != nil {
		who = env.Env.author(user(r))
	}
	// The passphrase may contain åäö and is therefore sent URL-encoded.
	pass, err := url.PathUnescape(r.Header.Get("X-Losenfras"))
	if err != nil {
		pass = r.Header.Get("X-Losenfras")
	}
	b, err := export.Read(data, pass)
	if errors.Is(err, export.ErrPassphrase) {
		httpjson.Write(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return who, false
	}
	if err != nil {
		httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return who, false
	}
	// A foretaget.yaml in the package becomes the desired environment (ADR 0022).
	if b.Company != "" && env.Env != nil {
		if _, err := env.Env.importFile(r.Context(), []byte(b.Company), "the export package", who); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return who, false
		}
	}
	// The documents are kept apart: they stay when the package is removed.
	if err := env.Documents.add(b.Documents); err != nil {
		httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return who, false
	}
	b.Documents = nil
	if err := env.Export.set(b); err != nil {
		httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return who, false
	}
	return who, true
}
