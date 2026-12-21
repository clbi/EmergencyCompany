package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

// logRuntime is a runtime with fixed workloads and logs.
type logRuntime struct {
	mu sync.Mutex
	w  map[string]agentapi.WorkloadStatus
}

func (f *logRuntime) Apply(_ context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := agentapi.WorkloadStatus{Name: w.Name, Kind: w.Kind, State: agentapi.Running}
	f.w[w.Name] = s
	return s, nil
}

func (f *logRuntime) Get(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.w[n]
	if !ok {
		return s, runtime.ErrNotFound
	}
	return s, nil
}

func (f *logRuntime) List(context.Context) ([]agentapi.WorkloadStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []agentapi.WorkloadStatus
	for _, s := range f.w {
		out = append(out, s)
	}
	return out, nil
}

func (f *logRuntime) Remove(context.Context, string) error { return nil }

func (f *logRuntime) Logs(ctx context.Context, n string, lines int) (string, error) {
	if _, err := f.Get(ctx, n); err != nil {
		return "", err
	}
	return "line 1 from " + n + "\nerror: config.json lacks a domain (" + strconv.Itoa(lines) + " lines)\n", nil
}

// fakeHost starts a host agent with the conductor's CA and pairs it in reg.
func fakeHost(t *testing.T, reg *hosts.Registry, name string, rt runtime.Runtime) {
	t.Helper()
	cert, err := reg.CA().IssueKeyPair(name, pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(vardagent.Handler(rt, func() agentapi.HostInfo {
		return agentapi.HostInfo{Hostname: name, CPUs: 4, MemoryMB: 8192, Usage: &agentapi.Usage{CPUPercent: 12.5, MemoryUsedMB: 2048}, Kinds: []agentapi.Kind{agentapi.Container}}
	}, nil))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := reg.Add(name, host, p, "fp-"+name); err != nil {
		t.Fatal(err)
	}
}

func TestComputersPage(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &logRuntime{w: map[string]agentapi.WorkloadStatus{
		"dns":  {Name: "dns", Kind: agentapi.Container, State: agentapi.Running},
		"valv": {Name: "valv", Kind: agentapi.Container, State: agentapi.Stopped, Restarts: 3},
	}}
	fakeHost(t, reg, "vard1", rt)
	// The second host is switched off.
	if err := reg.Add("vard2", "127.0.0.1", 1, "fp"); err != nil {
		t.Fatal(err)
	}
	env := &Env{Hosts: reg, Discovery: &pairing.Discovery{}, StepDone: func(string) bool { return false }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := env.computersAPI(ctx)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/datorer", nil))
	var v computersView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(v.Hosts) != 2 || v.Hosts[0].Name != "vard1" || !v.Hosts[0].Router || !v.Hosts[0].Online || v.Hosts[0].Info.CPUs != 4 {
		t.Fatalf("hosts: %+v", v.Hosts)
	}
	if u := v.Hosts[0].Info.Usage; u == nil || u.CPUPercent != 12.5 || u.MemoryUsedMB != 2048 {
		t.Fatalf("usage: %+v", u)
	}
	if len(v.Hosts[0].Workloads) != 2 || v.Hosts[0].Workloads[1].Name != "valv" || v.Hosts[0].Workloads[1].Restarts != 3 {
		t.Fatalf("services: %+v", v.Hosts[0].Workloads)
	}
	if v.Hosts[1].Router || v.Hosts[1].Online || v.Hosts[1].Error == "" {
		t.Fatalf("switched-off host: %+v", v.Hosts[1])
	}
	if !strings.Contains(v.ClientsNote, "client management") || len(v.Clients) != 0 {
		t.Fatalf("computers before client management: %+v", v)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/datorer/vardar/vard1/tjanster/valv/logg?rader=30", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "lacks a domain (30 lines)") {
		t.Fatalf("logg: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/datorer/vardar/okand/tjanster/valv/logg", nil))
	if rec.Code != 404 {
		t.Fatalf("unknown host: %d", rec.Code)
	}
}

// A step whose service does not start shows the log in the error.
func TestDeployFailureShowsLog(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &logRuntime{w: map[string]agentapi.WorkloadStatus{"valv": {Name: "valv", Kind: agentapi.Container, State: agentapi.Stopped}}}
	fakeHost(t, reg, "vard1", rt)
	c, _ := reg.Client("vard1")
	err = withLog(context.Background(), c, "valv", errors.New("valv does not start"))
	if err == nil || !strings.Contains(err.Error(), "valv does not start. Last lines of the log for valv:\nline 1 from valv\nerror: config.json lacks a domain (25 lines)") {
		t.Fatalf("%v", err)
	}
	err = withLog(context.Background(), c, "saknas", errors.New("saknas does not start"))
	if err == nil || !strings.Contains(err.Error(), "is on the Computers page") {
		t.Fatalf("without log: %v", err)
	}
}

func TestPairSecondHostFromPage(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fakeHost(t, reg, "vard1", &logRuntime{w: map[string]agentapi.WorkloadStatus{}})

	codes := make(chan string, 4)
	ph := &pairing.Host{Dir: t.TempDir(), Hostname: "vard2", OnCode: func(c string) { codes <- c }}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() { _ = ph.Run(ctx, addr) }()
	code := <-codes
	for range 50 {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	env := &Env{Hosts: reg, StepDone: func(string) bool { return false }}
	h := env.computersAPI(ctx)
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/datorer/vardar", strings.NewReader(body)))
		return rec
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if rec := post(`{"addr":"` + addr + `","code":"` + wrong + `"}`); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "wrong code") {
		t.Fatalf("wrong code: %d %s", rec.Code, rec.Body)
	}
	if rec := post(`{"addr":"` + addr + `","code":"` + code[:3] + " " + code[3:] + `"}`); rec.Code != http.StatusCreated {
		t.Fatalf("parning: %d %s", rec.Code, rec.Body)
	}
	l2 := reg.List()
	if len(l2) != 2 || l2[0].Name != "vard1" || l2[1].Name != "vard2" {
		t.Fatalf("the first paired host should stay the router: %+v", l2)
	}
	if p, _ := reg.Primary(); p.Name != "vard1" {
		t.Fatalf("primary: %+v", p)
	}
	if n := env.hostNotes.get("vard2"); n == "" {
		t.Fatal("no note about the new host")
	}
}

func TestPickHost(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = reg.Add("vard1", "10.20.0.2", 7443, "a")
	env := &Env{Hosts: reg}
	run := func(answer bool) string {
		var got string
		steps := []plan.Step{{ID: "vm", Title: "VM", Run: func(ctx context.Context, sc *plan.StepContext) error {
			name, _, err := env.pickHost(ctx, sc, "vm.vard", "Which host should run the VMs?")
			got = name
			return err
		}}}
		e, err := plan.New(steps, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if answer {
			events, stop := e.Subscribe()
			defer stop()
			go func() {
				for ev := range events {
					if q := ev.Step.Question; q != nil && q.ID == "vm.vard" {
						if len(q.Choices) != 2 || !strings.HasSuffix(q.Choices[0], "– router") {
							t.Errorf("val: %v", q.Choices)
						}
						_ = e.Answer(q.ID, q.Choices[1])
					}
				}
			}()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.Run(ctx); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := run(false); got != "vard1" {
		t.Fatalf("one host: %q", got)
	}
	time.Sleep(10 * time.Millisecond) // vard2 is paired after vard1
	_ = reg.Add("vard2", "10.20.0.4", 7443, "b")
	if got := run(true); got != "vard2" {
		t.Fatalf("two hosts: %q", got)
	}
}
