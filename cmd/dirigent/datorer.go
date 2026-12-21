package main

// Sidan Datorer: parade värdar med deras tjänster och loggar, värdar på
// nätet som kan paras (fler än en värd, se issue #101), och datorerna i
// klienthanteringen (issue #99).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/version"
)

// hostNotes är vad som hänt med värdar som parats från sidan Datorer.
type hostNotes struct {
	mu sync.Mutex
	m  map[string]string
}

func (n *hostNotes) set(host, msg string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]string{}
	}
	n.m[host] = msg
}

func (n *hostNotes) get(host string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m[host]
}

// hostView är en parad värd på sidan Datorer.
type hostView struct {
	Name   string    `json:"name"`
	Addr   string    `json:"addr"`
	Paired time.Time `json:"paired"`
	// Router är den först parade värden, som kör planens tjänster.
	Router    bool                      `json:"router"`
	Online    bool                      `json:"online"`
	Info      *agentapi.HostInfo        `json:"info,omitempty"`
	Workloads []agentapi.WorkloadStatus `json:"workloads"`
	Error     string                    `json:"error,omitempty"`
	Note      string                    `json:"note,omitempty"`
}

// conductorView är dirigenten själv på sidan Datorer (ADR 0021).
type conductorView struct {
	Version string                `json:"version"`
	Updates agentapi.UpdateStatus `json:"updates"`
	// Maintenance är nästa underhållsfönster, då omstarter görs.
	Maintenance time.Time `json:"maintenance"`
	// Available är en hämtad nyare version av programmen, som installeras i
	// underhållsfönstret. Checked är när dirigenten senast letade och
	// ReleaseError varför det inte gick.
	Available string `json:"available,omitempty"`
	// AvailableKernel är kärnan i den hämtade versionen (issue #146).
	AvailableKernel string    `json:"availableKernel,omitempty"`
	Checked         time.Time `json:"checked,omitzero"`
	ReleaseError    string    `json:"releaseError,omitempty"`
}

// computersView är allt sidan Datorer visar.
type computersView struct {
	Conductor conductorView `json:"conductor"`
	Hosts     []hostView    `json:"hosts"`
	// Candidates är värdar som annonserar sig på nätet men inte är parade.
	Candidates []pairing.Found `json:"candidates"`
	// Clients är datorerna i klienthanteringen. ClientsNote säger varför
	// de inte kan visas, om de inte kan det.
	Clients     []klientapi.Client `json:"clients"`
	ClientsNote string             `json:"clientsNote,omitempty"`
}

func (env *Env) stepDone(id string) bool { return env.StepDone != nil && env.StepDone(id) }

// computers samlar sidan Datorer. Värdarna frågas parallellt med kort
// tidsgräns, så att en avstängd värd inte gör sidan långsam.
func (env *Env) computers(ctx context.Context) computersView {
	v := computersView{Hosts: []hostView{}, Candidates: []pairing.Found{}, Clients: []klientapi.Client{}}
	v.Conductor = conductorView{Version: version.Version, Maintenance: nextMaintenance(time.Now())}
	if env.LocalUpdates != nil {
		v.Conductor.Updates = env.LocalUpdates()
	}
	if env.Programs != nil {
		v.Conductor.Available, v.Conductor.AvailableKernel, v.Conductor.Checked, v.Conductor.ReleaseError = env.Programs.Status()
	}
	hs := env.Hosts.List()
	v.Hosts = make([]hostView, len(hs))
	var wg sync.WaitGroup
	for i, h := range hs {
		addr, _, _ := net.SplitHostPort(h.APIAddr)
		v.Hosts[i] = hostView{Name: h.Name, Addr: addr, Paired: h.Paired, Router: i == 0, Workloads: []agentapi.WorkloadStatus{},
			Note: env.hostNotes.get(h.Name)}
		wg.Add(1)
		go func(hv *hostView) {
			defer wg.Done()
			c, err := env.Hosts.Client(hv.Name)
			if err != nil {
				hv.Error = err.Error()
				return
			}
			hctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			info, err := c.Info(hctx)
			if err != nil {
				hv.Error = "the host is not responding: " + err.Error()
				return
			}
			hv.Online, hv.Info = true, &info
			if wl, err := c.List(hctx); err != nil {
				hv.Error = "cannot list the services: " + err.Error()
			} else {
				sort.Slice(wl, func(i, j int) bool { return wl[i].Name < wl[j].Name })
				hv.Workloads = append(hv.Workloads, wl...)
			}
		}(&v.Hosts[i])
	}

	if env.Discovery != nil {
		paired := map[string]bool{}
		for _, h := range hs {
			paired[h.Name] = true
		}
		for _, f := range env.Discovery.Hosts(15 * time.Second) {
			if !paired[f.Hostname] {
				v.Candidates = append(v.Candidates, f)
			}
		}
		sort.Slice(v.Candidates, func(i, j int) bool { return v.Candidates[i].Hostname < v.Candidates[j].Hostname })
	}

	if !env.stepDone("klienthantering") {
		v.ClientsNote = "The computers show up here when the step Windows: client management is done."
	} else if clients, err := env.clients(ctx); err != nil {
		v.ClientsNote = err.Error()
	} else {
		v.Clients = clients
	}
	wg.Wait()
	return v
}

// clients hämtar datorerna från klienthanteringens API för dirigenten.
func (env *Env) clients(ctx context.Context) ([]klientapi.Client, error) {
	var out []klientapi.Client
	if err := env.klientGet(ctx, "/v1/klienter", &out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

// klientGet läser från klienthanteringens API för dirigenten.
func (env *Env) klientGet(ctx context.Context, path string, out any) error {
	s, err := env.savedSite(ctx, false)
	if err != nil {
		return err
	}
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, "https://"+net.JoinHostPort(s.name("klient"), klientAdminPort)+path, nil)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("client management is not responding: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("klienthanteringen: %s %s", resp.Status, msg)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

var validClientID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// klientAdminPort är klienthanteringens API för dirigenten (klient.Config.AdminPort).
const klientAdminPort = "7444"

// afterPair gör en värd som parats från sidan Datorer klar: den väntar på
// värdagenten och kopplar in loggningen till socd om socd är igång (ADR 0009).
func (env *Env) afterPair(ctx context.Context, host string) {
	c, err := env.Hosts.Client(host)
	if err != nil {
		env.hostNotes.set(host, err.Error())
		return
	}
	if err := waitFor(ctx, 2*time.Minute, func() error {
		ictx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, err := c.Info(ictx)
		return err
	}); err != nil {
		env.hostNotes.set(host, "the host agent is not responding after the pairing: "+err.Error())
		return
	}
	if !env.stepDone("socd") {
		env.hostNotes.set(host, "paired. The logs are connected to socd when the step Logging and alerts runs.")
		return
	}
	s, err := env.savedSite(ctx, false)
	if err == nil {
		err = env.hostLogging(ctx, s, host)
	}
	if err != nil {
		env.hostNotes.set(host, "paired, but the logs could not be connected to socd: "+err.Error()+". Run the step Logging and alerts again.")
		return
	}
	// CCCP-granskningen kopplas in om CCCP-servern finns (ADR 0017).
	extra := ""
	if env.stepDone("cccp") {
		if err := env.hostCCCP(ctx, s, host); err != nil {
			extra = "the CCCP audit could not be connected: " + err.Error() + ". Run the step Compliance and vulnerabilities again."
		} else {
			extra = "It audits itself and sends the report to the CCCP server."
		}
	}
	note := func(n string) string {
		if extra == "" {
			return n
		}
		return strings.TrimSuffix(n, ".") + ". " + extra
	}
	if env.stepDone("backuplager") {
		if err := env.admitBackupHost(ctx, s); err != nil {
			env.hostNotes.set(host, note("paired and sending its logs to socd, but the backup store could not let it in: "+err.Error()+". Run the step Backup store again."))
			return
		}
		env.hostNotes.set(host, note("paired, sending its logs to socd and included in the nightly backup"))
		return
	}
	env.hostNotes.set(host, note("paired and sending its logs to socd"))
}

// pickHost frågar vilken värd ett steg ska köra på när fler än en är parad,
// till exempel för Windows-VM:ar eller backuplagret. Med en enda värd blir
// det den, utan fråga. Svaret sparas under questionID.
func (env *Env) pickHost(ctx context.Context, sc *plan.StepContext, questionID, prompt string) (string, *agentapi.Client, error) {
	hs := env.Hosts.List()
	if len(hs) == 0 {
		return "", nil, errors.New("no host is paired")
	}
	name := hs[0].Name
	if len(hs) > 1 {
		labels := make([]string, len(hs))
		byLabel := map[string]string{}
		for i, h := range hs {
			addr, _, _ := net.SplitHostPort(h.APIAddr)
			labels[i] = h.Name + " (" + addr + ")"
			if i == 0 {
				labels[i] += " – router"
			}
			byLabel[labels[i]] = h.Name
		}
		choice, err := sc.Ask(ctx, plan.Question{ID: questionID, Prompt: prompt, Choices: labels, Default: labels[0],
			Help: "The hosts and their services are shown on the Computers page."})
		if err != nil {
			return "", nil, err
		}
		var ok bool
		if name, ok = byLabel[choice]; !ok {
			return "", nil, fmt.Errorf("the host %q no longer exists", choice)
		}
	}
	c, err := env.Hosts.Client(name)
	return name, c, err
}

// computersAPI är sidan Datorers API under /api/datorer.
func (env *Env) computersAPI(ctx context.Context) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/datorer", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, env.computers(r.Context()))
	})
	mux.HandleFunc("POST /api/datorer/vardar", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Addr string `json:"addr"`
			Code string `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		name, err := env.pairWith(r.Context(), body.Addr, body.Code)
		if err != nil {
			writeJSONResponse(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		env.hostNotes.set(name, "paired, waiting for the host agent to start")
		go env.afterPair(ctx, name)
		writeJSONResponse(w, http.StatusCreated, map[string]string{"name": name})
	})
	// Administratörslösenordet och BitLocker-nyckeln för en dator (ADR 0016).
	mux.HandleFunc("GET /api/datorer/klienter/{id}/hemligheter", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validClientID.MatchString(id) {
			writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid computer"})
			return
		}
		var sec []klientapi.Escrow
		if err := env.klientGet(r.Context(), "/v1/klienter/"+id+"/hemligheter", &sec); err != nil {
			writeJSONResponse(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResponse(w, http.StatusOK, sec)
	})
	mux.HandleFunc("GET /api/datorer/vardar/{host}/tjanster/{name}/logg", func(w http.ResponseWriter, r *http.Request) {
		c, err := env.Hosts.Client(r.PathValue("host"))
		if err != nil {
			writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		lines, _ := strconv.Atoi(r.URL.Query().Get("rader"))
		if lines <= 0 {
			lines = 200
		}
		lctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		text, err := c.Logs(lctx, r.PathValue("name"), lines)
		if err != nil {
			writeJSONResponse(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]string{"text": text})
	})
	return mux
}
