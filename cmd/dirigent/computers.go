package main

// The Computers page: paired hosts with their services and logs, hosts on the
// network that can be paired (more than one host, see issue #101), and the
// computers in client management (issue #99).

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/version"
)

// hostNotes is what has happened with hosts paired from the Computers page.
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

// hostView is a paired host on the Computers page.
type hostView struct {
	Name   string    `json:"name"`
	Addr   string    `json:"addr"`
	Paired time.Time `json:"paired"`
	// Router is the first paired host, which runs the plan's services.
	Router    bool                      `json:"router"`
	Online    bool                      `json:"online"`
	Info      *agentapi.HostInfo        `json:"info,omitempty"`
	Workloads []agentapi.WorkloadStatus `json:"workloads"`
	Error     string                    `json:"error,omitempty"`
	Note      string                    `json:"note,omitempty"`
}

// conductorView is the conductor itself on the Computers page (ADR 0021).
type conductorView struct {
	Version string                `json:"version"`
	Updates agentapi.UpdateStatus `json:"updates"`
	// Maintenance is the next maintenance window, when restarts are done.
	Maintenance time.Time `json:"maintenance"`
	// Available is a downloaded newer version of the programs, installed in the
	// maintenance window. Checked is when the conductor last looked and
	// ReleaseError why it did not work.
	Available string `json:"available,omitempty"`
	// AvailableKernel is the kernel in the downloaded version (issue #146).
	AvailableKernel string    `json:"availableKernel,omitempty"`
	Checked         time.Time `json:"checked,omitzero"`
	ReleaseError    string    `json:"releaseError,omitempty"`
	// Ask means that new versions wait for an approval on the Updates page.
	Ask bool `json:"ask,omitempty"`
}

// computersView is everything the Computers page shows.
type computersView struct {
	Conductor conductorView `json:"conductor"`
	Hosts     []hostView    `json:"hosts"`
	// Candidates are hosts that announce themselves on the network but are not paired.
	Candidates []pairing.Found `json:"candidates"`
	// Clients are the computers in client management. ClientsNote says why they
	// cannot be shown, if they cannot.
	Clients     []clientapi.Client `json:"clients"`
	ClientsNote string             `json:"clientsNote,omitempty"`
}

// nextWindow is the first maintenance window after now.
func (env *Env) nextWindow(now time.Time) time.Time {
	if env.Updates == nil {
		return defaultRestarts.next(now)
	}
	return env.Updates.nextWindow(now)
}

// computers gathers the Computers page. The hosts are asked in parallel with
// a short time limit, so a switched-off host does not make the page slow.
func (env *Env) computers(ctx context.Context) computersView {
	v := computersView{Hosts: []hostView{}, Candidates: []pairing.Found{}, Clients: []clientapi.Client{}}
	v.Conductor = conductorView{Version: version.Version, Maintenance: env.nextWindow(time.Now())}
	if env.LocalUpdates != nil {
		v.Conductor.Updates = env.LocalUpdates()
	}
	if env.Programs != nil {
		v.Conductor.Available, v.Conductor.AvailableKernel, v.Conductor.Checked, v.Conductor.ReleaseError = env.Programs.Status()
	}
	v.Conductor.Ask = env.Updates != nil && !env.Updates.installInWindow()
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

// clients fetches the computers from client management's API for the conductor.
func (env *Env) clients(ctx context.Context) ([]clientapi.Client, error) {
	var out []clientapi.Client
	if err := env.clientGet(ctx, "/v1/klienter", &out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

// clientGet reads from client management's API for the conductor.
func (env *Env) clientGet(ctx context.Context, path string, out any) error {
	return env.adminCall(ctx, http.MethodGet, clientAdmin, path, nil, out)
}

// adminAPI is a service's API for the conductor, with mutual TLS.
type adminAPI struct {
	label   string
	service conductor.ServiceName
	port    string
	// timeout is for the whole call, 10 seconds if it is not given.
	timeout time.Duration
}

// The services' APIs for the conductor.
var (
	clientAdmin = adminAPI{"client management", conductor.SvcClients, clientAdminPort, 0}
	vpnAdmin    = adminAPI{"the VPN", conductor.SvcVPN, vpnComputersPort, 0}
	mailAdmin   = adminAPI{"the mail server", conductor.SvcMail, mailAdminPort, 30 * time.Second}
	// A document may be large.
	intranetAdmin = adminAPI{"the intranet", conductor.SvcIntranet, intranetAdminPort, 2 * time.Minute}
)

// adminCall calls a service's API for the conductor. in is sent as JSON when
// it is not nil, and the answer is decoded into out when out is not nil.
func (env *Env) adminCall(ctx context.Context, method string, api adminAPI, path string, in, out any) error {
	s, err := env.savedSite(ctx, false)
	if err != nil {
		return err
	}
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	timeout := cmp.Or(api.timeout, 10*time.Second)
	hc.Timeout = timeout
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(cctx, method, "https://"+net.JoinHostPort(s.Name(api.service), api.port)+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s is not responding: %w", api.label, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s %s", api.label, resp.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

var validClientID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// clientAdminPort is client management's API for the conductor (klient.Config.AdminPort).
const clientAdminPort = "7444"

// afterPair finishes a host paired from the Computers page: it waits for the
// host agent and connects the logging to socd if socd is running (ADR 0009).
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
	if err == nil {
		// The new host may pass by the web application firewall too.
		if gerr := env.syncGuards(ctx, s); gerr != nil {
			env.hostNotes.set(host, "paired, but it could not be told who may pass by the web application firewall: "+gerr.Error()+". Run the step Web application firewall again.")
			return
		}
	}
	if err != nil {
		env.hostNotes.set(host, "paired, but the logs could not be connected to socd: "+err.Error()+". Run the step Logging and alerts again.")
		return
	}
	// The CCCP audit is connected if the CCCP server exists (ADR 0017).
	extra := ""
	if env.stepDone("cccp") {
		if err := env.cccpCap().ConnectHost(ctx, s, host); err != nil {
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

// pickHost asks which host a step should run on when more than one is
// paired, for example for Windows VMs or the backup store. With a single host
// it is that one, without asking. The answer is saved under questionID.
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

// computersAPI is the Computers page's API under /api/datorer.
func (env *Env) computersAPI(ctx context.Context, user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	env.computerProgramsAPI(mux, user)
	mux.HandleFunc("GET /api/datorer", func(w http.ResponseWriter, r *http.Request) {
		httpjson.Write(w, http.StatusOK, env.computers(r.Context()))
	})
	mux.HandleFunc("POST /api/datorer/vardar", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Addr string `json:"addr"`
			Code string `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		name, err := env.pairWith(r.Context(), body.Addr, body.Code)
		if err != nil {
			httpjson.Write(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		env.hostNotes.set(name, "paired, waiting for the host agent to start")
		go env.afterPair(ctx, name)
		httpjson.Write(w, http.StatusCreated, map[string]string{"name": name})
	})
	// The administrator password and BitLocker key for a computer (ADR 0016).
	mux.HandleFunc("GET /api/datorer/klienter/{id}/hemligheter", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validClientID.MatchString(id) {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid computer"})
			return
		}
		var sec []clientapi.Escrow
		if err := env.clientGet(r.Context(), "/v1/klienter/"+id+"/hemligheter", &sec); err != nil {
			httpjson.Write(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, sec)
	})
	// The conductor's own log (and the host agent's on the same machine),
	// so that a step that hangs can be followed from the GUI.
	mux.HandleFunc("GET /api/datorer/dirigent/logg", func(w http.ResponseWriter, r *http.Request) {
		lines, _ := strconv.Atoi(r.URL.Query().Get("rader"))
		if lines <= 0 || lines > 5000 {
			lines = 300
		}
		args := []string{"--no-pager", "-o", "short-iso", "-n", strconv.Itoa(lines), "-u", "ec-dirigent.service"}
		if env.SameMachine != nil {
			args = append(args, "-u", "ec-vardagent.service")
		}
		lctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(lctx, "journalctl", args...).Output()
		if err != nil {
			httpjson.Write(w, http.StatusBadGateway, map[string]string{"error": "could not read the log: " + err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, map[string]string{"text": string(out)})
	})
	mux.HandleFunc("GET /api/datorer/vardar/{host}/tjanster/{name}/logg", func(w http.ResponseWriter, r *http.Request) {
		c, err := env.Hosts.Client(r.PathValue("host"))
		if err != nil {
			httpjson.Write(w, http.StatusNotFound, map[string]string{"error": err.Error()})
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
			httpjson.Write(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, map[string]string{"text": text})
	})
	return mux
}
