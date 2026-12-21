package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/dirfile"
	"github.com/clbi/emergencycompany/internal/httpjson"
)

// Deviations (ADR 0022): checks that compare the real state with
// foretaget.yaml. The conductor never fixes anything itself; an administrator
// chooses Fix or Take into the repo on the Deviations page.

// deviationsFile is what the checks remember: the firewall's state when it was
// last as the plan set it up.
const deviationsFile = "avvikelser.json"

// The firewall's own tables (internal/services/firewall).
var firewallTables = []string{"inet ec_firewall", "ip ec_nat"}

// deviation is something in the environment that does not match the file.
type deviation struct {
	ID        string    `json:"id"`
	Check     string    `json:"kontroll"`
	Title     string    `json:"titel"`
	Detail    string    `json:"detalj,omitempty"`
	CanTakeIn bool      `json:"kanTaIn"`
	Found     time.Time `json:"hittad"`
	fix       func(ctx context.Context) error
	takeIn    func(f *company.Description)
}

// deviationState is the checks' state.
type deviationState struct {
	mu     sync.Mutex
	list   map[string]*deviation
	last   time.Time
	errs   []string
	baseFW map[string]string // host -> the firewall's fingerprint
}

type deviationFile struct {
	Firewall map[string]string `json:"brandvagg"`
}

func (m *envStore) loadDeviations() {
	m.deviations.mu.Lock()
	defer m.deviations.mu.Unlock()
	if m.deviations.list == nil {
		m.deviations.list = map[string]*deviation{}
	}
	if m.deviations.baseFW != nil {
		return
	}
	m.deviations.baseFW = map[string]string{}
	if b, err := os.ReadFile(filepath.Join(m.env.StateDir, deviationsFile)); err == nil {
		var f deviationFile
		if json.Unmarshal(b, &f) == nil && f.Firewall != nil {
			m.deviations.baseFW = f.Firewall
		}
	}
}

// forgetFirewall makes the next check take the firewall's rules as the
// correct ones.
func (m *envStore) forgetFirewall() {
	if m == nil {
		return
	}
	m.loadDeviations()
	m.deviations.mu.Lock()
	defer m.deviations.mu.Unlock()
	m.deviations.baseFW = map[string]string{}
	m.saveDeviationsLocked()
}

func (m *envStore) saveDeviationsLocked() {
	b, _ := json.MarshalIndent(deviationFile{Firewall: m.deviations.baseFW}, "", "  ")
	if err := os.WriteFile(filepath.Join(m.env.StateDir, deviationsFile), b, 0o600); err != nil {
		m.log.Warn("the checks' state could not be saved", "error", err)
	}
}

// RunDeviations runs the checks every hour and after every reconciliation.
func (m *envStore) RunDeviations(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.checkNow:
		case <-time.After(time.Hour):
		}
		m.checkDeviations(ctx)
	}
}

// CheckSoon asks the checks to run now, for example after a reconciliation.
func (m *envStore) CheckSoon() {
	select {
	case m.checkNow <- struct{}{}:
	default:
	}
}

// checkDeviations runs all checks. New deviations are logged, so socd raises
// an alert (the rule ec-avvikelse).
func (m *envStore) checkDeviations(ctx context.Context) {
	m.loadDeviations()
	f, head, err := m.current(ctx)
	if err != nil || head == "" {
		return
	}
	var found []*deviation
	var fel []string
	for _, k := range m.defaultChecks() {
		a, err := k.check(ctx, f)
		if err != nil {
			fel = append(fel, k.name+": "+err.Error())
			continue
		}
		found = append(found, a...)
	}
	now := m.now()
	m.deviations.mu.Lock()
	next := map[string]*deviation{}
	var nya []*deviation
	for _, a := range found {
		if old, ok := m.deviations.list[a.ID]; ok {
			a.Found = old.Found
		} else {
			a.Found = now
			nya = append(nya, a)
		}
		next[a.ID] = a
	}
	m.deviations.list, m.deviations.last, m.deviations.errs = next, now, fel
	m.deviations.mu.Unlock()
	for _, a := range nya {
		m.log.Warn("deviation", "check", a.Check, "id", a.ID, "description", a.Title)
	}
}

// check is a check of a part of the environment.
type check struct {
	name  string
	check func(ctx context.Context, f *company.Description) ([]*deviation, error)
}

func (m *envStore) defaultChecks() []check {
	if m.checks != nil {
		return m.checks
	}
	ks := []check{{"directory", m.checkDirectory}}
	if m.env.Hosts != nil {
		ks = append(ks, check{"firewall", m.checkFirewall}, check{"network", m.checkNetwork},
			check{"services", m.checkServices}, check{"dns", m.checkDNS})
	}
	return ks
}

// checkDirectory compares the directory's users and groups with the file.
func (m *envStore) checkDirectory(ctx context.Context, f *company.Description) ([]*deviation, error) {
	if m.env.Directory == nil || (m.env.stepPending("anvandare")) {
		return nil, nil
	}
	d, err := m.env.Directory.Directory()
	if err != nil {
		return nil, nil
	}
	// The directory described as in the file.
	real := company.New()
	if real.Groups, real.Users, err = dirfile.Read(ctx, d); err != nil {
		return nil, err
	}
	want := company.New()
	want.Groups, want.Users = f.Groups, dirfile.Wanted(f)
	var out []*deviation
	for _, c := range company.Diff(want, real) {
		key := strings.TrimPrefix(strings.TrimPrefix(c.Path, "anvandare."), "grupper.")
		isUser := strings.HasPrefix(c.Path, "anvandare.")
		var realU *company.User
		var realG *company.Group
		for i := range real.Users {
			if isUser && real.Users[i].Username == key {
				realU = &real.Users[i]
			}
		}
		for i := range real.Groups {
			if !isUser && real.Groups[i].Name == key {
				realG = &real.Groups[i]
			}
		}
		a := &deviation{ID: "katalogen/" + c.Path, Check: "directory", CanTakeIn: true,
			Title:  "Directory: " + lowerFirst(c.Description) + " (not so in foretaget.yaml)",
			Detail: "Someone has changed the directory behind the conductor's back. Fix makes the directory match the file; Take into repo writes the directory's state into the file.",
			fix: func(context.Context) error {
				return m.env.rerun([]string{"anvandare"})
			}}
		ru, rg := realU, realG
		a.takeIn = func(f *company.Description) {
			if isUser {
				f.Users = slices.DeleteFunc(f.Users, func(x company.User) bool { return x.Username == key })
				if ru != nil {
					f.Users = append(f.Users, *ru)
					// Groups the user is a member of must exist in the file.
					for _, g := range ru.Groups {
						if !slices.ContainsFunc(f.Groups, func(x company.Group) bool { return x.Name == g }) {
							f.Groups = append(f.Groups, company.Group{Name: g})
						}
					}
				}
				return
			}
			f.Groups = slices.DeleteFunc(f.Groups, func(x company.Group) bool { return x.Name == key })
			if rg != nil {
				f.Groups = append(f.Groups, *rg)
			} else {
				for i := range f.Users {
					f.Users[i].Groups = slices.DeleteFunc(f.Users[i].Groups, func(g string) bool { return g == key })
				}
			}
		}
		out = append(out, a)
	}
	return out, nil
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	return strings.ToLower(string(r[0])) + string(r[1:])
}

// routerHost is the host where the firewall and DNS run.
func (env *Env) routerHost() (string, *agentapi.Client, error) {
	if env.Hosts == nil {
		return "", nil, fmt.Errorf("no hosts registered")
	}
	return env.backupHost()
}

// fingerprint is a fingerprint of the firewall's own tables.
func fingerprint(fw agentapi.Firewall) (string, []string) {
	h := sha256.New()
	var names []string
	for _, want := range firewallTables {
		for _, t := range fw.Tables {
			if t.Family+" "+t.Name == want {
				h.Write([]byte(t.Family + " " + t.Name + "\n" + t.Rules + "\n"))
				names = append(names, want)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), names
}

// checkFirewall compares the firewall on the router host with the file and
// with how its tables were when the firewall was last set up by the plan.
// Every opening in brandvagg.oppna must be in the firewall; other changes are
// found with a fingerprint that is saved as the correct one the first time.
func (m *envStore) checkFirewall(ctx context.Context, f *company.Description) ([]*deviation, error) {
	if m.env.stepPending("router") {
		return nil, nil
	}
	host, c, err := m.env.routerHost()
	if err != nil {
		return nil, nil
	}
	fw, err := c.Firewall(ctx)
	if err != nil {
		return nil, fmt.Errorf("the host %s: %w", host, err)
	}
	out := m.missingOpenings(host, fw, f)
	fp, names := fingerprint(fw)
	m.deviations.mu.Lock()
	base, ok := m.deviations.baseFW[host]
	if !ok {
		m.deviations.baseFW[host] = fp
		m.saveDeviationsLocked()
	}
	m.deviations.mu.Unlock()
	if !ok || base == fp {
		return out, nil
	}
	detail := "The rules in the firewall's tables (" + strings.Join(firewallTables, ", ") + ") have changed since the plan set them up."
	if len(names) < len(firewallTables) {
		detail = "One of the firewall's tables (" + strings.Join(firewallTables, ", ") + ") is missing."
	}
	return append(out, &deviation{ID: "brandvaggen/" + host, Check: "firewall",
		Title:  "The firewall on " + host + " has been changed behind the conductor's back",
		Detail: detail + " Fix restarts the firewall so that it gets the rules from foretaget.yaml again.",
		fix: func(ctx context.Context) error {
			if _, err := c.Restart(ctx, "brandvagg"); err != nil {
				return err
			}
			// The firewall puts in the rules when it starts.
			deadline := time.Now().Add(30 * time.Second)
			for {
				fw, err := c.Firewall(ctx)
				if err == nil {
					if fp2, n := fingerprint(fw); len(n) == len(firewallTables) {
						m.deviations.mu.Lock()
						m.deviations.baseFW[host] = fp2
						m.saveDeviationsLocked()
						m.deviations.mu.Unlock()
						return nil
					}
				}
				if time.Now().After(deadline) {
					return errors.New("the firewall did not come back up")
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(m.poll):
				}
			}
		}}), nil
}

// missingOpenings are the openings in the file's brandvagg.oppna that the
// firewall's rules on the router host do not accept. Fix runs the router step
// again, which gives the firewall the openings from the file.
func (m *envStore) missingOpenings(host string, fw agentapi.Firewall, f *company.Description) []*deviation {
	if f == nil {
		return nil
	}
	var rules string
	for _, t := range fw.Tables {
		if t.Family+" "+t.Name == firewallTables[0] {
			rules = t.Rules
		}
	}
	var out []*deviation
	for _, p := range f.Firewall.Open {
		// nft lists the rule as "... tcp dport 443 accept" (or "th dport").
		re := regexp.MustCompile(`\b(?:` + regexp.QuoteMeta(p.Proto) + `|th) dport ` + strconv.Itoa(p.Port) + `\b[^\n]*\baccept\b`)
		if re.MatchString(rules) {
			continue
		}
		out = append(out, &deviation{ID: fmt.Sprintf("brandvaggen/%s/%s-%d", host, p.Proto, p.Port), Check: "firewall",
			Title:  fmt.Sprintf("foretaget.yaml opens %s port %d, but the firewall on %s does not", p.Proto, p.Port, host),
			Detail: "Fix runs the router step again, so that the firewall gets the openings from foretaget.yaml.",
			fix: func(context.Context) error {
				return m.env.rerun([]string{"router"})
			}})
	}
	return out
}

// checkNetwork compares the router host's network cards with the file: the
// LAN card (natverk.lan) is up and has the router's address and the
// services' addresses in natverk.subnat, and the WAN card (natverk.wan)
// exists. The firewall service sets the LAN card's addresses when it starts.
// The address of a service that the file places on another host must not be
// on the router (ADR 0024).
func (m *envStore) checkNetwork(ctx context.Context, f *company.Description) ([]*deviation, error) {
	if m.env.stepPending("router") || f.Network.Subnet == "" || strings.TrimSpace(f.Network.LAN) == "" {
		return nil, nil
	}
	ap, err := conductor.PlanAddresses(f.Network.Subnet)
	if err != nil {
		return nil, err
	}
	host, c, err := m.env.routerHost()
	if err != nil {
		return nil, nil
	}
	info, err := c.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("the host %s: %w", host, err)
	}
	cards := map[string]agentapi.Interface{}
	for _, i := range info.Interfaces {
		cards[i.Name] = i
	}
	var problems []string
	lan := nameOf(f.Network.LAN)
	if card, ok := cards[lan]; !ok {
		problems = append(problems, "the LAN card "+lan+" is missing")
	} else {
		if !card.Up {
			problems = append(problems, "the LAN card "+lan+" is down")
		}
		bits := ap.Subnet.Bits()
		// Services that the file places on another host have their address there (ADR 0024).
		away := map[conductor.ServiceName]string{}
		placed := f.Placement()
		for _, mv := range movables {
			if h := placed[mv.name]; h != "" && h != host {
				away[mv.address] = h
			}
		}
		want := []string{netip.PrefixFrom(ap.Router, bits).String()}
		var missing, extra []string
		for _, n := range conductor.ServiceNames {
			a := netip.PrefixFrom(ap.Services[n], bits).String()
			if h, ok := away[n]; ok {
				if slices.Contains(card.Addresses, a) {
					extra = append(extra, a+" (belongs to "+h+")")
				}
				continue
			}
			want = append(want, a)
		}
		for _, w := range want {
			if !slices.Contains(card.Addresses, w) {
				missing = append(missing, w)
			}
		}
		if len(missing) > 0 {
			problems = append(problems, fmt.Sprintf("the LAN card %s lacks %s", lan, strings.Join(missing, ", ")))
		}
		if len(extra) > 0 {
			problems = append(problems, fmt.Sprintf("the LAN card %s still has %s", lan, strings.Join(extra, ", ")))
		}
	}
	if w := strings.TrimSpace(f.Network.WAN); w != "" {
		if _, ok := cards[nameOf(w)]; !ok {
			problems = append(problems, "the WAN card "+nameOf(w)+" is missing")
		}
	}
	if len(problems) == 0 {
		return nil, nil
	}
	return []*deviation{{ID: "natverket/" + host, Check: "network",
		Title:  "The network on " + host + " does not match foretaget.yaml",
		Detail: strings.ToUpper(problems[0][:1]) + strings.Join(problems, "; ")[1:] + ". Fix restarts the firewall, which sets the LAN card's addresses again. A missing card needs a person at the host.",
		fix: func(ctx context.Context) error {
			_, err := c.Restart(ctx, "brandvagg")
			return err
		}}}, nil
}

// checkServices looks for services that are not running on the hosts.
func (m *envStore) checkServices(ctx context.Context, _ *company.Description) ([]*deviation, error) {
	var out []*deviation
	var errs []error
	for _, h := range m.env.Hosts.List() {
		c, err := m.env.Hosts.Client(h.Name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		list, err := c.List(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("the host %s: %w", h.Name, err))
			continue
		}
		for _, w := range list {
			if w.Kind == agentapi.VM || w.State == agentapi.Running {
				continue
			}
			name := w.Name
			out = append(out, &deviation{ID: "tjanst/" + h.Name + "/" + name, Check: "services",
				Title:  fmt.Sprintf("The service %s on %s is not running (%s)", name, h.Name, w.State),
				Detail: strings.TrimSpace(w.Detail + " Fix restarts the service."),
				fix: func(ctx context.Context) error {
					_, err := c.Restart(ctx, name)
					return err
				}})
		}
	}
	return out, errors.Join(errs...)
}

// checkDNS asks the company's DNS for the own records in the file.
func (m *envStore) checkDNS(ctx context.Context, f *company.Description) ([]*deviation, error) {
	if len(f.DNS.Records) == 0 || f.Network.Subnet == "" || f.Company.Domain == "" ||
		(m.env.stepPending("dns")) {
		return nil, nil
	}
	plan, err := conductor.PlanAddresses(f.Network.Subnet)
	if err != nil {
		return nil, err
	}
	server := net.JoinHostPort(plan.Router.String(), "53")
	if m.dnsServer != "" {
		server = m.dnsServer
	}
	var out []*deviation
	for _, p := range f.DNS.Records {
		typ, ok := mdns.StringToType[p.Type]
		if !ok {
			continue
		}
		name := p.Name
		if !strings.HasSuffix(name, ".") {
			name += "." + f.Company.Domain + "."
		}
		q := new(mdns.Msg)
		q.SetQuestion(mdns.Fqdn(name), typ)
		cl := &mdns.Client{Timeout: 3 * time.Second}
		r, _, err := cl.ExchangeContext(ctx, q, server)
		if err != nil {
			return out, fmt.Errorf("DNS is not responding: %w", err)
		}
		found := false
		for _, rr := range r.Answer {
			if rr.Header().Rrtype == typ && strings.Contains(rr.String(), strings.TrimSuffix(p.Value, ".")) {
				found = true
			}
		}
		if !found {
			out = append(out, &deviation{ID: "dns/" + p.Name + " " + p.Type, Check: "dns",
				Title:  fmt.Sprintf("The DNS record %s %s %s is not in the company DNS", p.Name, p.Type, p.Value),
				Detail: "Fix runs the DNS step again and restarts DNS.",
				fix: func(ctx context.Context) error {
					if err := m.env.rerun([]string{"dns"}); err != nil {
						return err
					}
					if _, c, err := m.env.routerHost(); err == nil {
						_, err = c.Restart(ctx, "dns")
						return err
					}
					return nil
				}})
		}
	}
	return out, nil
}

// errNoPlan is returned when steps should be rerun before the plan exists.
var errNoPlan = errors.New("the plan is not running")

// fix fixes a deviation so the environment becomes as in the file.
func (m *envStore) fix(ctx context.Context, id string) error {
	m.deviations.mu.Lock()
	a := m.deviations.list[id]
	m.deviations.mu.Unlock()
	if a == nil {
		return errors.New("the deviation no longer exists")
	}
	if a.fix == nil {
		return errors.New("the deviation cannot be fixed automatically")
	}
	if err := a.fix(ctx); err != nil {
		return err
	}
	m.log.Info("deviation fixed", "id", id)
	m.deviations.mu.Lock()
	delete(m.deviations.list, id)
	m.deviations.mu.Unlock()
	return nil
}

// takeIn writes the real state into the file as a commit.
func (m *envStore) takeIn(ctx context.Context, id string, who company.Author) (string, error) {
	m.deviations.mu.Lock()
	a := m.deviations.list[id]
	m.deviations.mu.Unlock()
	if a == nil {
		return "", errors.New("the deviation no longer exists")
	}
	if a.takeIn == nil {
		return "", errors.New("this state cannot be described in foretaget.yaml; choose Fix")
	}
	// The environment already has that state, so the commit is reconciled.
	c, err := m.editMain(ctx, who, true, func(cur []byte) ([]byte, string, error) {
		f, err := company.Parse(cur)
		if err != nil {
			return nil, "", err
		}
		next := f.Copy()
		a.takeIn(next)
		b, err := next.Marshal()
		return b, "Take into the repo: " + lowerFirst(strings.SplitN(company.CommitMessage(company.Diff(f, next)), "\n", 2)[0]), err
	})
	if err != nil {
		return "", err
	}
	m.deviations.mu.Lock()
	delete(m.deviations.list, id)
	m.deviations.mu.Unlock()
	m.KickRemote()
	m.log.Info("deviation taken into the repo", "id", id, "commit", c[:12])
	return c, nil
}

// deviationsAPI is the Deviations page's API.
func (m *envStore) deviationsAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("GET /api/miljo/avvikelser", func(w http.ResponseWriter, _ *http.Request) {
		m.deviations.mu.Lock()
		list := make([]deviation, 0, len(m.deviations.list))
		for _, a := range m.deviations.list {
			list = append(list, *a)
		}
		out := map[string]any{"senast": m.deviations.last, "fel": nonNil(m.deviations.errs)}
		m.deviations.mu.Unlock()
		slices.SortFunc(list, func(a, b deviation) int { return strings.Compare(a.ID, b.ID) })
		out["lista"] = list
		httpjson.Write(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/miljo/avvikelser/kontrollera", func(w http.ResponseWriter, r *http.Request) {
		m.checkDeviations(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	act := func(fn func(r *http.Request, id string) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.ID == "" {
				httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
				return
			}
			if err := fn(r, body.ID); err != nil {
				httpjson.Write(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
	mux.HandleFunc("POST /api/miljo/avvikelser/ratta", act(func(r *http.Request, id string) error {
		return m.fix(r.Context(), id)
	}))
	mux.HandleFunc("POST /api/miljo/avvikelser/ta-in", act(func(r *http.Request, id string) error {
		_, err := m.takeIn(r.Context(), id, m.author(user(r)))
		return err
	}))
}
