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
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// Deviations (ADR 0022): checks that compare the real state with
// foretaget.yaml. The conductor never fixes anything itself; an administrator
// chooses Fix or Take into the repo on the Deviations page.

// avvikelserFil is what the checks remember: the firewall's state when it was
// last as the plan set it up.
const avvikelserFil = "avvikelser.json"

// The firewall's own tables (internal/services/firewall).
var firewallTables = []string{"inet ec_firewall", "ip ec_nat"}

// avvikelse is something in the environment that does not match the file.
type avvikelse struct {
	ID       string    `json:"id"`
	Kontroll string    `json:"kontroll"`
	Titel    string    `json:"titel"`
	Detalj   string    `json:"detalj,omitempty"`
	KanTaIn  bool      `json:"kanTaIn"`
	Hittad   time.Time `json:"hittad"`
	ratta    func(ctx context.Context) error
	taIn     func(f *miljo.Foretaget)
}

// avvikelseState is the checks' state.
type avvikelseState struct {
	mu     sync.Mutex
	lista  map[string]*avvikelse
	senast time.Time
	fel    []string
	baseFW map[string]string // host -> the firewall's fingerprint
}

type avvikelseFile struct {
	Brandvagg map[string]string `json:"brandvagg"`
}

func (m *miljoStore) loadAvvikelser() {
	m.drift.mu.Lock()
	defer m.drift.mu.Unlock()
	if m.drift.lista == nil {
		m.drift.lista = map[string]*avvikelse{}
	}
	if m.drift.baseFW != nil {
		return
	}
	m.drift.baseFW = map[string]string{}
	if b, err := os.ReadFile(filepath.Join(m.env.StateDir, avvikelserFil)); err == nil {
		var f avvikelseFile
		if json.Unmarshal(b, &f) == nil && f.Brandvagg != nil {
			m.drift.baseFW = f.Brandvagg
		}
	}
}

func (m *miljoStore) saveAvvikelserLocked() {
	b, _ := json.MarshalIndent(avvikelseFile{Brandvagg: m.drift.baseFW}, "", "  ")
	if err := os.WriteFile(filepath.Join(m.env.StateDir, avvikelserFil), b, 0o600); err != nil {
		m.log.Warn("the checks' state could not be saved", "error", err)
	}
}

// RunAvvikelser runs the checks every hour and after every reconciliation.
func (m *miljoStore) RunAvvikelser(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.checkNow:
		case <-time.After(time.Hour):
		}
		m.checkAvvikelser(ctx)
	}
}

// CheckSoon asks the checks to run now, for example after a reconciliation.
func (m *miljoStore) CheckSoon() {
	select {
	case m.checkNow <- struct{}{}:
	default:
	}
}

// checkAvvikelser runs all checks. New deviations are logged, so socd raises
// an alert (the rule ec-avvikelse).
func (m *miljoStore) checkAvvikelser(ctx context.Context) {
	m.loadAvvikelser()
	f, head, err := m.current(ctx)
	if err != nil || head == "" {
		return
	}
	var found []*avvikelse
	var fel []string
	for _, k := range m.kontroller() {
		a, err := k.check(ctx, f)
		if err != nil {
			fel = append(fel, k.name+": "+err.Error())
			continue
		}
		found = append(found, a...)
	}
	now := m.now()
	m.drift.mu.Lock()
	next := map[string]*avvikelse{}
	var nya []*avvikelse
	for _, a := range found {
		if old, ok := m.drift.lista[a.ID]; ok {
			a.Hittad = old.Hittad
		} else {
			a.Hittad = now
			nya = append(nya, a)
		}
		next[a.ID] = a
	}
	m.drift.lista, m.drift.senast, m.drift.fel = next, now, fel
	m.drift.mu.Unlock()
	for _, a := range nya {
		m.log.Warn("deviation", "check", a.Kontroll, "id", a.ID, "description", a.Titel)
	}
}

// kontroll is a check of a part of the environment.
type kontroll struct {
	name  string
	check func(ctx context.Context, f *miljo.Foretaget) ([]*avvikelse, error)
}

func (m *miljoStore) kontroller() []kontroll {
	if m.checks != nil {
		return m.checks
	}
	ks := []kontroll{{"directory", m.checkKatalog}}
	if m.env.Hosts != nil {
		ks = append(ks, kontroll{"firewall", m.checkBrandvagg}, kontroll{"network", m.checkNatverk},
			kontroll{"services", m.checkTjanster}, kontroll{"dns", m.checkDNS})
	}
	return ks
}

// checkKatalog compares the directory's users and groups with the file.
func (m *miljoStore) checkKatalog(ctx context.Context, f *miljo.Foretaget) ([]*avvikelse, error) {
	if m.env.Katalog == nil || (m.env.StepDone != nil && !m.env.StepDone("anvandare")) {
		return nil, nil
	}
	d, err := m.env.Katalog.Directory()
	if err != nil {
		return nil, nil
	}
	users, err := d.Users(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return nil, err
	}
	// The directory described as in the file.
	real := miljo.Ny()
	member := map[string][]string{}
	for _, g := range groups {
		real.Grupper = append(real.Grupper, miljo.Grupp{Namn: g.CN, Beskrivning: g.Description})
		for _, uid := range g.Members {
			member[uid] = append(member[uid], g.CN)
		}
	}
	for _, u := range users {
		real.Anvandare = append(real.Anvandare, fileUser(u, member[u.UID]))
	}
	want := miljo.Ny()
	want.Grupper, want.Anvandare = f.Grupper, f.Anvandare
	for i := range want.Anvandare {
		if want.Anvandare[i].Visningsnamn == "" {
			want.Anvandare[i].Visningsnamn = want.Anvandare[i].Fornamn + " " + want.Anvandare[i].Efternamn
		}
	}
	var out []*avvikelse
	for _, c := range miljo.Diff(want, real) {
		key := strings.TrimPrefix(strings.TrimPrefix(c.Sokvag, "anvandare."), "grupper.")
		isUser := strings.HasPrefix(c.Sokvag, "anvandare.")
		var realU *miljo.Anvandare
		var realG *miljo.Grupp
		for i := range real.Anvandare {
			if isUser && real.Anvandare[i].Anvandarnamn == key {
				realU = &real.Anvandare[i]
			}
		}
		for i := range real.Grupper {
			if !isUser && real.Grupper[i].Namn == key {
				realG = &real.Grupper[i]
			}
		}
		a := &avvikelse{ID: "katalogen/" + c.Sokvag, Kontroll: "directory", KanTaIn: true,
			Titel:  "Directory: " + lowerFirst(c.Beskrivning) + " (not so in foretaget.yaml)",
			Detalj: "Someone has changed the directory behind the conductor's back. Fix makes the directory match the file; Take into repo writes the directory's state into the file.",
			ratta: func(context.Context) error {
				return m.env.rerunSteps([]string{"anvandare"})
			}}
		ru, rg := realU, realG
		a.taIn = func(f *miljo.Foretaget) {
			if isUser {
				f.Anvandare = slices.DeleteFunc(f.Anvandare, func(x miljo.Anvandare) bool { return x.Anvandarnamn == key })
				if ru != nil {
					f.Anvandare = append(f.Anvandare, *ru)
					// Groups the user is a member of must exist in the file.
					for _, g := range ru.Grupper {
						if !slices.ContainsFunc(f.Grupper, func(x miljo.Grupp) bool { return x.Namn == g }) {
							f.Grupper = append(f.Grupper, miljo.Grupp{Namn: g})
						}
					}
				}
				return
			}
			f.Grupper = slices.DeleteFunc(f.Grupper, func(x miljo.Grupp) bool { return x.Namn == key })
			if rg != nil {
				f.Grupper = append(f.Grupper, *rg)
			} else {
				for i := range f.Anvandare {
					f.Anvandare[i].Grupper = slices.DeleteFunc(f.Anvandare[i].Grupper, func(g string) bool { return g == key })
				}
			}
		}
		out = append(out, a)
	}
	return out, nil
}

func fileUser(u ldap.User, groups []string) miljo.Anvandare {
	slices.Sort(groups)
	return miljo.Anvandare{Anvandarnamn: u.UID, Fornamn: u.GivenName, Efternamn: u.Surname, Visningsnamn: u.DisplayName,
		Epost: u.Mail, Avstangd: u.Disabled, Grupper: groups}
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

// checkBrandvagg compares the firewall on the router host with the file and
// with how its tables were when the firewall was last set up by the plan.
// Every opening in brandvagg.oppna must be in the firewall; other changes are
// found with a fingerprint that is saved as the correct one the first time.
func (m *miljoStore) checkBrandvagg(ctx context.Context, f *miljo.Foretaget) ([]*avvikelse, error) {
	if m.env.StepDone != nil && !m.env.StepDone("router") {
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
	m.drift.mu.Lock()
	base, ok := m.drift.baseFW[host]
	if !ok {
		m.drift.baseFW[host] = fp
		m.saveAvvikelserLocked()
	}
	m.drift.mu.Unlock()
	if !ok || base == fp {
		return out, nil
	}
	detail := "The rules in the firewall's tables (" + strings.Join(firewallTables, ", ") + ") have changed since the plan set them up."
	if len(names) < len(firewallTables) {
		detail = "One of the firewall's tables (" + strings.Join(firewallTables, ", ") + ") is missing."
	}
	return append(out, &avvikelse{ID: "brandvaggen/" + host, Kontroll: "firewall",
		Titel:  "The firewall on " + host + " has been changed behind the conductor's back",
		Detalj: detail + " Fix restarts the firewall so that it gets the rules from foretaget.yaml again.",
		ratta: func(ctx context.Context) error {
			if _, err := c.Restart(ctx, "brandvagg"); err != nil {
				return err
			}
			// The firewall puts in the rules when it starts.
			deadline := time.Now().Add(30 * time.Second)
			for {
				fw, err := c.Firewall(ctx)
				if err == nil {
					if fp2, n := fingerprint(fw); len(n) == len(firewallTables) {
						m.drift.mu.Lock()
						m.drift.baseFW[host] = fp2
						m.saveAvvikelserLocked()
						m.drift.mu.Unlock()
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
func (m *miljoStore) missingOpenings(host string, fw agentapi.Firewall, f *miljo.Foretaget) []*avvikelse {
	if f == nil {
		return nil
	}
	var rules string
	for _, t := range fw.Tables {
		if t.Family+" "+t.Name == firewallTables[0] {
			rules = t.Rules
		}
	}
	var out []*avvikelse
	for _, p := range f.Brandvagg.Oppna {
		// nft lists the rule as "... tcp dport 443 accept" (or "th dport").
		re := regexp.MustCompile(`\b(?:` + regexp.QuoteMeta(p.Proto) + `|th) dport ` + strconv.Itoa(p.Port) + `\b[^\n]*\baccept\b`)
		if re.MatchString(rules) {
			continue
		}
		out = append(out, &avvikelse{ID: fmt.Sprintf("brandvaggen/%s/%s-%d", host, p.Proto, p.Port), Kontroll: "firewall",
			Titel:  fmt.Sprintf("foretaget.yaml opens %s port %d, but the firewall on %s does not", p.Proto, p.Port, host),
			Detalj: "Fix runs the router step again, so that the firewall gets the openings from foretaget.yaml.",
			ratta: func(context.Context) error {
				return m.env.rerunSteps([]string{"router"})
			}})
	}
	return out
}

// checkNatverk compares the router host's network cards with the file: the
// LAN card (natverk.lan) is up and has the router's address and the
// services' addresses in natverk.subnat, and the WAN card (natverk.wan)
// exists. The firewall service sets the LAN card's addresses when it starts.
// The address of a service that the file places on another host must not be
// on the router (ADR 0024).
func (m *miljoStore) checkNatverk(ctx context.Context, f *miljo.Foretaget) ([]*avvikelse, error) {
	if (m.env.StepDone != nil && !m.env.StepDone("router")) || f.Natverk.Subnat == "" || strings.TrimSpace(f.Natverk.LAN) == "" {
		return nil, nil
	}
	ap, err := conductor.PlanAddresses(f.Natverk.Subnat)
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
	lan := nameOf(f.Natverk.LAN)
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
	if w := strings.TrimSpace(f.Natverk.WAN); w != "" {
		if _, ok := cards[nameOf(w)]; !ok {
			problems = append(problems, "the WAN card "+nameOf(w)+" is missing")
		}
	}
	if len(problems) == 0 {
		return nil, nil
	}
	return []*avvikelse{{ID: "natverket/" + host, Kontroll: "network",
		Titel:  "The network on " + host + " does not match foretaget.yaml",
		Detalj: strings.ToUpper(problems[0][:1]) + strings.Join(problems, "; ")[1:] + ". Fix restarts the firewall, which sets the LAN card's addresses again. A missing card needs a person at the host.",
		ratta: func(ctx context.Context) error {
			_, err := c.Restart(ctx, "brandvagg")
			return err
		}}}, nil
}

// checkTjanster looks for services that are not running on the hosts.
func (m *miljoStore) checkTjanster(ctx context.Context, _ *miljo.Foretaget) ([]*avvikelse, error) {
	var out []*avvikelse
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
			out = append(out, &avvikelse{ID: "tjanst/" + h.Name + "/" + name, Kontroll: "services",
				Titel:  fmt.Sprintf("The service %s on %s is not running (%s)", name, h.Name, w.State),
				Detalj: strings.TrimSpace(w.Detail + " Fix restarts the service."),
				ratta: func(ctx context.Context) error {
					_, err := c.Restart(ctx, name)
					return err
				}})
		}
	}
	return out, errors.Join(errs...)
}

// checkDNS asks the company's DNS for the own records in the file.
func (m *miljoStore) checkDNS(ctx context.Context, f *miljo.Foretaget) ([]*avvikelse, error) {
	if len(f.DNS.Poster) == 0 || f.Natverk.Subnat == "" || f.Foretag.Doman == "" ||
		(m.env.StepDone != nil && !m.env.StepDone("dns")) {
		return nil, nil
	}
	plan, err := conductor.PlanAddresses(f.Natverk.Subnat)
	if err != nil {
		return nil, err
	}
	server := net.JoinHostPort(plan.Router.String(), "53")
	if m.dnsServer != "" {
		server = m.dnsServer
	}
	var out []*avvikelse
	for _, p := range f.DNS.Poster {
		typ, ok := mdns.StringToType[p.Typ]
		if !ok {
			continue
		}
		name := p.Namn
		if !strings.HasSuffix(name, ".") {
			name += "." + f.Foretag.Doman + "."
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
			if rr.Header().Rrtype == typ && strings.Contains(rr.String(), strings.TrimSuffix(p.Varde, ".")) {
				found = true
			}
		}
		if !found {
			out = append(out, &avvikelse{ID: "dns/" + p.Namn + " " + p.Typ, Kontroll: "dns",
				Titel:  fmt.Sprintf("The DNS record %s %s %s is not in the company DNS", p.Namn, p.Typ, p.Varde),
				Detalj: "Fix runs the DNS step again and restarts DNS.",
				ratta: func(ctx context.Context) error {
					if err := m.env.rerunSteps([]string{"dns"}); err != nil {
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

// rerunSteps reruns steps in the plan.
func (env *Env) rerunSteps(ids []string) error {
	if env.Rerun == nil {
		return errors.New("the plan is not running")
	}
	return env.Rerun(ids)
}

// ratta fixes a deviation so the environment becomes as in the file.
func (m *miljoStore) ratta(ctx context.Context, id string) error {
	m.drift.mu.Lock()
	a := m.drift.lista[id]
	m.drift.mu.Unlock()
	if a == nil {
		return errors.New("the deviation no longer exists")
	}
	if a.ratta == nil {
		return errors.New("the deviation cannot be fixed automatically")
	}
	if err := a.ratta(ctx); err != nil {
		return err
	}
	m.log.Info("deviation fixed", "id", id)
	m.drift.mu.Lock()
	delete(m.drift.lista, id)
	m.drift.mu.Unlock()
	return nil
}

// taIn writes the real state into the file as a commit.
func (m *miljoStore) taIn(ctx context.Context, id string, who miljo.Forfattare) (string, error) {
	m.drift.mu.Lock()
	a := m.drift.lista[id]
	m.drift.mu.Unlock()
	if a == nil {
		return "", errors.New("the deviation no longer exists")
	}
	if a.taIn == nil {
		return "", errors.New("this state cannot be described in foretaget.yaml; choose Fix")
	}
	m.mu.Lock()
	head, err := m.repo.Head(ctx, miljo.Gren)
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	f, err := m.repo.Load(ctx, head)
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	next := f.Kopia()
	a.taIn(next)
	b, err := next.Marshal()
	if err == nil {
		_, err = miljo.Parse(b)
	}
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	avst, _ := m.repo.Head(ctx, miljo.Avstamd)
	c, err := m.repo.Commit(ctx, miljo.Gren, head, b, who, "Take into the repo: "+lowerFirst(strings.SplitN(miljo.Meddelande(miljo.Diff(f, next)), "\n", 2)[0]), m.now())
	if err == nil && avst == head {
		// The environment already has that state, so the commit is reconciled.
		err = m.repo.SetRef(ctx, miljo.Avstamd, c)
	}
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	m.drift.mu.Lock()
	delete(m.drift.lista, id)
	m.drift.mu.Unlock()
	m.KickRemote()
	m.log.Info("deviation taken into the repo", "id", id, "commit", c[:12])
	return c, nil
}

// avvikelserAPI is the Deviations page's API.
func (m *miljoStore) avvikelserAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("GET /api/miljo/avvikelser", func(w http.ResponseWriter, _ *http.Request) {
		m.drift.mu.Lock()
		list := make([]avvikelse, 0, len(m.drift.lista))
		for _, a := range m.drift.lista {
			list = append(list, *a)
		}
		out := map[string]any{"senast": m.drift.senast, "fel": nonNil(m.drift.fel)}
		m.drift.mu.Unlock()
		slices.SortFunc(list, func(a, b avvikelse) int { return strings.Compare(a.ID, b.ID) })
		out["lista"] = list
		writeJSONResponse(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/miljo/avvikelser/kontrollera", func(w http.ResponseWriter, r *http.Request) {
		m.checkAvvikelser(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	act := func(fn func(r *http.Request, id string) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.ID == "" {
				writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
				return
			}
			if err := fn(r, body.ID); err != nil {
				writeJSONResponse(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
	mux.HandleFunc("POST /api/miljo/avvikelser/ratta", act(func(r *http.Request, id string) error {
		return m.ratta(r.Context(), id)
	}))
	mux.HandleFunc("POST /api/miljo/avvikelser/ta-in", act(func(r *http.Request, id string) error {
		_, err := m.taIn(r.Context(), id, m.author(user(r)))
		return err
	}))
}
