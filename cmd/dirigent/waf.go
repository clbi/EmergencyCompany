package main

// The web application firewall in front of the web services and the own apps
// (ADR 0035): SelfImprovingWAF on an address of its own, controlled from socd.
// The names in the DNS go to it, and the guard on the hosts and the secret in
// the app proxies close the way past it. The conductor and the containers still
// go straight to the services.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/waf"
)

const (
	wafStepID   = "waf"
	wafWorkload = "waf"
	// wafActiveFile exists while the names in the DNS go to the WAF.
	wafActiveFile = "waf-active"
	// wafTokenSecret is socd's token for the WAF's admin API, and
	// wafHeaderSecret what the WAF shows the app proxies.
	wafTokenSecret  = "waf.token"
	wafHeaderSecret = "waf.header"
)

// wafMu is held while the WAF, the app proxies behind it and the DNS are
// changed together. The WAF's step and the apps' can run at the same time.
var wafMu sync.Mutex

// wafWait is how long the conductor waits for the WAF to answer. A variable for the tests.
var wafWait = 2 * time.Minute

// wafHTTPS is where the conductor checks that the WAF passes requests on. A
// variable for the tests.
var wafHTTPS = func(ip string) string { return net.JoinHostPort(ip, "443") }

func wafSteps(env *Env) []plan.Step {
	return []plan.Step{{ID: wafStepID, Title: "Web application firewall (SelfImprovingWAF)", DependsOn: []string{"idp", "socd"},
		Reads: []string{"waf"}, Run: env.wafStep}}
}

// wafSettings is what the company description says about the WAF.
// Before there is one, everything is protected.
func (env *Env) wafSettings(ctx context.Context) (company.WAF, error) {
	if env.Env == nil {
		return company.WAF{}, nil
	}
	f, _, err := env.Env.current(ctx)
	if err != nil {
		return company.WAF{}, fmt.Errorf("the environment repo cannot be read: %w", err)
	}
	if f == nil {
		return company.WAF{}, nil
	}
	return f.WAF, nil
}

// wafActive says whether the names in the DNS go to the WAF. They do from when
// it has been seen to work until it is turned off.
func (env *Env) wafActive() bool {
	_, err := os.Stat(filepath.Join(env.StateDir, wafActiveFile))
	return err == nil
}

func (env *Env) setWAFActive(on bool) error {
	path := filepath.Join(env.StateDir, wafActiveFile)
	if on {
		return os.WriteFile(path, nil, 0o600)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// wafToken gives a secret of at least 32 characters, which both the WAF and
// socd ask for.
func (env *Env) wafToken(name string) (string, error) {
	return env.Secrets.get(name, func() (string, error) {
		a, err := conductor.RandomSecret()
		if err != nil {
			return "", err
		}
		b, err := conductor.RandomSecret()
		return a + b, err
	})
}

// appSecret is what a request to the app must show, or empty when the app is
// not behind the WAF.
func (env *Env) appSecret(a company.App) (string, error) {
	if !a.BehindWAF() || !env.wafActive() {
		return "", nil
	}
	return env.wafToken(wafHeaderSecret)
}

// passwords are the usual names of password fields. A good password can look
// like an attack.
var passwords = []string{"password", "new_password", "current_password", "json.password", "json.newPassword", "json.currentPassword",
	"json.new_password", "json.current_password"}

// files is how programs send files that are not in a form.
var files = []string{"application/octet-stream"}

// wafService is what the WAF needs to know about a built-in service.
type wafService struct {
	title string
	app   waf.App
}

// wafServices are the services in company.WAFServices.
var wafServices = map[string]wafService{
	"id":       {"Sign-in", waf.App{FreeText: passwords, NoExamples: true}},
	"valv":     {"Vault", waf.App{FreeText: []string{"json.value", "json.note", "json.title", "json.username", "json.url"}, NoExamples: true}},
	"intranet": {"Intranet", waf.App{}},
	// Only files are large, and they have a limit of their own. The endpoint is
	// a browser maker's address for notifications, with random characters. The
	// chat itself checks whose it is.
	"chatt": {"Chat", waf.App{MaxBodyMB: 1, NoExamples: true,
		Uploads:  []waf.Upload{{Path: "/api/files", Types: files}},
		FreeText: []string{"json.text", "json.name", "json.topic", "json.endpoint", "name"}}},
	// Git packs its requests (920450 refuses Content-Encoding), has .git in its
	// addresses (930130) and sends the repository's content. The Git server only
	// takes in forms and JSON on its pages.
	"git": {"Git", waf.App{MaxBodyMB: 110, ExceptRules: []int{920450, 930130},
		Uploads: []waf.Upload{{Types: append([]string{"application/x-git-upload-pack-request", "application/x-git-receive-pack-request"}, files...)}},
		FreeText: append([]string{"content", "title", "text", "description", "body", "commit_summary", "commit_message",
			"json.content", "json.title", "json.text", "json.description", "json.body", "json.message"}, passwords...)}},
	"cccp": {"CCCP", waf.App{MaxBodyMB: 110}},
}

// ownFreeText are the fields for free text in our own apps, ProWiki and
// TootitHR. In apps the conductor does not know, only passwords are left out.
var ownFreeText = []string{"json.body", "json.content", "json.title", "json.description", "json.note", "json.notes", "json.comment",
	"json.question", "json.answer", "json.instructions", "json.signature", "json.template", "json.quote", "json.threat", "json.vulnerability",
	"json.treatmentPlan", "json.justification", "json.reason", "json.subject", "json.hrNotes", "json.managerNotes", "json.preparation", "json.progress"}

// wafApps are the services and own apps behind the WAF.
func (env *Env) wafApps(ctx context.Context, s *conductor.Site) ([]waf.App, error) {
	set, err := env.wafSettings(ctx)
	if err != nil {
		return nil, err
	}
	var out []waf.App
	for _, n := range company.WAFServices {
		a := wafServices[n].app
		name := conductor.ServiceName(n)
		a.Name, a.Domain, a.Mode = n, s.Name(name), set.ModeOf(n)
		a.Upstream = "https://" + net.JoinHostPort(s.Svc(name), "443")
		out = append(out, a)
	}
	apps, _, err := env.fileApps(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range apps {
		if !x.BehindWAF() {
			continue
		}
		ip, err := env.appHostIP(x, s.RouterHost)
		if err != nil {
			continue // the apps step says what is wrong
		}
		secret, err := env.wafToken(wafHeaderSecret)
		if err != nil {
			return nil, err
		}
		a := waf.App{Name: x.Name, Domain: x.Name + "." + s.Domain, Upstream: "https://" + net.JoinHostPort(ip, "443"), Mode: set.ModeOf(x.Name),
			Secret: secret, FreeText: passwords, ContentTypes: []string{"application/octet-stream", "text/plain"}, MaxBodyMB: 110, Scan: true}
		if strings.HasPrefix(x.Image, "ghcr.io/clbi/") {
			a.FreeText = slices.Concat(passwords, ownFreeText)
			// The import of employees in TootitHR.
			a.Uploads = []waf.Upload{{Path: "/api/v1/people/import", Types: files}}
		}
		out = append(out, a)
	}
	return out, nil
}

// wafSite is the site on the host that the WAF runs on.
func (env *Env) wafSite(ctx context.Context, s *conductor.Site) (*conductor.Site, error) {
	return env.siteOn(ctx, s, env.placementOf(ctx, s.RouterHost)[wafStepID])
}

// deployWAF starts the WAF on the site's host with the services and apps there
// are now. Nothing happens if it already runs with them.
func (env *Env) deployWAF(ctx context.Context, sc *plan.StepContext, s *conductor.Site) error {
	apps, err := env.wafApps(ctx, s)
	if err != nil {
		return err
	}
	token, err := env.wafToken(wafTokenSecret)
	if err != nil {
		return err
	}
	cfg := waf.Config{Address: s.Svc(conductor.SvcWAF), Host: s.Name(conductor.SvcWAF), Apps: apps,
		ACME:     "https://" + s.Name(conductor.SvcPKI) + "/acme/directory",
		Networks: []string{s.Addr.Subnet.String(), netip.MustParsePrefix(tunnelNet(s.Addr.Subnet)).Masked().String()}}
	files := map[string]string{"token": token + "\n"}
	for _, a := range apps {
		if files[a.Domain+".crt"], files[a.Domain+".key"], err = env.companyCert(ctx, s, "waf.app."+a.Name, a.Domain); err != nil {
			return err
		}
	}
	files["config.json"] = conductor.MustJSON(cfg)
	_, err = env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcWAF, What: "the web application firewall", CA: conductor.CompanyCA,
		Workload: agentapi.Workload{
			Name: wafWorkload, Service: "waf", HostNetwork: true, Data: true, Hosts: s.Hosts(conductor.SvcPKI),
			Inbound: &agentapi.Inbound{Ports: agentapi.TCP(80, 443, 9180)}, Files: files,
		},
	})
	return err
}

// waitWAF waits until the sign-in service answers through the WAF.
func (env *Env) waitWAF(ctx context.Context, s *conductor.Site) error {
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	tr := hc.Transport.(*http.Transport)
	tr.TLSClientConfig.Certificates, tr.TLSClientConfig.GetClientCertificate = nil, nil
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, wafHTTPS(s.Svc(conductor.SvcWAF)))
	}
	defer tr.CloseIdleConnections()
	if err := waitFor(ctx, wafWait, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Issuer()+"/.well-known/openid-configuration", nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		return nil
	}); err != nil {
		return withLog(ctx, s.Client, wafWorkload, fmt.Errorf("the sign-in service does not answer through the web application firewall: %w", err))
	}
	return nil
}

func (env *Env) wafStep(ctx context.Context, sc *plan.StepContext) error {
	wafMu.Lock()
	defer wafMu.Unlock()
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	router, err := env.siteOn(ctx, s, s.RouterHost)
	if err != nil {
		return err
	}
	set, err := env.wafSettings(ctx)
	if err != nil {
		return err
	}
	if !set.On() {
		return env.removeWAF(ctx, sc, s, router)
	}
	// An environment from before the WAF does not have its address yet.
	if s.Host == s.RouterHost && !holdsAddress(s.Info.Interfaces, s.Svc(conductor.SvcWAF)) {
		sc.Progress(0.05, "adding the address "+s.Svc(conductor.SvcWAF)+" to the router")
		if err := env.deployFirewall(ctx, sc, router); err != nil {
			return err
		}
	}
	sc.Progress(0.1, "starting the web application firewall on "+s.Svc(conductor.SvcWAF))
	if err := env.deployWAF(ctx, sc, s); err != nil {
		return err
	}
	sc.Progress(0.4, "checking that it passes requests on")
	if err := env.waitWAF(ctx, s); err != nil {
		return err
	}
	sc.Progress(0.5, "connecting it to socd")
	if err := env.connectSocd(ctx, sc, s); err != nil {
		return err
	}
	// From here on people come through the WAF. The file is first, so that
	// a DNS step at the same time gives the same answer.
	if err := env.setWAFActive(true); err != nil {
		return err
	}
	if err := env.routeWeb(ctx, sc, router); err != nil {
		return err
	}
	n := len(company.WAFServices)
	if apps, _, err := env.fileApps(ctx); err == nil {
		for _, a := range apps {
			if a.BehindWAF() {
				n++
			}
		}
	}
	sc.Progress(1, fmt.Sprintf("%d web services and apps are behind the web application firewall. See what it stops, approve its rules and block addresses in socd: https://%s/waf",
		n, s.Name(conductor.SvcSOC)))
	return nil
}

// routeWeb makes the DNS, the app proxies and the guards follow wafActive.
// Opened ways come before the DNS and closed ones after it, so that there is
// always a way in.
func (env *Env) routeWeb(ctx context.Context, sc *plan.StepContext, router *conductor.Site) error {
	proxies := func() error {
		sc.Progress(0.8, "setting up the proxies of the own apps")
		return env.redeployAppProxies(ctx, sc, router)
	}
	names := func() error {
		sc.Progress(0.7, "pointing the names in the DNS")
		return env.deployDNS(ctx, sc, router)
	}
	guards := func() error {
		sc.Progress(0.9, "setting who may pass by the web application firewall")
		return env.syncGuards(ctx, router)
	}
	order := []func() error{proxies, guards, names}
	if env.wafActive() {
		order = []func() error{names, proxies, guards}
	}
	for _, f := range order {
		if err := f(); err != nil {
			return err
		}
	}
	return nil
}

// removeWAF sends people straight to the services again and removes the WAF.
// Its data stays on the host.
func (env *Env) removeWAF(ctx context.Context, sc *plan.StepContext, s, router *conductor.Site) error {
	list, err := s.Client.List(ctx)
	if err != nil {
		return err
	}
	if env.wafActive() || hasWorkload(list, wafWorkload) {
		if err := env.setWAFActive(false); err != nil {
			return err
		}
		if err := env.routeWeb(ctx, sc, router); err != nil {
			return err
		}
		if err := env.connectSocd(ctx, sc, s); err != nil {
			return err
		}
		if hasWorkload(list, wafWorkload) {
			if err := s.Client.Remove(ctx, wafWorkload); err != nil {
				return err
			}
		}
	}
	sc.Progress(1, "The web application firewall is turned off in company.yaml. The names go straight to the services.")
	return nil
}

// connectSocd deploys socd with or without the connection to the WAF.
func (env *Env) connectSocd(ctx context.Context, sc *plan.StepContext, s *conductor.Site) error {
	at, err := env.siteOn(ctx, s, env.placementOf(ctx, s.RouterHost)["socd"])
	if err != nil {
		return err
	}
	_, err = env.deploySocd(ctx, sc, at)
	return err
}

// syncGuards tells every host who may connect straight to the web services'
// addresses: the conductor, the hosts with their containers, and the WAF.
func (env *Env) syncGuards(ctx context.Context, s *conductor.Site) error {
	var g agentapi.Guard
	if env.wafActive() {
		for _, n := range company.WAFServices {
			g.Addresses = append(g.Addresses, s.Svc(conductor.ServiceName(n)))
		}
		g.From = []string{s.Addr.Router.String(), s.Svc(conductor.SvcWAF)}
		own, hostsAt := env.installedAddrs()
		for _, a := range append(own, hostsAt...) {
			if ip := a.Addr.String(); a.Addr.Is4() && !slices.Contains(g.From, ip) {
				g.From = append(g.From, ip)
			}
		}
	}
	var errs []error
	for _, h := range env.Hosts.List() {
		c, err := env.Hosts.Client(h.Name)
		if err == nil {
			err = c.SetGuard(ctx, g)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("the host %s: %w", h.Name, err))
		}
	}
	return errors.Join(errs...)
}

func holdsAddress(ifs []agentapi.Interface, ip string) bool {
	return slices.ContainsFunc(ifs, func(i agentapi.Interface) bool {
		return slices.ContainsFunc(i.Addresses, func(a string) bool { return strings.HasPrefix(a, ip+"/") })
	})
}

// wafView is the WAF on the Apps page.
type wafView struct {
	// Mode is the default, and Active says whether the DNS goes to the WAF.
	Mode   string `json:"mode"`
	Active bool   `json:"active"`
	// Socd is the WAF's page in socd.
	Socd string       `json:"socd,omitempty"`
	Apps []wafAppView `json:"apps"`
	Step stepView     `json:"step"`
}

// wafAppView is a service or an own app. Choice is what the file says about it,
// if anything, and Mode what applies.
type wafAppView struct {
	Name   string `json:"name"`
	Title  string `json:"title"`
	Mode   string `json:"mode"`
	Choice string `json:"choice,omitempty"`
	// Direct is why the app is not behind the WAF.
	Direct string `json:"direct,omitempty"`
}

func (env *Env) wafView(f *company.Description, domain string) wafView {
	v := wafView{Mode: cmp.Or(f.WAF.Mode, company.WAFBlock), Active: env.wafActive(), Apps: []wafAppView{}, Step: env.stepView(wafStepID)}
	if domain != "" && v.Active {
		v.Socd = "https://" + string(conductor.SvcSOC) + "." + domain + "/waf"
	}
	for _, n := range company.WAFServices {
		v.Apps = append(v.Apps, wafAppView{Name: n, Title: wafServices[n].title, Mode: f.WAF.ModeOf(n), Choice: f.WAF.Apps[n]})
	}
	for _, a := range f.Apps {
		if a.Port == 0 {
			continue
		}
		x := wafAppView{Name: a.Name, Title: a.Name, Mode: f.WAF.ModeOf(a.Name), Choice: f.WAF.Apps[a.Name]}
		if !a.BehindWAF() {
			x.Direct = "it has other ports on the same name"
		}
		v.Apps = append(v.Apps, x)
	}
	return v
}

// wafAPI adds the WAF's part of the Apps page's API. edit changes the company
// description.
func wafAPI(mux *http.ServeMux, decode func(http.ResponseWriter, *http.Request, any) bool,
	edit func(http.ResponseWriter, *http.Request, func(*company.Description) error)) {
	mode := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		var in struct {
			Mode string `json:"mode"`
		}
		if !decode(w, r, &in) {
			return "", false
		}
		if in.Mode != "" && !slices.Contains(company.WAFModes, in.Mode) {
			httpjson.Write(w, http.StatusUnprocessableEntity, map[string]string{"error": "choose block, detect or off"})
			return "", false
		}
		return in.Mode, true
	}
	mux.HandleFunc("PUT /api/apps/waf", func(w http.ResponseWriter, r *http.Request) {
		if m, ok := mode(w, r); ok {
			edit(w, r, func(f *company.Description) error {
				f.WAF.Mode = m
				return nil
			})
		}
	})
	// An empty mode goes back to the default.
	mux.HandleFunc("PUT /api/apps/waf/{name}", func(w http.ResponseWriter, r *http.Request) {
		m, ok := mode(w, r)
		if !ok {
			return
		}
		edit(w, r, func(f *company.Description) error {
			n := r.PathValue("name")
			if m == "" {
				delete(f.WAF.Apps, n)
				return nil
			}
			if f.WAF.Apps == nil {
				f.WAF.Apps = map[string]string{}
			}
			f.WAF.Apps[n] = m
			return nil
		})
	})
}
