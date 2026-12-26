package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/appproxy"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/waf"
)

// The company's own apps (ADR 0026): any container image, listed under apps in
// the company description. The step deploys them on their hosts with a proxy
// in front that gives them HTTPS, and removes those no longer in the file.

const (
	// appsStepID is the plan step that deploys the apps.
	appsStepID = "apps"
	// appProxyWorkload is the proxy on each host that has apps with a port.
	appProxyWorkload = "appproxy"
	// appNetwork is the podman network the apps on a host share. The built-in
	// services are on another one.
	appNetwork = "apps"
	// appSecretPrefix and registryPrefix keep the apps' secrets apart from the
	// conductor's own in the store, so that an app can never be given one of those.
	appSecretPrefix = "app."
	registryPrefix  = "registry."
)

// appHealthWait is how long an app may take before it answers through the
// proxy, appRetryWait how long an app that did not start waits for another
// one, such as its database, before it is tried again, and appHTTPSPort the
// port the proxy answers on. Variables for the tests.
var (
	appRetryWait  = 10 * time.Second
	appHealthWait = 2 * time.Minute
	appHTTPSPort  = "443"
)

func appWorkload(name string) string { return agentapi.AppPrefix + name }

func isApp(workload string) bool { return strings.HasPrefix(workload, agentapi.AppPrefix) }

func appsSteps(env *Env) []plan.Step {
	return []plan.Step{{ID: appsStepID, Title: "Own apps", DependsOn: []string{"pki", "dns", "idp"}, Reads: []string{"apps"}, Run: env.appsStep}}
}

// fileApps are the apps in the company description. ok is false when there is
// no description yet, which must not be taken for one without apps.
func (env *Env) fileApps(ctx context.Context) (apps []company.App, ok bool, err error) {
	if env.Env == nil {
		return nil, false, nil
	}
	f, head, err := env.Env.current(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("the environment repo cannot be read: %w", err)
	}
	if head == "" || f == nil {
		return nil, false, nil
	}
	return f.Apps, true, nil
}

// appsWithData are the workloads of the apps that keep data, which are backed up.
func (env *Env) appsWithData(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	if f := env.desired(ctx); f != nil {
		for _, a := range f.Apps {
			if a.Data != "" {
				out[appWorkload(a.Name)] = true
			}
		}
	}
	return out
}

// appHostIP is the address of the host the app runs on.
func (env *Env) appHostIP(a company.App, router string) (string, error) {
	h, ok := env.Hosts.Get(cmp.Or(a.Host, router))
	if !ok {
		return "", fmt.Errorf("the app %s is placed on the host %s, which is not paired. Pair it on the Computers page or choose another host on the Apps page", a.Name, a.Host)
	}
	ip, _, err := net.SplitHostPort(h.APIAddr)
	return ip, err
}

// appRecords are the apps' names in the company's DNS. An app whose host is
// not paired gets no name; the apps step says what is wrong.
func (env *Env) appRecords(ctx context.Context, s *conductor.Site) ([]dns.Record, error) {
	apps, _, err := env.fileApps(ctx)
	if err != nil {
		return nil, err
	}
	var out []dns.Record
	for _, a := range apps {
		if !a.HasName() {
			continue
		}
		if ip, err := env.appHostIP(a, s.RouterHost); err == nil {
			if a.BehindWAF() && env.wafActive() {
				ip = s.Svc(conductor.SvcWAF)
			}
			out = append(out, dns.Record{Name: a.Name, Type: "A", Value: ip})
		}
	}
	return out, nil
}

// registryLogin is a saved sign-in to a registry.
type registryLogin struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (env *Env) registryAuth(registry string) *agentapi.RegistryAuth {
	var l registryLogin
	if json.Unmarshal([]byte(env.Secrets.value(registryPrefix+registry)), &l) != nil || l.Username == "" {
		return nil
	}
	return &agentapi.RegistryAuth{Registry: registry, Username: l.Username, Password: l.Password}
}

// signInSecret is the app's client secret in the identity service.
func (env *Env) signInSecret(a company.App) (string, error) {
	return env.Secrets.get(appSecretPrefix+a.SignInSecret(), conductor.RandomSecret)
}

// appClients are the apps that sign people in via the identity service.
func (env *Env) appClients(ctx context.Context, domain string) ([]idp.Client, error) {
	apps, _, err := env.fileApps(ctx)
	if err != nil {
		return nil, err
	}
	var out []idp.Client
	for _, a := range apps {
		if a.SignIn == nil {
			continue
		}
		sec, err := env.signInSecret(a)
		if err != nil {
			return nil, err
		}
		c := idp.Client{ID: appWorkload(a.Name), Name: a.Name, SecretSHA256: idp.HashSecret(sec), Groups: a.SignIn.Groups}
		for _, p := range a.SignIn.Redirects {
			c.RedirectURIs = append(c.RedirectURIs, "https://"+a.Name+"."+domain+p)
		}
		out = append(out, c)
	}
	return out, nil
}

// missingAppSecrets are the secrets the app needs that have no value yet.
func (env *Env) missingAppSecrets(a company.App) []string {
	var out []string
	for _, n := range a.Secrets {
		if a.SignIn != nil && n == a.SignInSecret() {
			continue // the conductor makes it
		}
		if env.Secrets.value(appSecretPrefix+n) == "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// appSpec is the workload that runs the app on the site's host.
func (env *Env) appSpec(s *conductor.Site, a company.App) (agentapi.Workload, error) {
	if m := env.missingAppSecrets(a); len(m) > 0 {
		return agentapi.Workload{}, fmt.Errorf("the secret %s has no value yet; set it on the Apps page", strings.Join(m, ", "))
	}
	if a.SignIn != nil {
		if _, err := env.signInSecret(a); err != nil {
			return agentapi.Workload{}, err
		}
	}
	ca, _, err := env.companyCA()
	if err != nil {
		return agentapi.Workload{}, err
	}
	w := agentapi.Workload{Name: appWorkload(a.Name), Kind: agentapi.Container, Image: a.Image, Args: a.Args,
		Network: appNetwork, Alias: a.Name, Data: a.Data != "", DataPath: a.Data, Owner: a.Owner,
		RegistryAuth: env.registryAuth(a.Registry()), Env: map[string]string{},
		// The company's services and its CA, for apps that talk to them.
		Hosts: s.Hosts(conductor.ServiceNames...), Files: map[string]string{"ca.crt": string(ca)}}
	w.Hosts["ldap."+s.Domain] = s.Addr.Router.String()
	maps.Copy(w.Env, a.Env)
	for k, n := range a.Secrets {
		w.Env[k] = env.Secrets.value(appSecretPrefix + n)
	}
	for _, p := range a.Ports {
		w.Ports = append(w.Ports, agentapi.Port{HostIP: s.HostIP, Host: p.Port, Container: cmp.Or(p.Container, p.Port), Protocol: p.Protocol()})
	}
	return w, nil
}

// appsStep makes the hosts run the apps in the file. One app that fails does
// not stop the others; the step then fails with what is wrong with each.
func (env *Env) appsStep(ctx context.Context, sc *plan.StepContext) error {
	apps, ok, err := env.fileApps(ctx)
	if err != nil {
		return err
	}
	if !ok {
		sc.Progress(1, "no own apps; add them on the Apps page")
		return nil
	}
	router, err := env.site(ctx, sc, false)
	if err != nil {
		return err
	}
	errs := map[string]error{}
	if err := env.removeApps(ctx, sc, apps); err != nil {
		errs["(removal)"] = err
	}
	siteOf := env.appSites(ctx, router)
	deploy := func(a company.App) error {
		s, err := siteOf(a)
		if err != nil {
			return err
		}
		w, err := env.appSpec(s, a)
		if err != nil {
			return err
		}
		sc.Progress(0.2, "starting "+a.Name+" ("+a.Image+") on "+s.Host)
		err = env.deployOnly(ctx, sc, s, w)
		if err != nil && w.RegistryAuth == nil && (strings.Contains(err.Error(), "unauthorized") || strings.Contains(err.Error(), "denied")) {
			return fmt.Errorf("%w. If the image is private, save a sign-in to %s on the Apps page", err, a.Registry())
		}
		return err
	}
	// Apps without a web address first: they are usually databases and the
	// like that the others need. What fails is tried again when the rest is
	// running: a new database needs a while before it answers.
	order := slices.Clone(apps)
	slices.SortStableFunc(order, func(a, b company.App) int { return cmp.Compare(min(a.Port, 1), min(b.Port, 1)) })
	for try := range 3 {
		if try > 0 {
			// The others may be running without the one they need, and a new
			// attempt can take minutes, so say what is wrong already now.
			sc.Progress(0.2, "trying again: "+appErrors(errs).Error())
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(appRetryWait):
			}
		}
		for _, a := range order {
			if try > 0 && errs[a.Name] == nil {
				continue
			}
			if errs[a.Name] = deploy(a); errs[a.Name] == nil {
				delete(errs, a.Name)
			} else {
				sc.Log.Warn("own app not started", "app", a.Name, "attempt", try+1, "error", errs[a.Name])
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if len(errs) == 0 || len(apps) < 2 {
			break
		}
	}
	sc.Progress(0.7, "setting up HTTPS for the apps")
	if err := env.deployWeb(ctx, sc, router, apps, siteOf); err != nil {
		errs["(https)"] = err
	} else {
		for _, a := range apps {
			if a.Port == 0 || errs[a.Name] != nil {
				continue
			}
			sc.Progress(0.8, "waiting for "+a.Name+" to answer")
			at, err := siteOf(a)
			if err == nil {
				err = env.waitApp(ctx, at, a)
			}
			if err != nil {
				errs[a.Name] = err
			}
		}
	}
	if len(errs) > 0 {
		return appErrors(errs)
	}
	if len(apps) == 0 {
		sc.Progress(1, "no own apps; add them on the Apps page")
		return nil
	}
	var names []string
	for _, a := range apps {
		if a.Port != 0 {
			names = append(names, "https://"+a.Name+"."+router.Domain)
		} else {
			names = append(names, a.Name)
		}
	}
	sc.Progress(1, "running: "+strings.Join(names, ", "))
	return nil
}

// appErrors says what is wrong with each app, one line per app.
func appErrors(errs map[string]error) error {
	var lines []error
	for _, n := range slices.Sorted(maps.Keys(errs)) {
		lines = append(lines, fmt.Errorf("%s: %w", n, errs[n]))
	}
	return errors.Join(lines...)
}

// removeApps removes the apps that are no longer in the file from the hosts.
// Their data stays for moveRetention, like that of a service that has moved.
// An app that only changes host is moved when it is deployed there.
func (env *Env) removeApps(ctx context.Context, sc *plan.StepContext, apps []company.App) error {
	wanted := map[string]bool{}
	for _, a := range apps {
		wanted[appWorkload(a.Name)] = true
	}
	placementsMu.Lock()
	p, err := env.loadPlacements()
	placementsMu.Unlock()
	if err != nil {
		return err
	}
	var errs []error
	for _, h := range env.Hosts.List() {
		c, err := env.Hosts.Client(h.Name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		list, err := c.List(ctx)
		if err != nil {
			// Only a problem if something should be removed there.
			for w, at := range p.Deployed {
				if at == h.Name && isApp(w) && !wanted[w] {
					errs = append(errs, fmt.Errorf("%s cannot be removed from %s, which does not answer: %w", strings.TrimPrefix(w, agentapi.AppPrefix), h.Name, err))
				}
			}
			continue
		}
		for _, w := range list {
			if !isApp(w.Name) || wanted[w.Name] {
				continue
			}
			sc.Progress(0.1, "removing "+strings.TrimPrefix(w.Name, agentapi.AppPrefix)+" from "+h.Name)
			if err := c.Remove(ctx, w.Name); err != nil {
				errs = append(errs, fmt.Errorf("remove %s from %s: %w", w.Name, h.Name, err))
				continue
			}
			sc.Log.Info("own app removed", "workload", w.Name, "host", h.Name)
			if err := env.updatePlacements(func(p *placements) {
				delete(p.Deployed, w.Name)
				p.Moved = append(p.Moved, &movedWorkload{Workload: w.Name, From: h.Name, Restored: true, Removed: time.Now().UTC()})
			}); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// appSites gives the site on the host an app runs on, asked for once per host.
func (env *Env) appSites(ctx context.Context, router *conductor.Site) func(company.App) (*conductor.Site, error) {
	sites := map[string]*conductor.Site{}
	return func(a company.App) (*conductor.Site, error) {
		if _, err := env.appHostIP(a, router.RouterHost); err != nil {
			return nil, err
		}
		host := cmp.Or(a.Host, router.RouterHost)
		if s := sites[host]; s != nil {
			return s, nil
		}
		s, err := env.siteOn(ctx, router, host)
		if err == nil {
			sites[host] = s
		}
		return s, err
	}
}

// deployWeb gives the apps their web addresses: the proxies on the hosts and,
// when it is in use, the web application firewall in front of them (ADR 0035).
func (env *Env) deployWeb(ctx context.Context, sc *plan.StepContext, router *conductor.Site, apps []company.App,
	siteOf func(company.App) (*conductor.Site, error)) error {
	wafMu.Lock()
	defer wafMu.Unlock()
	if err := env.deployAppProxies(ctx, sc, router, apps, siteOf); err != nil || !env.wafActive() {
		return err
	}
	at, err := env.wafSite(ctx, router)
	if err != nil {
		return err
	}
	return env.deployWAF(ctx, sc, at)
}

// redeployAppProxies makes the proxies follow whether the web application
// firewall is in use.
func (env *Env) redeployAppProxies(ctx context.Context, sc *plan.StepContext, router *conductor.Site) error {
	apps, ok, err := env.fileApps(ctx)
	if err != nil || !ok {
		return err
	}
	// The apps step says what is wrong with an app whose host is not paired.
	apps = slices.DeleteFunc(slices.Clone(apps), func(a company.App) bool {
		_, err := env.appHostIP(a, router.RouterHost)
		return err != nil
	})
	return env.deployAppProxies(ctx, sc, router, apps, env.appSites(ctx, router))
}

// deployAppProxies gives each host that has apps with a port a proxy on its
// own address, with one certificate per app, and removes it from the others.
func (env *Env) deployAppProxies(ctx context.Context, sc *plan.StepContext, router *conductor.Site, apps []company.App,
	siteOf func(company.App) (*conductor.Site, error)) error {
	byHost := map[string][]company.App{}
	for _, a := range apps {
		if a.Port != 0 {
			h := cmp.Or(a.Host, router.RouterHost)
			byHost[h] = append(byHost[h], a)
		}
	}
	var errs []error
	for _, h := range env.Hosts.List() {
		on := byHost[h.Name]
		if len(on) == 0 {
			c, err := env.Hosts.Client(h.Name)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if list, err := c.List(ctx); err == nil && hasWorkload(list, appProxyWorkload) {
				errs = append(errs, c.Remove(ctx, appProxyWorkload))
			}
			continue
		}
		s, err := siteOf(on[0])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cfg := appproxy.Config{}
		files := map[string]string{}
		for _, a := range on {
			host := a.Name + "." + s.Domain
			crt, key, err := env.companyCert(ctx, s, "appcert."+a.Name, host)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			files[a.Name+".crt"], files[a.Name+".key"] = crt, key
			secret, err := env.appSecret(a)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			cfg.Apps = append(cfg.Apps, appproxy.App{Name: a.Name, Host: host, Upstream: fmt.Sprintf("%s:%d", a.Name, a.Port), Secret: secret})
		}
		files["config.json"] = conductor.MustJSON(cfg)
		errs = append(errs, env.deployOnly(ctx, sc, s, agentapi.Workload{Name: appProxyWorkload, Service: "appproxy", Network: appNetwork,
			Ports: []agentapi.Port{{HostIP: s.HostIP, Host: 443, Container: appproxy.Port}}, Files: files}))
	}
	return errors.Join(errs...)
}

// waitApp waits until the app answers through its proxy, past the web
// application firewall, so that what is wrong is the app.
func (env *Env) waitApp(ctx context.Context, s *conductor.Site, a company.App) error {
	if err := waitFor(ctx, appHealthWait, func() error { return env.askApp(ctx, s.HostIP, s.Domain, a) }); err != nil {
		return withLog(ctx, s.Client, appWorkload(a.Name), err)
	}
	return nil
}

// askApp asks the app for its first page through the proxy on hostIP. Any
// answer from the app itself will do, also an error or a redirect to a
// sign-in page.
func (env *Env) askApp(ctx context.Context, hostIP, domain string, a company.App) error {
	_, pool, err := env.companyCA()
	if err != nil {
		return err
	}
	// The conductor does not use the company's DNS.
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(hostIP, appHTTPSPort))
		}}
	hc := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Name+"."+domain+"/", nil)
	if err != nil {
		return err
	}
	// An app behind the web application firewall only answers with its secret.
	secret, err := env.appSecret(a)
	if err != nil {
		return err
	}
	if secret != "" {
		req.Header.Set(waf.Header, secret)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.Header.Get(appproxy.StateHeader) != "" {
		return fmt.Errorf("nothing answers http on port %d in the container", a.Port)
	}
	return nil
}
