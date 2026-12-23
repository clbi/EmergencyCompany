package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/plan"
)

// appView is an app on the Apps page.
type appView struct {
	company.App
	// On is the host the app runs on, also when the file leaves it out.
	On       string `json:"on"`
	URL      string `json:"url,omitempty"`
	State    string `json:"state"`
	Restarts int    `json:"restarts,omitempty"`
	// Missing are secrets without a value.
	Missing []string `json:"missing,omitempty"`
}

// appsView is everything the Apps page shows. Secrets are only named.
type appsView struct {
	Apps       []appView `json:"apps"`
	Hosts      []string  `json:"hosts"`
	Domain     string    `json:"domain"`
	Secrets    []string  `json:"secrets"`
	Registries []string  `json:"registries"`
	// Templates are the apps that can be added ready-made.
	Templates []*appTemplate `json:"templates"`
	// Step is how the last deployment went.
	Step stepView `json:"step"`
	// WAF is the web application firewall in front of the apps (ADR 0035). Nil
	// before there is a company description.
	WAF *wafView `json:"waf,omitempty"`
}

// stepView is how a step in the plan went, for a page.
type stepView struct {
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (env *Env) stepView(id string) stepView {
	if env.Env == nil || env.Env.eng == nil {
		return stepView{}
	}
	st := env.Env.eng.States([]string{id})[id]
	return stepView{State: string(st.State), Message: st.Message, Error: st.Error}
}

func (env *Env) appsView(ctx context.Context) appsView {
	v := appsView{Apps: []appView{}, Hosts: []string{}, Secrets: []string{}, Registries: []string{}, Templates: appTemplates, Domain: env.savedAnswer(conductor.QDomain)}
	var mu sync.Mutex
	var wg sync.WaitGroup
	running := map[string]agentapi.WorkloadStatus{} // host/workload
	reached := map[string]bool{}
	for _, h := range env.Hosts.List() {
		v.Hosts = append(v.Hosts, h.Name)
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := env.Hosts.Client(h.Name)
			if err != nil {
				return
			}
			hctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			list, err := c.List(hctx)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			reached[h.Name] = true
			for _, w := range list {
				running[h.Name+"/"+w.Name] = w
			}
		}()
	}
	wg.Wait()
	router := ""
	if len(v.Hosts) > 0 {
		router = v.Hosts[0]
	}
	if f := env.desired(ctx); f != nil {
		w := env.wafView(f, v.Domain)
		v.WAF = &w
		for _, a := range f.Apps {
			av := appView{App: a, On: cmp.Or(a.Host, router), State: "not deployed", Missing: env.missingAppSecrets(a)}
			if a.Port != 0 && v.Domain != "" {
				av.URL = "https://" + a.Name + "." + v.Domain
			}
			if w, ok := running[av.On+"/"+appWorkload(a.Name)]; ok {
				av.State, av.Restarts = string(w.State), w.Restarts
			} else if !reached[av.On] {
				av.State = "the host does not answer"
			}
			v.Apps = append(v.Apps, av)
		}
	}
	for _, n := range env.Secrets.names() {
		if s, ok := strings.CutPrefix(n, appSecretPrefix); ok {
			v.Secrets = append(v.Secrets, s)
		} else if r, ok := strings.CutPrefix(n, registryPrefix); ok {
			v.Registries = append(v.Registries, r)
		}
	}
	v.Step = env.stepView(appsStepID)
	return v
}

// errNoApp means that the app is not in the file.
var errNoApp = errors.New("there is no app with this name")

// edit changes the file on main as who, and starts the reconciliation.
func (m *envStore) edit(ctx context.Context, who company.Author, change func(f *company.Description) error) error {
	_, err := m.editMain(ctx, who, false, func(cur []byte) ([]byte, string, error) {
		f, err := company.Parse(cur)
		if err != nil {
			return nil, "", err
		}
		next := f.Copy()
		if err := change(next); err != nil {
			return nil, "", err
		}
		changes := company.Diff(f, next)
		if len(changes) == 0 {
			return nil, "", errNoChange
		}
		b, err := next.Marshal()
		return b, company.CommitMessage(changes), err
	})
	if errors.Is(err, errNoChange) {
		return nil
	}
	if err != nil {
		return err
	}
	m.Kick()
	m.KickRemote()
	return nil
}

var errNoChange = errors.New("nothing changed")

var registryRE = regexp.MustCompile(`^([a-z0-9-]+(\.[a-z0-9-]+)+|localhost)(:[0-9]+)?$`)

// redeployApps runs the apps step, and other steps the change affects, again
// if they have already run, for example when a secret has a new value.
func (env *Env) redeployApps(also ...string) {
	if env.Env == nil || env.Env.eng == nil {
		return
	}
	ids := append(also, appsStepID)
	states := env.Env.eng.States(ids)
	ids = slices.DeleteFunc(ids, func(id string) bool { return states[id].State == plan.Pending })
	if len(ids) > 0 {
		_ = env.rerun(ids)
	}
}

// editFile answers a request to change the company description on behalf of
// who, for the pages that edit a part of it.
func (env *Env) editFile(w http.ResponseWriter, r *http.Request, who string, change func(f *company.Description) error) {
	fail := func(code int, err error) {
		httpjson.Write(w, code, map[string]string{"error": err.Error()})
	}
	if env.Env == nil {
		fail(http.StatusServiceUnavailable, errors.New("the environment repo is not available (is git missing?)"))
		return
	}
	err := env.Env.edit(context.WithoutCancel(r.Context()), env.Env.author(who), change)
	var invalid *company.ValidationError
	switch {
	case errors.Is(err, errNoApp):
		fail(http.StatusNotFound, err)
	case errors.As(err, &invalid):
		fail(http.StatusUnprocessableEntity, errors.New(strings.Join(invalid.Problem, "; ")))
	case err != nil:
		fail(http.StatusConflict, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// appsAPI is the Apps page's API under /api/apps. Changes of the apps are
// commits in the environment repo; the values of secrets and the sign-ins to
// registries are only kept in the conductor and are never given out.
func (env *Env) appsAPI(user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, code int, err error) {
		httpjson.Write(w, code, map[string]string{"error": err.Error()})
	}
	decode := func(w http.ResponseWriter, r *http.Request, v any) bool {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			fail(w, http.StatusBadRequest, fmt.Errorf("invalid request: %w", err))
			return false
		}
		return true
	}
	edit := func(w http.ResponseWriter, r *http.Request, change func(f *company.Description) error) {
		env.editFile(w, r, user(r), change)
	}
	mux.HandleFunc("GET /api/apps", func(w http.ResponseWriter, r *http.Request) {
		httpjson.Write(w, http.StatusOK, env.appsView(r.Context()))
	})
	mux.HandleFunc("PUT /api/apps/app/{name}", func(w http.ResponseWriter, r *http.Request) {
		var a company.App
		if !decode(w, r, &a) {
			return
		}
		a.Name = r.PathValue("name")
		edit(w, r, func(f *company.Description) error {
			f.Apps = slices.DeleteFunc(f.Apps, func(x company.App) bool { return x.Name == a.Name })
			f.Apps = append(f.Apps, a)
			return nil
		})
	})
	mux.HandleFunc("DELETE /api/apps/app/{name}", func(w http.ResponseWriter, r *http.Request) {
		edit(w, r, func(f *company.Description) error {
			n := len(f.Apps)
			f.Apps = slices.DeleteFunc(f.Apps, func(x company.App) bool { return x.Name == r.PathValue("name") })
			if len(f.Apps) == n {
				return errNoApp
			}
			delete(f.WAF.Apps, r.PathValue("name"))
			return nil
		})
	})
	wafAPI(mux, decode, edit)
	// Pull the image again and restart now, instead of in the maintenance window.
	mux.HandleFunc("POST /api/apps/app/{name}/update", func(w http.ResponseWriter, r *http.Request) {
		f := env.desired(r.Context())
		if f == nil {
			fail(w, http.StatusNotFound, errNoApp)
			return
		}
		i := slices.IndexFunc(f.Apps, func(x company.App) bool { return x.Name == r.PathValue("name") })
		if i < 0 {
			fail(w, http.StatusNotFound, errNoApp)
			return
		}
		host := f.Apps[i].Host
		if h, ok := env.Hosts.Primary(); ok && host == "" {
			host = h.Name
		}
		c, err := env.Hosts.Client(host)
		if err == nil {
			_, err = c.Update(context.WithoutCancel(r.Context()), appWorkload(f.Apps[i].Name))
		}
		if err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/apps/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Value string `json:"value"`
		}
		if !decode(w, r, &body) {
			return
		}
		n := r.PathValue("name")
		if !company.SecretNameRE.MatchString(n) || body.Value == "" || strings.ContainsRune(body.Value, 0) {
			fail(w, http.StatusUnprocessableEntity, errors.New("give the secret a name with a–z, 0–9, dots and hyphens, and a value"))
			return
		}
		if _, err := env.Secrets.set(appSecretPrefix+n, body.Value); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		if f := env.desired(r.Context()); f != nil && slices.ContainsFunc(f.Apps, func(a company.App) bool { return a.SignIn != nil && a.SignInSecret() == n }) {
			env.redeployApps("idp") // the identity service must know the new value too
		} else {
			env.redeployApps()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/apps/templates/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in templateInput
		if !decode(w, r, &in) {
			return
		}
		i := slices.IndexFunc(appTemplates, func(t *appTemplate) bool { return t.ID == r.PathValue("id") })
		if i < 0 {
			fail(w, http.StatusNotFound, errNoApp)
			return
		}
		apps, err := env.fromTemplate(appTemplates[i], in)
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, err)
			return
		}
		edit(w, r, func(f *company.Description) error {
			for _, a := range apps {
				if slices.ContainsFunc(f.Apps, func(x company.App) bool { return x.Name == a.Name }) {
					return fmt.Errorf("there is already an app called %s; choose another name", a.Name)
				}
			}
			f.Apps = append(f.Apps, apps...)
			return nil
		})
	})
	mux.HandleFunc("PUT /api/apps/registries/{registry}", func(w http.ResponseWriter, r *http.Request) {
		var l registryLogin
		if !decode(w, r, &l) {
			return
		}
		reg := strings.ToLower(r.PathValue("registry"))
		if !registryRE.MatchString(reg) || l.Username == "" || l.Password == "" || strings.Contains(l.Username, ":") {
			fail(w, http.StatusUnprocessableEntity, errors.New("give the registry, for example ghcr.io, a user name and a token"))
			return
		}
		if _, err := env.Secrets.set(registryPrefix+reg, conductor.MustJSON(l)); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		env.redeployApps()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
