package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/gitserver"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

// The environment repo on the git server (ADR 0022).
const (
	gitOrg        = "foretaget"
	gitRepo       = "miljo"
	gitRemoteFile = "miljo-fjarr.json"
	// gitStatusContext is the name of the conductor's commit status (#152). It
	// is required by the protection of main, so it keeps its Swedish name.
	gitStatusContext = "dirigenten"
)

// gitRedirect is the git server's return address in the identity service.
// Forgejo uses the sign-in source's name ("id") in the address.
func gitRedirect(s *conductor.Site) string {
	return "https://" + s.Name(conductor.SvcGit) + "/user/oauth2/id/callback"
}

// remoteFile is what the conductor remembers about the git server. The password
// is among the secrets.
type remoteFile struct {
	// URL is the repo's address with the git server's IP address, which the
	// conductor reaches without the company's DNS. The certificate has the address.
	URL string `json:"url"`
	// API is the git server's API, for example https://10.20.0.22/api/v1.
	API string `json:"api"`
	// Web is the address people use, for example https://git.exempel.se.
	Web string `json:"web"`
}

// remoteState is how it went the last time the repo was kept in step with the git server.
type remoteState struct {
	mu        sync.Mutex
	Web       string    `json:"web,omitempty"`
	Last      time.Time `json:"senast,omitzero"`
	Errors    string    `json:"fel,omitempty"`
	Before    bool      `json:"fore"` // local commits not sent yet
	Conflicts []string  `json:"krockar,omitempty"`
}

func (r *remoteState) snapshot() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return map[string]any{"web": r.Web, "senast": r.Last, "fel": r.Errors, "fore": r.Before, "krockar": r.Conflicts}
}

func (m *envStore) loadRemote() (*remoteFile, *company.Remote) {
	b, err := os.ReadFile(filepath.Join(m.env.StateDir, gitRemoteFile))
	if err != nil {
		return nil, nil
	}
	var f remoteFile
	if json.Unmarshal(b, &f) != nil || f.URL == "" {
		return nil, nil
	}
	pw := ""
	if m.env.Secrets != nil {
		pw = m.env.Secrets.value("git.dirigenten")
	}
	return &f, &company.Remote{URL: f.URL, Users: gitserver.ConductorUser, Password: pw,
		CAFile: filepath.Join(m.env.StateDir, companyCAFile)}
}

func (m *envStore) saveRemote(f remoteFile) error {
	b, _ := json.MarshalIndent(f, "", "  ")
	return os.WriteFile(filepath.Join(m.env.StateDir, gitRemoteFile), b, 0o600)
}

// KickRemote asks the conductor to keep the repo in step with the git server now.
func (m *envStore) KickRemote() {
	select {
	case m.kickRemote <- struct{}{}:
	default:
	}
}

// RunRemote keeps the repo in step with the git server: at every change, when
// the git server sends a webhook and every minute. If the git server is down,
// the conductor's commits stay locally until it is up again.
func (m *envStore) RunRemote(ctx context.Context) {
	for {
		if err := m.remoteSync(ctx); err != nil && ctx.Err() == nil {
			m.log.Warn("the environment repo is out of step with the git server", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.kickRemote:
		case <-time.After(time.Minute):
		}
	}
}

// gitTimeout is how long the git server gets. git itself waits for minutes for
// an address where nothing answers, as when the network has just been changed.
const gitTimeout = 20 * time.Second

// fetch fetches the branches from the git server. It is done without mu, so
// that the GUI's changes do not wait for a git server that does not answer.
func (m *envStore) fetch(ctx context.Context, fj *company.Remote) error {
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	return m.repo.Fetch(ctx, *fj)
}

// remoteSync fetches main from the git server and sends the conductor's own
// commits there. If both have changed, the conductor's commits are redone on top of the git server's.
func (m *envStore) remoteSync(ctx context.Context) error {
	ff, fj := m.loadRemote()
	if fj == nil {
		return nil
	}
	m.remote.mu.Lock()
	m.remote.Web = ff.Web
	m.remote.mu.Unlock()
	err := m.remoteSyncLocked(ctx, fj)
	m.remote.mu.Lock()
	defer m.remote.mu.Unlock()
	if err != nil {
		m.remote.Errors = err.Error()
	} else {
		m.remote.Errors, m.remote.Last = "", m.now()
	}
	local, _ := m.repo.Head(ctx, company.Branch)
	rem, _ := m.repo.Head(ctx, company.RemoteMain)
	m.remote.Before = local != rem && (rem == "" || m.repo.IsAncestor(ctx, rem, local) || !m.repo.IsAncestor(ctx, local, rem))
	return err
}

func (m *envStore) remoteSyncLocked(ctx context.Context, fj *company.Remote) error {
	if err := m.fetch(ctx, fj); err != nil {
		return fmt.Errorf("the Git server is not responding: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	local, err := m.repo.Head(ctx, company.Branch)
	if err != nil {
		return err
	}
	rem, err := m.repo.Head(ctx, company.RemoteMain)
	switch {
	case errors.Is(err, company.ErrEmpty):
		// The repo on the git server is empty: the conductor's repo is sent there.
		return m.repo.Push(ctx, *fj)
	case err != nil:
		return err
	case local == rem:
		return nil
	case m.repo.IsAncestor(ctx, local, rem):
		// Someone has merged to main: main follows the git server and is reconciled.
		if err := m.repo.MoveRef(ctx, "refs/heads/"+company.Branch, rem, local); err != nil {
			return err
		}
		m.Kick()
		return nil
	case m.repo.IsAncestor(ctx, rem, local):
		return m.repo.Push(ctx, *fj)
	}
	head, skipped, err := m.repo.RebaseOnto(ctx, rem, local)
	if err != nil {
		return err
	}
	if len(skipped) > 0 {
		var names []string
		for _, c := range skipped {
			names = append(names, c.Subject)
			m.log.Error("the change in the GUI collided with a change on the git server", "commit", c.Hash[:12], "change", c.Subject, "by", c.Author)
		}
		m.remote.mu.Lock()
		m.remote.Conflicts = append(m.remote.Conflicts, names...)
		m.remote.mu.Unlock()
	}
	if err := m.repo.MoveRef(ctx, "refs/heads/"+company.Branch, head, local); err != nil {
		return err
	}
	m.Kick()
	return m.repo.Push(ctx, *fj)
}

// webhook receives the git server's messages about changed branches and pull
// requests. It requires no sign-in but is signed with a secret.
func (m *envStore) webhook() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		secret := ""
		if m.env.Secrets != nil {
			secret = m.env.Secrets.value("git.webhook")
		}
		sig := r.Header.Get("X-Forgejo-Signature")
		if sig == "" {
			sig = r.Header.Get("X-Gitea-Signature")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if secret == "" || !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(strings.ToLower(sig))) {
			m.log.Warn("webhook with wrong signature", "from", r.RemoteAddr)
			http.Error(w, "wrong signature", http.StatusUnauthorized)
			return
		}
		event := r.Header.Get("X-Forgejo-Event")
		if event == "" {
			event = r.Header.Get("X-Gitea-Event")
		}
		switch event {
		case "push":
			var p struct {
				Ref    string `json:"ref"`
				After  string `json:"after"`
				Pusher struct {
					Login string `json:"login"`
				} `json:"pusher"`
				HeadCommit struct {
					Message string `json:"message"`
				} `json:"head_commit"`
			}
			if err := json.Unmarshal(body, &p); err != nil {
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			if p.Ref == "refs/heads/"+company.Branch && p.Pusher.Login != gitserver.ConductorUser && len(p.After) >= 12 {
				// Only pull requests can be merged to main (and the conductor
				// writes there). Every such change is logged in socd.
				m.log.Info("environment changed on the git server", "by", p.Pusher.Login, "commit", p.After[:12],
					"change", strings.SplitN(strings.TrimSpace(p.HeadCommit.Message), "\n", 2)[0])
			}
			if p.Ref != "refs/heads/"+company.Branch && strings.HasPrefix(p.Ref, "refs/heads/") && commitRE.MatchString(p.After) &&
				strings.Trim(p.After, "0") != "" {
				go func() {
					if err := m.reviewBranch(context.WithoutCancel(r.Context()), p.After); err != nil {
						m.log.Warn("the branch could not be tried", "branch", p.Ref, "error", err)
					}
				}()
			}
		case "pull_request":
			go func() {
				if err := m.reviewPR(context.WithoutCancel(r.Context()), body); err != nil {
					m.log.Warn("the pull request could not be tried", "error", err)
				}
			}()
		}
		m.KickRemote()
		w.WriteHeader(http.StatusNoContent)
	})
}

// forgejoAPI is the git server's API with the conductor's account.
type forgejoAPI struct {
	base     string // https://.../api/v1
	user, pw string
	hc       *http.Client
}

var errNotFound = errors.New("does not exist")

func (f *forgejoAPI) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.base+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(f.user, f.pw)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := f.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("git server: %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// setupForgejo creates the organisation with the team for the administrators,
// the environment repo, the protection of main and the webhook to the
// conductor. It can run several times.
func setupForgejo(ctx context.Context, api *forgejoAPI, companyName, adminTeam, hookURL, hookSecret string) error {
	if err := api.do(ctx, http.MethodGet, "/orgs/"+gitOrg, nil, nil); errors.Is(err, errNotFound) {
		if err := api.do(ctx, http.MethodPost, "/orgs", map[string]any{"username": gitOrg, "full_name": companyName,
			"visibility": "limited", "repo_admin_change_team_access": false}, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	var teams []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := api.do(ctx, http.MethodGet, "/orgs/"+gitOrg+"/teams", nil, &teams); err != nil {
		return err
	}
	found := false
	for _, t := range teams {
		found = found || t.Name == adminTeam
	}
	if !found {
		if err := api.do(ctx, http.MethodPost, "/orgs/"+gitOrg+"/teams", map[string]any{"name": adminTeam,
			"description": "May change the environment through pull requests (the group " + adminTeam + " in the directory)", "permission": "write",
			"includes_all_repositories": true, "can_create_org_repo": false,
			"units": []string{"repo.code", "repo.pulls", "repo.issues"}}, nil); err != nil {
			return err
		}
	}
	repo := "/repos/" + gitOrg + "/" + gitRepo
	if err := api.do(ctx, http.MethodGet, repo, nil, nil); errors.Is(err, errNotFound) {
		if err := api.do(ctx, http.MethodPost, "/orgs/"+gitOrg+"/repos", map[string]any{"name": gitRepo,
			"description": "The companyName's desired environment (company.yaml). Change it with a pull request.",
			"private":     false, "default_branch": company.Branch, "auto_init": false}, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	var hooks []struct {
		ID     int64             `json:"id"`
		Config map[string]string `json:"config"`
	}
	if err := api.do(ctx, http.MethodGet, repo+"/hooks", nil, &hooks); err != nil {
		return err
	}
	hook := map[string]any{"type": "forgejo", "active": true, "branch_filter": "*",
		"events": []string{"push", "pull_request"},
		"config": map[string]string{"url": hookURL, "content_type": "json", "secret": hookSecret}}
	own, err := url.Parse(hookURL)
	if err != nil {
		return err
	}
	var id int64
	for _, h := range hooks {
		if h.Config["url"] == hookURL {
			id = h.ID
		} else if u, err := url.Parse(h.Config["url"]); err == nil && u.Path == own.Path {
			// The conductor had another address before (ADR 0036).
			if err := api.do(ctx, http.MethodDelete, fmt.Sprintf("%s/hooks/%d", repo, h.ID), nil, nil); err != nil {
				return err
			}
		}
	}
	if id == 0 {
		if err := api.do(ctx, http.MethodPost, repo+"/hooks", hook, nil); err != nil {
			return err
		}
	} else if err := api.do(ctx, http.MethodPatch, fmt.Sprintf("%s/hooks/%d", repo, id), hook, nil); err != nil {
		return err
	}
	return nil
}

// protectMain makes only pull requests (and the conductor) able to change
// main, and requires the conductor's review to be green (#152).
func protectMain(ctx context.Context, api *forgejoAPI) error {
	repo := "/repos/" + gitOrg + "/" + gitRepo
	rule := map[string]any{"branch_name": company.Branch, "rule_name": company.Branch,
		"enable_push": true, "enable_push_whitelist": true, "push_whitelist_usernames": []string{gitserver.ConductorUser},
		"enable_status_check": true, "status_check_contexts": []string{gitStatusContext},
		"block_on_outdated_branch": true}
	err := api.do(ctx, http.MethodGet, repo+"/branch_protections/"+company.Branch, nil, nil)
	switch {
	case errors.Is(err, errNotFound):
		return api.do(ctx, http.MethodPost, repo+"/branch_protections", rule, nil)
	case err != nil:
		return err
	}
	delete(rule, "branch_name")
	return api.do(ctx, http.MethodPatch, repo+"/branch_protections/"+company.Branch, rule, nil)
}

// webhookURL is the conductor's address in the company network, where the
// git server sends its webhooks.
func (env *Env) webhookURL(s *conductor.Site) (string, string, error) {
	for _, u := range env.GUIURLs() {
		pu, err := url.Parse(u)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(pu.Hostname()); err == nil && s.Addr.Subnet.Contains(a) {
			return u + "/api/miljo/webhook", pu.Hostname(), nil
		}
	}
	return "", "", errors.New("the conductor has no address in the company network that the Git server can reach")
}

// gitStep deploys the git server on git.<domain> and moves the environment
// repo there (ADR 0022). After that, main on the git server applies.
func (env *Env) gitStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	if env.Env == nil {
		return errors.New("the environment repo does not exist on the conductor (git is missing)")
	}
	ip := s.Svc(conductor.SvcGit)
	sec, err := env.clientSecret("git")
	if err != nil {
		return err
	}
	pw, err := env.Secrets.get("git.dirigenten", conductor.RandomSecret)
	if err != nil {
		return err
	}
	hookSecret, err := env.Secrets.get("git.webhook", conductor.RandomSecret)
	if err != nil {
		return err
	}
	hookURL, dirigentIP, err := env.webhookURL(s)
	if err != nil {
		return err
	}
	cfg := gitserver.Config{Name: s.Company, Domain: s.Name(conductor.SvcGit), Issuer: s.Issuer(), ClientID: "git",
		AdminGroup: conductor.AdminGroup, Org: gitOrg, ConductorEmail: gitserver.ConductorUser + "@" + s.Domain,
		WebhookHosts: []string{dirigentIP}}
	img := env.Images["forgejo"]
	if img == "" {
		img = gitserver.Image
	}
	sc.Progress(0.2, "starting the Git server on "+ip)
	web := "https://" + s.Name(conductor.SvcGit)
	hc, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcGit, What: "the Git server", CA: conductor.CompanyCA, Health: "/api/healthz", HealthWait: 3 * time.Minute,
		Workload: agentapi.Workload{
			Name: "git", Kind: agentapi.Container, Image: img, Service: "git", Network: "ec", Data: true, Hosts: s.Hosts(conductor.SvcID),
			Ports: []agentapi.Port{{HostIP: ip, Host: 443, Container: gitserver.Port}},
			Files: map[string]string{"config.json": conductor.MustJSON(cfg), "client-secret": sec, "dirigent-password": pw},
		},
	})
	if err != nil {
		return err
	}
	api := &forgejoAPI{base: web + "/api/v1", user: gitserver.ConductorUser, pw: pw, hc: hc}
	sc.Progress(0.6, "creating the environment repo and the webhook to the conductor")
	if err := setupForgejo(ctx, api, s.Company, conductor.AdminGroup, hookURL, hookSecret); err != nil {
		return err
	}
	if err := env.Env.saveRemote(remoteFile{URL: "https://" + ip + "/" + gitOrg + "/" + gitRepo + ".git", API: "https://" + ip + "/api/v1", Web: web}); err != nil {
		return err
	}
	sc.Progress(0.7, "sending the environment repo to the Git server")
	if _, err := env.Env.SyncPlan(ctx); err != nil {
		return err
	}
	if err := env.Env.remoteSync(ctx); err != nil {
		return err
	}
	if err := protectMain(ctx, api); err != nil {
		return err
	}
	if err := env.vaultPut(ctx, s, "tjanster/git-conductor-account", vault.Entry{Title: "Git server (the conductor's account)", Username: gitserver.ConductorUser, Value: pw,
		URL: web, Note: "Sign in with a passkey via the sign-in service. The group " + conductor.AdminGroup + " may write in the environment repo. The conductor's account is used by the conductor and is a fallback if the sign-in service does not work.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("the Git server is running at %s. The environment repo is at %s/%s/%s; change it with a pull request (the group %s), and the conductor reconciles when it is merged.",
		web, web, gitOrg, gitRepo, conductor.AdminGroup))
	return nil
}
