package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/services/gitserver"
)

// commentMarker is recognised in the conductor's comment, so that it is updated
// instead of a new one being written at every change to the pull request.
const commentMarker = "<!-- dirigenten -->"

// granskning is the conductor's assessment of a version of foretaget.yaml.
type granskning struct {
	// State is the commit status's state: success or failure.
	State       string
	Description string
	Andringar   []miljo.Andring
	Steg        []string
	Fasta       []miljo.Andring
	Fel         string
}

// granska tries the file in commit against the schema and compares it with base: what
// runs again, and can it be done in a running environment?
func (m *miljoStore) granska(ctx context.Context, base, commit string) granskning {
	cur, err := m.repo.Load(ctx, commit)
	if err != nil {
		var fel *miljo.Fel
		msg := err.Error()
		if errors.As(err, &fel) {
			msg = strings.Join(fel.Problem, "\n")
		}
		return granskning{State: "failure", Description: "foretaget.yaml is invalid", Fel: msg}
	}
	old := miljo.Ny()
	if base != "" {
		if old, err = m.repo.Load(ctx, base); err != nil {
			old = miljo.Ny()
		}
	}
	g := granskning{Andringar: miljo.Diff(old, cur)}
	g.Fasta = miljo.Fasta(g.Andringar)
	if len(g.Fasta) > 0 {
		var names []string
		for _, f := range g.Fasta {
			names = append(names, f.Sokvag)
		}
		g.State = "failure"
		g.Description = strings.Join(names, ", ") + " cannot be changed without reinstalling"
		return g
	}
	if m.eng != nil {
		g.Steg = m.eng.AffectedTitles(change(old, cur, g.Andringar))
	}
	g.State = "success"
	switch {
	case len(g.Andringar) == 0:
		g.Description = "Nothing changes in the environment"
	case len(g.Steg) == 0:
		g.Description = "No steps need to run again"
	default:
		g.Description = strings.Join(g.Steg, ", ") + " run again"
	}
	return g
}

// comment is the conductor's comment in the pull request.
func (g granskning) comment(commit string) string {
	var b strings.Builder
	b.WriteString(commentMarker + "\n")
	icon := "✅"
	if g.State != "success" {
		icon = "❌"
	}
	fmt.Fprintf(&b, "%s **The conductor has tested foretaget.yaml** in %s: %s.\n", icon, commit[:min(12, len(commit))], g.Description)
	if g.Fel != "" {
		b.WriteString("\nThe file does not match the schema (`docs/foretaget.schema.json` in EmergencyCompany):\n\n")
		for _, l := range strings.Split(g.Fel, "\n") {
			b.WriteString("- " + l + "\n")
		}
	}
	if len(g.Fasta) > 0 {
		b.WriteString("\n**Cannot be changed without reinstalling:**\n\n")
		for _, f := range g.Fasta {
			b.WriteString("- " + f.Beskrivning + "\n")
		}
		b.WriteString("\nThe domain, the network and how the Windows computers are joined are fixed in a running environment. Remove the change from the pull request.\n")
	}
	if len(g.Andringar) > 0 && len(g.Fasta) == 0 {
		b.WriteString("\n**Changes:**\n\n")
		for _, a := range g.Andringar {
			b.WriteString("- " + a.Beskrivning + "\n")
		}
		if len(g.Steg) > 0 {
			b.WriteString("\n**Runs again when the pull request is merged:**\n\n")
			for _, s := range g.Steg {
				b.WriteString("- " + s + "\n")
			}
		}
	}
	return b.String()
}

// prEvent is what the conductor reads from the git server's webhook about a pull request.
type prEvent struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Head struct {
			Ref string `json:"ref"`
			Sha string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
		State string `json:"state"`
	} `json:"pull_request"`
}

// reviewPR tries a pull request against main and sets a commit status and a
// comment on the git server.
func (m *miljoStore) reviewPR(ctx context.Context, body []byte) error {
	var ev prEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return err
	}
	switch ev.Action {
	case "opened", "reopened", "synchronized", "edited":
	default:
		return nil
	}
	sha := ev.PullRequest.Head.Sha
	if ev.PullRequest.State == "closed" || ev.PullRequest.Base.Ref != miljo.Gren || !commitRE.MatchString(sha) {
		return nil
	}
	api, fj, err := m.forgejo()
	if err != nil {
		return err
	}
	m.mu.Lock()
	err = m.repo.Fetch(ctx, *fj)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	base, err := m.repo.MergeBase(ctx, miljo.RemoteMain, sha)
	if err != nil {
		return err
	}
	g := m.granska(ctx, base, sha)
	repo := "/repos/" + gitOrg + "/" + gitRepo
	if err := setStatus(ctx, api, sha, g); err != nil {
		return err
	}
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
		User struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	issue := fmt.Sprintf("%s/issues/%d/comments", repo, ev.Number)
	if err := api.do(ctx, http.MethodGet, issue, nil, &comments); err != nil {
		return err
	}
	text := map[string]string{"body": g.comment(sha)}
	for _, c := range comments {
		if c.User.Login == gitserver.DirigentUser && strings.HasPrefix(c.Body, commentMarker) {
			return api.do(ctx, http.MethodPatch, fmt.Sprintf("%s/issues/comments/%d", repo, c.ID), text, nil)
		}
	}
	m.log.Info("pull request tried", "number", ev.Number, "state", g.State, "description", g.Description)
	return api.do(ctx, http.MethodPost, issue, text, nil)
}

// forgejo gives the git server's API with the conductor's account.
func (m *miljoStore) forgejo() (*forgejoAPI, *miljo.Fjarr, error) {
	ff, fj := m.loadFjarr()
	if fj == nil || ff.API == "" {
		return nil, nil, errors.New("the Git server is not deployed")
	}
	if m.apiClient != nil {
		return &forgejoAPI{base: ff.API, user: fj.Anvandare, pw: fj.Losenord, hc: m.apiClient}, fj, nil
	}
	pem, err := os.ReadFile(filepath.Join(m.env.StateDir, companyCAFile))
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	return &forgejoAPI{base: ff.API, user: fj.Anvandare, pw: fj.Losenord, hc: hc}, fj, nil
}

// setStatus sets the conductor's commit status on the git server.
func setStatus(ctx context.Context, api *forgejoAPI, sha string, g granskning) error {
	desc := g.Description
	if r := []rune(desc); len(r) > 140 {
		desc = string(r[:137]) + "…"
	}
	return api.do(ctx, http.MethodPost, "/repos/"+gitOrg+"/"+gitRepo+"/statuses/"+sha,
		map[string]string{"state": g.State, "context": gitStatusContext, "description": desc}, nil)
}

// reviewBranch tries a changed branch, without a pull request, against main and
// sets a commit status.
func (m *miljoStore) reviewBranch(ctx context.Context, sha string) error {
	api, fj, err := m.forgejo()
	if err != nil {
		return err
	}
	m.mu.Lock()
	err = m.repo.Fetch(ctx, *fj)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	base, err := m.repo.MergeBase(ctx, miljo.RemoteMain, sha)
	if err != nil {
		return err
	}
	return setStatus(ctx, api, sha, m.granska(ctx, base, sha))
}
