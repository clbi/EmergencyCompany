package main

import (
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/plan"
)

// demoPort är porten som testtjänsten publiceras på.
const demoPort = 8000

// deployDemo startar en liten webbtjänst på den parade värden och kontrollerar
// att den svarar med företagets namn. Den visar att hela kedjan fungerar:
// dirigent, parning, värdagent och container-runtime.
func (env *Env) deployDemo(ctx context.Context, sc *plan.StepContext) error {
	hs := env.Hosts.List()
	if len(hs) == 0 {
		return fmt.Errorf("ingen värd är parad")
	}
	host := hs[0]
	// Svaret finns redan sparat från steget "foretag".
	name, err := sc.Ask(ctx, plan.Question{ID: "foretag.namn", Prompt: "Vad heter företaget?"})
	if err != nil {
		return err
	}
	c, err := env.Hosts.Client(host.Name)
	if err != nil {
		return err
	}
	sc.Progress(0.1, fmt.Sprintf("startar testtjänsten på %s (hämtar image första gången)", host.Name))
	page := fmt.Sprintf("<!DOCTYPE html><meta charset=utf-8><title>%[1]s</title><h1>%[1]s är igång igen</h1><p>Driftsatt av EmergencyCompany.</p>", html.EscapeString(name))
	st, err := c.Apply(ctx, demoWorkload(page))
	if err != nil {
		return err
	}
	if st.State != agentapi.Running {
		return fmt.Errorf("testtjänsten startade inte: %s", st.Detail)
	}

	ip, _, err := net.SplitHostPort(host.APIAddr)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s/", net.JoinHostPort(ip, fmt.Sprint(demoPort)))
	sc.Progress(0.7, "kontrollerar att testtjänsten svarar på "+url)
	deadline := time.Now().Add(2 * time.Minute)
	for {
		body, err := fetch(ctx, url)
		if err == nil && strings.Contains(body, html.EscapeString(name)) {
			sc.Progress(1, "testtjänsten svarar på "+url)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("testtjänsten svarar inte på %s: %v", url, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func demoWorkload(page string) agentapi.Workload {
	return agentapi.Workload{
		Name:  "testtjanst",
		Kind:  agentapi.Container,
		Image: "docker.io/library/busybox:1.36",
		Env:   map[string]string{"SIDA": page},
		Args: []string{"sh", "-c",
			`mkdir -p /www && printf '%s' "$SIDA" > /www/index.html && exec httpd -f -p 8000 -h /www`},
		Ports: []agentapi.Port{{Host: demoPort, Container: 8000}},
	}
}

func fetch(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(b), err
}
