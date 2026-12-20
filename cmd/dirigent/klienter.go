package main

// Mac och Linux (ADR 0015): dirigenten berättar för klienthanteringen om
// företagets Wi-Fi, utdelningar och tjänster, och visar kommandot som
// ansluter en dator.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/klient"
)

// klientAdminPort är klienthanteringens API för dirigenten.
const klientAdminPort = "7443"

// noWifi är svaret när företaget inte har något Wi-Fi.
const noWifi = "inget"

func unixSteps(env *Env, fileServer bool) []plan.Step {
	deps := []string{"klienthantering", "radius", "fas3klar"}
	if fileServer {
		deps = append(deps, "filserver")
	}
	return []plan.Step{
		{ID: "macochlinux", Title: "Mac och Linux: anslutning", DependsOn: deps, Run: func(ctx context.Context, sc *plan.StepContext) error {
			return env.unixStep(ctx, sc, fileServer)
		}},
	}
}

// unixEnvironment är det Mac- och Linux-datorerna får veta om nätet.
func unixEnvironment(s *site, ssid string, fileServer bool) klientapi.Environment {
	e := klientapi.Environment{Links: []klientapi.Link{
		{Name: "Inloggning och passkeys", URL: "https://" + s.name("id")},
		{Name: "Chatt", URL: "https://" + s.name("chatt")},
		{Name: "Valv", URL: "https://" + s.name("valv")},
		{Name: "VPN", URL: "https://" + s.name("vpn")},
	}}
	if ssid != "" {
		e.Wifi = &klientapi.Wifi{SSID: ssid, ServerName: s.name("radius")}
	}
	if fileServer {
		e.Shares = []klientapi.Share{
			{Name: "Gemensam", URL: "smb://" + s.name("filer") + "/gemensam"},
			{Name: "Hem", URL: "smb://" + s.name("filer") + "/hem"},
		}
	}
	return e
}

// installCommand är kommandot som ansluter en Mac eller Linux-dator. Det
// kontrollerar skriptet mot kontrollsumman innan det körs.
func installCommand(host, sum string) string {
	return fmt.Sprintf(`curl -fsSo ec.sh http://%s/install.sh && echo "%s  ec.sh" | shasum -a 256 -c && sudo sh ec.sh`, host, sum)
}

func (env *Env) unixStep(ctx context.Context, sc *plan.StepContext, fileServer bool) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	ssid, err := sc.Ask(ctx, plan.Question{ID: "wifi.ssid", Prompt: "Vad heter företagets Wi-Fi-nät (SSID)?",
		Help: "Namnet som accesspunkterna sänder, med WPA2/WPA3-Enterprise mot RADIUS. Mac- och Linux-datorerna får nätet inställt och " +
			"användarna loggar in med namn och lösenord ur katalogen. Skriv \"" + noWifi + "\" om företaget inte har Wi-Fi.",
		Validate: func(v string) error {
			v = strings.TrimSpace(v)
			if v == noWifi {
				return nil
			}
			return klient.ValidateEnvironment(klientapi.Environment{Wifi: &klientapi.Wifi{SSID: v, ServerName: "radius.exempel.se"}})
		}})
	if err != nil {
		return err
	}
	ssid = strings.TrimSpace(ssid)
	if ssid == noWifi {
		ssid = ""
	}
	e := unixEnvironment(s, ssid, fileServer)
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	sc.Progress(0.3, "ger klienthanteringen Wi-Fi, utdelningar och tjänster")
	b, _ := json.Marshal(e)
	admin := "https://" + net.JoinHostPort(s.name("klient"), klientAdminPort) + "/v1/miljo"
	if err := waitFor(ctx, time.Minute, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, admin, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusNoContent {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("klienthanteringen svarade %s: %s", resp.Status, strings.TrimSpace(string(msg)))
		}
		return nil
	}); err != nil {
		return err
	}
	sc.Progress(0.7, "hämtar installationsskriptet för Mac och Linux")
	var sum string
	if err := waitFor(ctx, time.Minute, func() error {
		resp, err := hc.Get("https://" + s.name("klient") + "/install.sh")
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("install.sh: %s %v", resp.Status, err)
		}
		h := sha256.Sum256(body)
		sum = hex.EncodeToString(h[:])
		return nil
	}); err != nil {
		return fmt.Errorf("klienthanteringen ger inget installationsskript: %w", err)
	}
	if _, err := env.Secrets.set("klient.install.sha256", sum); err != nil {
		return err
	}
	msg := fmt.Sprintf("Anslut en Mac eller Linux-dator i företagets nät genom att köra i Terminal: %s . "+
		"Datorn litar då på företagets CA, installerar uppdateringar automatiskt, skickar sina loggar till socd och syns i klienthanteringen.",
		installCommand(s.name("klient"), sum))
	if ssid != "" {
		msg += fmt.Sprintf(" Wi-Fi-nätet %s ställs in (på Mac via profilen som öppnas, som användaren godkänner i Systeminställningar).", ssid)
	}
	if fileServer {
		msg += fmt.Sprintf(" Utdelningarna på %s blir bokmärken i Filer på Linux och genvägar i mappen Filservern på Mac.", s.name("filer"))
	}
	msg += fmt.Sprintf(" VPN: användarna skapar en enhet på https://%s och importerar filen i WireGuard.", s.name("vpn"))
	sc.Progress(1, msg)
	return nil
}
