package main

// Mac and Linux (ADR 0015): the conductor tells client management about the
// company's Wi-Fi, shares and services, and shows the command that
// connects a computer.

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

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// noWifi is the answer when the company has no Wi-Fi.
const noWifi = "none"

func unixSteps(env *Env, fileServer bool) []plan.Step {
	deps := []string{"klienthantering", "radius", "fas3klar", "intranet"}
	if fileServer {
		deps = append(deps, "filserver")
	}
	return []plan.Step{
		{ID: "macochlinux", Title: "Mac and Linux: connection", DependsOn: deps, Run: func(ctx context.Context, sc *plan.StepContext) error {
			return env.unixStep(ctx, sc, fileServer)
		}},
	}
}

// unixEnvironment is what the Mac and Linux computers learn about the network.
func unixEnvironment(s *conductor.Site, ssid string, fileServer, mail bool) clientapi.Environment {
	e := clientapi.Environment{Links: []clientapi.Link{
		{Name: "Intranet", URL: "https://" + s.Name(conductor.SvcIntranet)},
		{Name: "Sign-in and passkeys", URL: "https://" + s.Name(conductor.SvcID)},
		{Name: "Chat", URL: "https://" + s.Name(conductor.SvcChat)},
		{Name: "Valv", URL: "https://" + s.Name(conductor.SvcVault)},
		{Name: "VPN", URL: "https://" + s.Name(conductor.SvcVPN)},
	}}
	if mail {
		e.Links = append(e.Links, clientapi.Link{Name: "Email", URL: "https://" + s.Name(conductor.SvcMail)})
	}
	if ssid != "" {
		e.Wifi = &clientapi.Wifi{SSID: ssid, ServerName: s.Name(conductor.SvcRadius)}
	}
	if fileServer {
		e.Shares = []clientapi.Share{
			{Name: "Gemensam", URL: "smb://" + s.Name(conductor.SvcFiles) + "/gemensam"},
			{Name: "Hem", URL: "smb://" + s.Name(conductor.SvcFiles) + "/hem"},
		}
	}
	return e
}

// signInDirectory is how the Ubuntu computers reach the directory (ADR 0049).
func (env *Env) signInDirectory(s *conductor.Site) (*clientapi.Directory, error) {
	pw, err := env.ldapAccount(computersAccount)
	if err != nil {
		return nil, err
	}
	base := ldap.BaseDN(s.Domain)
	return &clientapi.Directory{URL: "ldaps://ldap." + s.Domain, BaseDN: base, BindDN: ldap.ServiceDN(base, computersAccount),
		BindPassword: pw, CA: env.hostsCAPEM(), AdminGroup: conductor.AdminGroup}, nil
}

// installCommand is the command that connects a Mac or Linux computer. It
// checks the script against the checksum before it runs.
func installCommand(host, sum string) string {
	return fmt.Sprintf(`curl -fsSo ec.sh http://%s/install.sh && echo "%s  ec.sh" | shasum -a 256 -c && sudo sh ec.sh`, host, sum)
}

func (env *Env) unixStep(ctx context.Context, sc *plan.StepContext, fileServer bool) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	ssid, err := sc.Ask(ctx, plan.Question{ID: "wifi.ssid", Prompt: "What is the company's Wi-Fi network called (SSID)?",
		Help: "The name the access points broadcast, with WPA2/WPA3-Enterprise against RADIUS. The Mac and Linux computers get the network set up and " +
			"users sign in with their name and password from the directory. Enter \"" + noWifi + "\" if the company has no Wi-Fi.",
		Validate: func(v string) error {
			v = strings.TrimSpace(v)
			if v == noWifi {
				return nil
			}
			return clientmgmt.ValidateEnvironment(clientapi.Environment{Wifi: &clientapi.Wifi{SSID: v, ServerName: "radius.exempel.se"}})
		}})
	if err != nil {
		return err
	}
	ssid = strings.TrimSpace(ssid)
	if ssid == noWifi {
		ssid = ""
	}
	// Usually the sign-in service's step has added the computers' account already;
	// an environment from before it gets it here.
	if _, err := env.ldapAccount(computersAccount); err != nil {
		return err
	}
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	// The intranet tells the staff the name of the Wi-Fi.
	if err := env.deployIntranet(ctx, sc, s, ssid); err != nil {
		return err
	}
	e := unixEnvironment(s, ssid, fileServer, env.mailOn())
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	if e.Directory, err = env.signInDirectory(s); err != nil {
		return err
	}
	sc.Progress(0.3, "giving client management the Wi-Fi, shares and services")
	b, _ := json.Marshal(e)
	admin := "https://" + net.JoinHostPort(s.Name(conductor.SvcClients), clientAdminPort) + "/v1/miljo"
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
			return fmt.Errorf("client management answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
		}
		return nil
	}); err != nil {
		return err
	}
	sc.Progress(0.7, "getting the install script for Mac and Linux")
	var sum string
	if err := waitFor(ctx, time.Minute, func() error {
		resp, err := hc.Get("https://" + s.Name(conductor.SvcClients) + "/install.sh")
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
		return fmt.Errorf("client management gives no install script: %w", err)
	}
	if _, err := env.Secrets.set("klient.install.sha256", sum); err != nil {
		return err
	}
	msg := fmt.Sprintf("Connect a Mac or Linux computer in the company network by running this in Terminal: %s . "+
		"The computer then trusts the company CA, installs updates automatically, sends its logs to socd and shows up in client management.",
		installCommand(s.Name(conductor.SvcClients), sum))
	if ssid != "" {
		msg += fmt.Sprintf(" The Wi-Fi network %s is set up (on a Mac through the profile that opens, which the user approves in System Settings).", ssid)
	}
	if fileServer {
		msg += fmt.Sprintf(" The shares on %s become bookmarks in Files on Linux and shortcuts in the Filservern folder on a Mac.", s.Name(conductor.SvcFiles))
	}
	msg += fmt.Sprintf(" On Ubuntu the users sign in to the computer with their name and password from the directory, and members of %s are its administrators.", conductor.AdminGroup)
	msg += " The computer gets a VPN tunnel that is up automatically outside the office."
	sc.Progress(1, msg)
	return nil
}
