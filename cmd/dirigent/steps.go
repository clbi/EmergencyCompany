package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
)

// Env är det stegen behöver från dirigenten.
type Env struct {
	Hosts     *hosts.Registry
	Discovery *pairing.Discovery
	Katalog   *katalog
	Secrets   *secretStore
	StateDir  string
	// GUIURLs ger de adresser dirigentens GUI nås på, för OIDC-återhopp.
	GUIURLs func() []string
	// Images skriver över standardavbilder, till exempel "mattermost".
	Images map[string]string
	// Logs är dirigentens egen loggexport; socd-steget kopplar in den.
	Logs *logging.Exporter
	// M365 är tillvalet Microsoft 365.
	M365 *m365Env
	// Export är det inlästa exportpaketet från ec-export, om något.
	Export *exportStore
	// Answers ger planens sparade svar och StepDone säger om ett steg är
	// klart, för GUI:ts sidor utanför planen. Sätts när planen skapats.
	Answers  func() map[string]string
	StepDone func(id string) bool
	// hostNotes är vad som hänt med värdar som parats från sidan Datorer.
	hostNotes hostNotes
	// SammaMaskin är satt när dirigenten kör på samma maskin som värden
	// (ADR 0023). Nil annars.
	SammaMaskin *sammaMaskin
	// LocalAddrs ger dirigentens egna adresser i företagets nät. Nil i tester
	// betyder att dirigentens adress inte kontrolleras.
	LocalAddrs func() []netip.Prefix
	// Backup är backupens läge: backupsteget och schemaläggningen fyller i
	// det, sidan Backup visar det och det larmar via socd (ADR 0014).
	Backup *backupstatus.Store
	// CCCP är dirigentens egen CCCP-granskning (ADR 0017), eller nil.
	CCCP *cccpscan.Runner
	// Restart startar om dirigenten (efter att tillståndet lästs tillbaka
	// från backup). Tom betyder att inget händer.
	Restart func()
	// LocalUpdates ger dirigentens egna säkerhetsuppdateringar (ADR 0021).
	// Nil i tester.
	LocalUpdates func() agentapi.UpdateStatus
	// Programs är nya versioner av våra program från releasen (ADR 0021).
	Programs *programUpdates
	// Rerun kör om steg i planen, för Rätta på sidan Avvikelser. Sätts när
	// planen skapats.
	Rerun func(ids []string) error
	// Miljo är företagsbeskrivningen i miljörepot (ADR 0022). Nil i tester.
	Miljo *miljoStore
	// restoring är backupdisken som delas ut till värdarna medan hela
	// företaget återställs.
	restoring restorer
}

// Steps returnerar dirigentens plan.
func Steps(env *Env) []plan.Step {
	steps := append([]plan.Step{
		{
			ID:    "start",
			Title: "New start or restore",
			Run:   env.startStep,
		},
		{
			ID:        "foretag",
			Title:     "Company details",
			DependsOn: []string{"start"},
			Run: func(ctx context.Context, sc *plan.StepContext) error {
				if _, err := sc.Ask(ctx, plan.Question{
					ID:     "foretag.namn",
					Prompt: "What is the company called?",
					Validate: func(s string) error {
						if strings.TrimSpace(s) == "" {
							return fmt.Errorf("the name must not be empty")
						}
						return nil
					},
				}); err != nil {
					return err
				}
				_, err := sc.Ask(ctx, plan.Question{
					ID:       "foretag.doman",
					Prompt:   "Which domain name should the new environment use?",
					Help:     "For example example.com. Used for email, sign-in and internal names.",
					Validate: validDomain,
				})
				return err
			},
		},
		{
			ID:        "vard",
			Title:     "Pair host",
			DependsOn: []string{"foretag"},
			Run:       env.pairHost,
		},
		{
			// Nätet frågas efter parningen så att förslaget och kontrollen kan
			// utgå från adresserna dirigent och värd fick vid installationen.
			ID:        "natverk",
			Title:     "Network plan",
			DependsOn: []string{"vard"},
			Run:       env.network,
		},
		{
			ID:        "router",
			Title:     "Firewall and router",
			DependsOn: []string{"natverk"},
			Reads:     []string{"brandvagg"},
			Run:       env.router,
		},
		{
			ID:        "dns",
			Title:     "DNS",
			DependsOn: []string{"router"},
			Reads:     []string{"dns"},
			Run:       env.dns,
		},
		{
			ID:        "ntp",
			Title:     "Time server (NTP)",
			DependsOn: []string{"router"},
			Run:       env.ntp,
		},
		{
			ID:        "ldap",
			Title:     "User directory (LDAP)",
			DependsOn: []string{"router"},
			Run:       env.ldap,
		},
		{
			// Katalogens användare och grupper följer foretaget.yaml (ADR 0022).
			ID:        "anvandare",
			Title:     "Directory users and groups",
			DependsOn: []string{"ldap"},
			Reads:     []string{"anvandare", "grupper"},
			Run:       env.applyUsers,
		},
		{
			ID:        "dhcp",
			Title:     "DHCP",
			DependsOn: []string{"dns", "ntp"},
			Run:       env.dhcp,
		},
		{
			ID:        "klart",
			Title:     "The network is ready",
			DependsOn: []string{"dhcp", "ldap"},
			Run:       env.summary,
		},
	}, append(append(append(phase3Steps(env), m365Steps(env)...), filserverSteps(env)...), backupSteps(env)...)...)
	return withWindows(env, steps)
}

// network frågar efter den nya miljöns IP-nät. Förslaget är nätet dirigenten
// installerades i, och svaret måste innehålla både dirigenten och värden.
func (env *Env) network(ctx context.Context, sc *plan.StepContext) error {
	dirigent, hostsAt := env.installedAddrs()
	_, err := sc.Ask(ctx, plan.Question{
		ID:     "natverk.subnat",
		Prompt: "Which IP network should the new environment use?",
		Help: "The suggestion is the network in which the conductor and the host got their addresses during installation; the network must contain them. " +
			"The router gets the first address (.1), the services .10–.19 and DHCP hands out .100–.249.",
		Default: suggestSubnet(dirigent, hostsAt),
		Validate: func(v string) error {
			// Läs om adresserna: en värd kan ha parats sedan frågan ställdes.
			d, h := env.installedAddrs()
			return checkSubnet(v, d, h)
		},
	})
	if err != nil {
		return err
	}
	sc.Progress(1, "the network plan is saved")
	return nil
}

// withWindows lägger till Windows-stegen och stegen för Mac och Linux. Finns
// filservern sköter den utdelningarna, annars gör Samba AD det.
func withWindows(env *Env, steps []plan.Step) []plan.Step {
	fileServer := false
	for _, st := range steps {
		fileServer = fileServer || st.ID == "filserver"
	}
	steps = append(steps, windowsSteps(env, fileServer)...)
	return append(steps, unixSteps(env, fileServer)...)
}

func validDomain(s string) error {
	s = strings.TrimSpace(strings.ToLower(s))
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return fmt.Errorf("enter a fully qualified domain name, for example example.com")
	}
	for _, p := range parts {
		if p == "" || len(p) > 63 || strings.HasPrefix(p, "-") || strings.HasSuffix(p, "-") {
			return fmt.Errorf("invalid domain name")
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("the domain name may only contain a–z, 0–9 and hyphens")
			}
		}
	}
	return nil
}
