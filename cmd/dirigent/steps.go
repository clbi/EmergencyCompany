package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/clbi/emergencycompany/internal/backupstatus"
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
	// Backup är backupens läge: backupsteget och schemaläggningen fyller i
	// det, sidan Backup visar det och det larmar via socd (ADR 0014).
	Backup *backupstatus.Store
}

// Steps returnerar dirigentens plan.
func Steps(env *Env) []plan.Step {
	steps := append([]plan.Step{
		{
			ID:    "foretag",
			Title: "Företagets uppgifter",
			Run: func(ctx context.Context, sc *plan.StepContext) error {
				if _, err := sc.Ask(ctx, plan.Question{
					ID:     "foretag.namn",
					Prompt: "Vad heter företaget?",
					Validate: func(s string) error {
						if strings.TrimSpace(s) == "" {
							return fmt.Errorf("namnet får inte vara tomt")
						}
						return nil
					},
				}); err != nil {
					return err
				}
				_, err := sc.Ask(ctx, plan.Question{
					ID:       "foretag.doman",
					Prompt:   "Vilket domännamn ska den nya miljön använda?",
					Help:     "Till exempel foretaget.se. Används för e-post, inloggning och interna namn.",
					Validate: validDomain,
				})
				return err
			},
		},
		{
			ID:        "natverk",
			Title:     "Nätverksplan",
			DependsOn: []string{"foretag"},
			Run: func(ctx context.Context, sc *plan.StepContext) error {
				_, err := sc.Ask(ctx, plan.Question{
					ID:      "natverk.subnat",
					Prompt:  "Vilket IP-nät ska den nya miljön använda?",
					Help:    "Välj ett nät som inte krockar med det gamla, smittade nätet. Routern får första adressen och DHCP delar ut .100–.249.",
					Default: "10.20.0.0/24",
					Validate: func(v string) error {
						_, err := planAddresses(v)
						return err
					},
				})
				if err != nil {
					return err
				}
				sc.Progress(1, "nätverksplanen är sparad")
				return nil
			},
		},
		{
			ID:        "vard",
			Title:     "Para ihop värd",
			DependsOn: []string{"natverk"},
			Run:       env.pairHost,
		},
		{
			ID:        "router",
			Title:     "Brandvägg och router",
			DependsOn: []string{"vard"},
			Run:       env.router,
		},
		{
			ID:        "dns",
			Title:     "DNS",
			DependsOn: []string{"router"},
			Run:       env.dns,
		},
		{
			ID:        "ntp",
			Title:     "Tidsserver (NTP)",
			DependsOn: []string{"router"},
			Run:       env.ntp,
		},
		{
			ID:        "ldap",
			Title:     "Användarkatalog (LDAP)",
			DependsOn: []string{"router"},
			Run:       env.ldap,
		},
		{
			ID:        "dhcp",
			Title:     "DHCP",
			DependsOn: []string{"dns", "ntp"},
			Run:       env.dhcp,
		},
		{
			ID:        "klart",
			Title:     "Nätet är klart",
			DependsOn: []string{"dhcp", "ldap"},
			Run:       env.summary,
		},
	}, append(append(phase3Steps(env), m365Steps(env)...), filserverSteps(env)...)...)
	return withWindows(env, steps)
}

// withWindows lägger till Windows-stegen. Finns filservern sköter den
// utdelningarna, annars gör Samba AD det.
func withWindows(env *Env, steps []plan.Step) []plan.Step {
	fileServer := false
	for _, st := range steps {
		fileServer = fileServer || st.ID == "filserver"
	}
	return append(steps, windowsSteps(env, fileServer)...)
}

func validDomain(s string) error {
	s = strings.TrimSpace(strings.ToLower(s))
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return fmt.Errorf("ange ett fullständigt domännamn, till exempel foretaget.se")
	}
	for _, p := range parts {
		if p == "" || len(p) > 63 || strings.HasPrefix(p, "-") || strings.HasSuffix(p, "-") {
			return fmt.Errorf("ogiltigt domännamn")
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("domännamnet får bara innehålla a–z, 0–9 och bindestreck")
			}
		}
	}
	return nil
}
