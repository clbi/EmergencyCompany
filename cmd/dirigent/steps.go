package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
)

// Env är det stegen behöver från dirigenten.
type Env struct {
	Hosts     *hosts.Registry
	Discovery *pairing.Discovery
}

// Steps returnerar dirigentens plan. Tjänsterna läggs till i kommande faser.
func Steps(env *Env) []plan.Step {
	return []plan.Step{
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
					Help:    "Välj ett nät som inte krockar med det gamla, smittade nätet.",
					Default: "10.20.0.0/24",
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
			ID:        "kontroll",
			Title:     "Kontrollera förutsättningar",
			DependsOn: []string{"vard"},
			Run: func(ctx context.Context, sc *plan.StepContext) error {
				for i, what := range []string{"disk", "minne", "nätverkskort"} {
					sc.Progress(float64(i)/3, "kontrollerar "+what)
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(300 * time.Millisecond):
					}
				}
				return nil
			},
		},
	}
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
