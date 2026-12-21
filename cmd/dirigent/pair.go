package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
)

// pairHost väntar på att en värd dyker upp på nätet och parar ihop den med
// koden som teknikern läser av på värdens skärm. Steget är klart direkt om en
// värd redan är parad.
func (env *Env) pairHost(ctx context.Context, sc *plan.StepContext) error {
	if h, ok := env.Hosts.Primary(); ok {
		sc.Progress(1, fmt.Sprintf("parad med %s. Fler värdar läggs till på sidan Datorer.", h.Name))
		return nil
	}
	if env.SammaMaskin != nil {
		return env.pairLocal(ctx, sc)
	}
	sc.Progress(0, "letar efter värdar på nätet… starta en maskin från USB-minnet i rollen värd")
	var found []pairing.Found
	for len(found) == 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		found = env.Discovery.Hosts(15 * time.Second)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Hostname < found[j].Hostname })

	target := found[0]
	if len(found) > 1 {
		labels := make([]string, len(found))
		byLabel := map[string]pairing.Found{}
		for i, f := range found {
			labels[i] = fmt.Sprintf("%s (%s)", f.Hostname, f.Addr)
			byLabel[labels[i]] = f
		}
		choice, err := sc.Ask(ctx, plan.Question{
			ID:      "vard.val",
			Prompt:  "Flera värdar hittades. Vilken ska paras ihop först?",
			Help:    "Den första värden blir router och kör tjänsterna, så välj maskinen med två nätverkskort. De andra lägger du till på sidan Datorer.",
			Choices: labels,
			Secret:  true,
		})
		if err != nil {
			return err
		}
		target = byLabel[choice]
	}

	host, _, err := net.SplitHostPort(target.Addr)
	if err != nil {
		return err
	}
	_, err = sc.Ask(ctx, plan.Question{
		ID:     "vard.kod",
		Prompt: fmt.Sprintf("Ange koden som visas på skärmen på värden %s (%s)", target.Hostname, host),
		Help:   "Koden har sex siffror. Den bevisar att det är rätt maskin som paras ihop.",
		Secret: true,
		Validate: func(code string) error {
			name, err := env.pairWith(ctx, target.Addr, code)
			if err == nil {
				sc.Log.Info("värd parad", "värd", name)
			}
			return err
		},
	})
	if err != nil {
		return err
	}

	return env.waitForAgent(ctx, sc, target.Hostname)
}

// waitForAgent väntar tills den nyss parade värdagentens API svarar.
func (env *Env) waitForAgent(ctx context.Context, sc *plan.StepContext, name string) error {
	sc.Progress(0.8, "väntar på att värdagenten startar")
	c, err := env.Hosts.Client(name)
	if err != nil {
		return err
	}
	for {
		ictx, cancel := context.WithTimeout(ctx, 3*time.Second)
		info, err := c.Info(ictx)
		cancel()
		if err == nil {
			sc.Progress(1, fmt.Sprintf("parad med %s (%d CPU, %d MB minne). Fler värdar läggs till på sidan Datorer.", info.Hostname, info.CPUs, info.MemoryMB))
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// pairWith parar ihop värden som lyssnar på addr (värd:port för parning)
// med koden från dess skärm och sparar den. Den returnerar värdens namn.
func (env *Env) pairWith(ctx context.Context, addr, code string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("ogiltig adress %q", addr)
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := pairing.Pair(pctx, env.Hosts.CA(), addr, normalizeCode(code))
	if errors.Is(err, pairing.ErrWrongCode) {
		return "", errors.New("fel kod, försök igen. Efter fem fel visar värden en ny kod")
	}
	if err != nil {
		return "", err
	}
	return res.Hostname, env.Hosts.Add(res.Hostname, host, pairing.APIPort, res.Fingerprint)
}

func normalizeCode(s string) string {
	out := make([]rune, 0, 6)
	for _, r := range s {
		if r >= '0' && r <= '9' {
			out = append(out, r)
		}
	}
	return string(out)
}
