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

// pairHost waits for a host to appear on the network and pairs it using
// the code the technician reads on the host's screen. The step is done at once if a
// host is already paired.
func (env *Env) pairHost(ctx context.Context, sc *plan.StepContext) error {
	if h, ok := env.Hosts.Primary(); ok {
		sc.Progress(1, fmt.Sprintf("paired with %s. More hosts are added on the Computers page.", h.Name))
		return nil
	}
	if env.SameMachine != nil {
		return env.pairLocal(ctx, sc)
	}
	sc.Progress(0, "looking for hosts on the network… boot a machine from the USB stick in the host role")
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
			ID:      "host.choice",
			Prompt:  "Several hosts were found. Which should be paired first?",
			Help:    "The first host becomes the router and runs the services, so choose the machine with two network cards. You add the others on the Computers page.",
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
		ID:     "host.code",
		Prompt: fmt.Sprintf("Enter the code shown on the screen of the host %s (%s)", target.Hostname, host),
		Help:   "The code has six digits. It proves that the right machine is being paired.",
		Secret: true,
		Validate: func(code string) error {
			name, err := env.pairWith(ctx, target.Addr, code)
			if err == nil {
				sc.Log.Info("host paired", "host", name)
			}
			return err
		},
	})
	if err != nil {
		return err
	}

	return env.waitForAgent(ctx, sc, target.Hostname)
}

// waitForAgent waits until the newly paired host agent's API answers.
func (env *Env) waitForAgent(ctx context.Context, sc *plan.StepContext, name string) error {
	sc.Progress(0.8, "waiting for the host agent to start")
	c, err := env.Hosts.Client(name)
	if err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		ictx, cancel := context.WithTimeout(ctx, 3*time.Second)
		info, err := c.Info(ictx)
		cancel()
		if err == nil {
			sc.Progress(1, fmt.Sprintf("paired with %s (%d CPU, %d MB memory). More hosts are added on the Computers page.", info.Hostname, info.CPUs, info.MemoryMB))
			return nil
		}
		if attempt%15 == 0 {
			// After half a minute the technician sees what is holding it up;
			// the step keeps trying and goes on by itself once it works.
			msg := "waiting for the host agent to start: " + err.Error()
			if env.SameMachine != nil {
				msg += ". Is the LAN card connected to a switch?"
			}
			sc.Progress(0.8, msg)
			sc.Log.Warn("the host agent does not answer", "host", name, "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// pairWith pairs the host listening on addr (host:port for pairing)
// with the code from its screen and saves it. It returns the host's name.
func (env *Env) pairWith(ctx context.Context, addr, code string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid address %q", addr)
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := pairing.Pair(pctx, env.Hosts.CA(), addr, normalizeCode(code))
	if errors.Is(err, pairing.ErrWrongCode) {
		return "", errors.New("wrong code, try again. After five wrong codes the host shows a new code")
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
