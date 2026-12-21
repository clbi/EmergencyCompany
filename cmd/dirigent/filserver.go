package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/filserver"
)

func filserverSteps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "filserver", Title: "File server", DependsOn: []string{"ldap", "dns"}, Run: env.filserverStep},
	}
}

// filserverStep driftsätter filservern på filer.<domän> (ADR 0013).
func (env *Env) filserverStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	// Klientcertifikatet för katalogen utfärdas av dirigentens CA, som är den
	// enda katalogens admin-API litar på.
	crt, key, err := env.internalClientCert("filserver")
	if err != nil {
		return err
	}
	ip := s.svc("filer")
	cfg := filserver.Config{
		IP:          ip,
		Katalog:     "https://" + net.JoinHostPort(s.HostIP, ldapAdminPort),
		Workgroup:   workgroup(s.Domain),
		NetBIOSName: "FILER",
	}
	sc.Progress(0.2, "starting the file server on "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "filserver", Image: env.sambaImage(), Service: "filserver", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: agentapi.TCP(445)},
		Files: map[string]string{"config.json": mustJSON(cfg), "tls.crt": crt, "tls.key": key,
			"ca.crt": string(pki.EncodeCert(env.Hosts.CA().Cert))},
	}); err != nil {
		return err
	}
	sc.Progress(0.7, "waiting for the file server to respond on "+ip+":445")
	if err := waitFor(ctx, 2*time.Minute, func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "445"), 5*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err != nil {
		return withLog(ctx, s.Client, "filserver", fmt.Errorf("the file server is not responding on %s:445: %w", ip, err))
	}
	host := s.name("filer")
	sc.Progress(1, fmt.Sprintf(`Filservern är igång på \\%s. Varje grupp i katalogen har en utdelning med samma namn (till exempel \\%s\ekonomi), och alla har \\%s\gemensam och sin egen \\%s\hem. Logga in med användarnamn och lösenord från katalogen. Lägg till personer i en grupp under Användare för att ge dem åtkomst.`,
		host, host, host, host))
	return nil
}

// workgroup är arbetsgruppen som Windows visar, gjord av domänens första
// del: foretaget.se blir FORETAGET.
func workgroup(domain string) string {
	w := strings.ToUpper(strings.SplitN(domain, ".", 2)[0])
	var b strings.Builder
	for _, r := range w {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	w = b.String()
	if len(w) > 15 {
		w = w[:15]
	}
	if w == "" {
		return "FORETAG"
	}
	return w
}
