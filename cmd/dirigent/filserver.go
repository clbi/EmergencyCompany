package main

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/filserver"
)

// sambaImage är avbilden med Samba som filservern (och Samba AD) körs i,
// med ec-svc inmonterad. Den byggs av .github/workflows/samba-image.yml.
const sambaImage = "ghcr.io/clbi/emergencycompany/samba:latest"

// syncClients är klientcertifikaten (från dirigentens CA) som får hämta
// katalogens synk med NT-hashar.
var syncClients = []string{"filserver"}

func filserverSteps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "filserver", Title: "Filserver", DependsOn: []string{"ldap", "dns"}, Run: env.filserverStep},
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
	img := env.Images["samba"]
	if img == "" {
		img = sambaImage
	}
	sc.Progress(0.2, "startar filservern på "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "filserver", Image: img, Service: "filserver", HostNetwork: true, Data: true,
		Files: map[string]string{"config.json": mustJSON(cfg), "tls.crt": crt, "tls.key": key,
			"ca.crt": string(pki.EncodeCert(env.Hosts.CA().Cert))},
	}); err != nil {
		return err
	}
	sc.Progress(0.7, "väntar på att filservern svarar på "+ip+":445")
	if err := waitFor(ctx, 2*time.Minute, func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "445"), 5*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err != nil {
		return fmt.Errorf("filservern svarar inte på %s:445: %w", ip, err)
	}
	host := s.name("filer")
	sc.Progress(1, fmt.Sprintf(`Filservern är igång på \\%s. Varje grupp i katalogen har en utdelning med samma namn (till exempel \\%s\ekonomi), och alla har \\%s\gemensam och sin egen \\%s\hem. Logga in med användarnamn och lösenord från katalogen. Lägg till personer i en grupp under Användare för att ge dem åtkomst.`,
		host, host, host, host))
	return nil
}

// internalClientCert ger ett klientcertifikat från dirigentens CA med cn
// som namn, sparat bland hemligheterna.
func (env *Env) internalClientCert(cn string) (string, string, error) {
	name := "intern.klient." + cn
	if c, k := env.Secrets.value(name+".crt"), env.Secrets.value(name+".key"); c != "" && k != "" {
		return c, k, nil
	}
	c, err := env.Hosts.CA().IssueKeyPair(cn, pki.Client, nil, 2*365*24*time.Hour)
	if err != nil {
		return "", "", err
	}
	k, err := pki.EncodeKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return "", "", err
	}
	return env.storePair(name, string(pki.EncodeCert(c.Leaf)), string(k))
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
