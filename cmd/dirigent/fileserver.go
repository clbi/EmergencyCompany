package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/fileserver"
)

func fileServerSteps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "fileserver", Title: "File server", DependsOn: []string{"ldap", "dns"}, Run: env.fileServerStep},
	}
}

// fileServerStep deploys the file server on files.<domain> (ADR 0013).
func (env *Env) fileServerStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	// The client certificate for the directory is issued by the conductor's CA, which is the
	// only one the directory's admin API trusts.
	crt, key, err := env.internalClientCert("fileserver")
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcFiles)
	cfg := fileserver.Config{
		IP:          ip,
		Directory:   "https://" + net.JoinHostPort(s.RouterIP, ldapAdminPort),
		Workgroup:   workgroup(s.Domain),
		NetBIOSName: "FILES",
	}
	sc.Progress(0.2, "starting the file server on "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "fileserver", Image: env.sambaImage(), Service: "fileserver", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: agentapi.TCP(445)},
		Files:   conductor.WithTLS(map[string]string{"config.json": conductor.MustJSON(cfg)}, crt, key, env.hostsCAPEM()),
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
		return withLog(ctx, s.Client, "fileserver", fmt.Errorf("the file server is not responding on %s:445: %w", ip, err))
	}
	host := s.Name(conductor.SvcFiles)
	sc.Progress(1, fmt.Sprintf(`The file server is running on \\%s. Each group in the directory has a share with the same name (for example \\%s\ekonomi), and everyone has \\%s\gemensam and their own \\%s\hem. Sign in with the user name and password from the directory. Add people to a group under Users to give them access.`,
		host, host, host, host))
	return nil
}

// workgroup is the workgroup Windows shows, made from the domain's first
// part: foretaget.se becomes FORETAGET.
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
