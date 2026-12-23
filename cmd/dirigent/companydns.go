package main

// The conductor's own machine finds the company's names (ADR 0037). The web
// browser on its screen shows the GUI, whose links go to the company's
// services. On a machine that is also the router the DNS servers come from the
// internet provider, which does not know those names. systemd-resolved is
// therefore told to ask the conductor about the company's domain, and the
// conductor asks the company's DNS. All other names go the same way as before.

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/services/dns"
)

// companyDNSAddr is where the conductor answers for the company's domain. It
// is a loopback address, so that it is never taken for one of the internet
// provider's servers: hostnet and Podman leave those out. It also stays the
// same when the company network is changed.
const companyDNSAddr = "127.0.0.55"

// resolvedFile sends the company's domain to companyDNSAddr.
var resolvedFile = "/etc/systemd/resolved.conf.d/ec-company.conf"

// companyDNS is a server that only knows the way to the company's DNS.
func (env *Env) companyDNS() *dns.Server {
	var cfg dns.Config
	domain := strings.ToLower(strings.TrimSpace(env.savedAnswer(conductor.QDomain)))
	if ap, err := conductor.PlanAddresses(env.savedAnswer(conductor.QSubnet)); err == nil && domain != "" {
		cfg.ForwardZones = []dns.ForwardZone{{Name: domain, Servers: []string{net.JoinHostPort(ap.Router.String(), "53")}}}
	}
	s, err := dns.New(cfg)
	if err != nil {
		s, _ = dns.New(dns.Config{}) // refuses everything
	}
	return s
}

// runCompanyDNS answers the machine's own questions about the company's domain.
func (env *Env) runCompanyDNS(ctx context.Context) {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return // a development machine
	}
	for ctx.Err() == nil {
		err := dns.Serve(ctx, net.JoinHostPort(companyDNSAddr, "53"), env.companyDNS)
		if ctx.Err() != nil {
			return
		}
		env.Log.Warn("the conductor's machine cannot look up the company's names", "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	}
}

// useCompanyDNS makes the machine ask companyDNSAddr about domain. It reports
// whether anything changed.
func useCompanyDNS(ctx context.Context, domain string) (bool, error) {
	if _, err := exec.LookPath("resolvectl"); err != nil || domain == "" {
		return false, nil
	}
	// "~" means that the servers are for this domain, and that it is not added
	// to short names.
	conf := "# Created by EmergencyCompany (ADR 0037).\n[Resolve]\nDNS=" + companyDNSAddr + "\nDomains=~" + domain + "\n"
	if old, err := os.ReadFile(resolvedFile); err == nil && string(old) == conf {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(resolvedFile), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(resolvedFile, []byte(conf), 0o644); err != nil {
		return false, err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "systemctl", "restart", "systemd-resolved.service").CombinedOutput(); err != nil {
		// Without the file it is tried again next time.
		_ = os.Remove(resolvedFile)
		return false, errors.New("systemctl restart systemd-resolved: " + strings.TrimSpace(string(out)))
	}
	return true, nil
}
