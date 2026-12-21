package klientagent

// The tunnel on Mac and Linux (ADR 0018): wireguard-go runs in the agent, and
// address, routes and name lookups are set with the system's commands. The commands
// are here without build constraints so that they can be tested on Linux.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// vpnMetric makes the tunnel's routes go before other routes to the same network
// on Linux, for example at a hotel that happens to have the same network as the office.
const vpnMetric = "50"

// resolverMark is first in the files in /etc/resolver that the agent creates.
const resolverMark = "# Created by ec-klient (EmergencyCompany), the VPN tunnel.\n"

// legacyResolverMark is the mark that older agents wrote, in Swedish.
const legacyResolverMark = "# Skapad av ec-klient (EmergencyCompany), VPN-tunneln.\n"

// tunnelCommands sets address, routes and name lookups on the interface ifname.
func (u *Unix) tunnelCommands(ctx context.Context, ifname string, v klientapi.VPN) error {
	var errs []error
	run := func(name string, args ...string) {
		if _, err := u.run(ctx, name, args...); err != nil {
			errs = append(errs, err)
		}
	}
	if u.OS == klientapi.Darwin {
		run("ifconfig", ifname, "inet", v.Address, v.Address, "netmask", "255.255.255.255", "up")
		for _, r := range v.Routes {
			// change if the route already exists, for example after a restart of the agent.
			if _, err := u.run(ctx, "route", "-q", "-n", "add", "-inet", r, "-interface", ifname); err != nil {
				run("route", "-q", "-n", "change", "-inet", r, "-interface", ifname)
			}
		}
		if v.Domain != "" && len(v.DNS) > 0 {
			var b strings.Builder
			b.WriteString(resolverMark)
			for _, d := range v.DNS {
				fmt.Fprintf(&b, "nameserver %s\n", d)
			}
			if _, err := u.writeIfChanged(u.resolverFile(v.Domain), []byte(b.String()), 0o644); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	run("ip", "address", "replace", v.Address+"/32", "dev", ifname)
	run("ip", "link", "set", ifname, "up")
	for _, r := range v.Routes {
		run("ip", "route", "replace", r, "dev", ifname, "metric", vpnMetric)
	}
	if v.Domain != "" && len(v.DNS) > 0 && u.has("resolvectl") {
		// Only the company's domain is looked up through the tunnel.
		run("resolvectl", append([]string{"dns", ifname}, v.DNS...)...)
		run("resolvectl", "domain", ifname, "~"+v.Domain)
	}
	return errors.Join(errs...)
}

func (u *Unix) resolverFile(domain string) string {
	return filepath.Join("/etc/resolver", filepath.Base(domain))
}

// tunnelCleanup removes what does not disappear with the interface.
func (u *Unix) tunnelCleanup(v *klientapi.VPN) {
	if u.OS != klientapi.Darwin || v == nil || v.Domain == "" {
		return
	}
	f := u.p(u.resolverFile(v.Domain))
	if b, err := os.ReadFile(f); err == nil && (strings.HasPrefix(string(b), resolverMark) || strings.HasPrefix(string(b), legacyResolverMark)) {
		_ = os.Remove(f)
	}
}
