package klientagent

// Tunneln på Mac och Linux (ADR 0018): wireguard-go körs i agenten, och
// adress, vägar och namnuppslag sätts med systemets kommandon. Kommandona
// ligger här utan byggvillkor så att de kan testas på Linux.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// vpnMetric gör att tunnelns vägar går före andra vägar till samma nät
// på Linux, till exempel på ett hotell som råkar ha samma nät som kontoret.
const vpnMetric = "50"

// resolverMark står först i filerna i /etc/resolver som agenten skapar.
const resolverMark = "# Skapad av ec-klient (EmergencyCompany), VPN-tunneln.\n"

// tunnelCommands sätter adress, vägar och namnuppslag på gränssnittet ifname.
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
			// change om vägen redan finns, till exempel efter en omstart av agenten.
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
		// Bara företagets domän slås upp genom tunneln.
		run("resolvectl", append([]string{"dns", ifname}, v.DNS...)...)
		run("resolvectl", "domain", ifname, "~"+v.Domain)
	}
	return errors.Join(errs...)
}

func (u *Unix) resolverFile(domain string) string {
	return filepath.Join("/etc/resolver", filepath.Base(domain))
}

// tunnelCleanup tar bort det som inte försvinner med gränssnittet.
func (u *Unix) tunnelCleanup(v *klientapi.VPN) {
	if u.OS != klientapi.Darwin || v == nil || v.Domain == "" {
		return
	}
	f := u.p(u.resolverFile(v.Domain))
	if b, err := os.ReadFile(f); err == nil && strings.HasPrefix(string(b), resolverMark) {
		_ = os.Remove(f)
	}
}
