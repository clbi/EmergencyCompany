// Package hostnet describes the host's network: cards, addresses, default route and
// DNS servers. The host agent sends it to the conductor, which needs it to
// ask which card is WAN and LAN.
package hostnet

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Paths are the files read; changed in tests.
type Paths struct {
	Sys     string   // /sys
	Route   string   // /proc/net/route
	Resolve []string // resolv.conf files in priority order
}

// Default is the paths on a real host. systemd-resolved's own file comes
// first because /etc/resolv.conf only points to 127.0.0.53.
var Default = Paths{
	Sys:     "/sys",
	Route:   "/proc/net/route",
	Resolve: []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"},
}

// virtualPrefixes are cards that container and VM tools create.
var virtualPrefixes = []string{"podman", "cni", "docker", "virbr", "vnet", "veth", "tap", "tun", "flannel"}

// Interfaces lists cards that can be WAN or LAN: physical cards and
// bridges, but not loopback, cards that are part of a bridge or cards
// that container and VM tools created.
func (p Paths) Interfaces() ([]agentapi.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	def := p.defaultRouteIface()
	var out []agentapi.Interface
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || virtual(i.Name) || exists(filepath.Join(p.Sys, "class", "net", i.Name, "master")) {
			continue
		}
		ai := agentapi.Interface{
			Name:         i.Name,
			MAC:          i.HardwareAddr.String(),
			Up:           i.Flags&net.FlagUp != 0,
			DefaultRoute: i.Name == def,
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				ai.Addresses = append(ai.Addresses, n.String())
			}
		}
		out = append(out, ai)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out, nil
}

func virtual(name string) bool {
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// defaultRouteIface returns the card with the IPv4 default route.
func (p Paths) defaultRouteIface() string {
	f, err := os.Open(p.Route)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 8 && fields[1] == "00000000" && fields[7] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

// Nameservers returns the host's DNS servers except local stubs.
func (p Paths) Nameservers() []string {
	for _, file := range p.Resolve {
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var out []string
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "nameserver" {
				continue
			}
			a, err := netip.ParseAddr(f[1])
			if err != nil || a.IsLoopback() || a.Is6() {
				continue
			}
			out = append(out, a.String())
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

