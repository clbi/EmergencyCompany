package pairing

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"
)

// Announce skickar en annons som UDP-broadcast med jämna mellanrum tills ctx
// avbryts. target är normalt 255.255.255.255:AnnouncePort. En sådan
// broadcast går bara ut på kortet med standardvägen, så annonsen skickas
// också till varje korts egen broadcastadress (till exempel 10.20.0.255).
// Annars hittar dirigenten inte en värd vars väg mot internet går via ett
// annat kort.
func Announce(ctx context.Context, target string, a Announcement, interval time.Duration) error {
	a.Service = AnnounceService
	b, _ := json.Marshal(a)
	raddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_, _ = conn.WriteToUDP(b, raddr)
		if raddr.IP.Equal(net.IPv4bcast) {
			for _, bc := range directedBroadcasts() {
				_, _ = conn.WriteToUDP(b, &net.UDPAddr{IP: bc, Port: raddr.Port})
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// directedBroadcasts returnerar broadcastadressen för varje IPv4-nät på
// kort som är uppe.
func directedBroadcasts() []net.IP {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			if bc := broadcastOf(n); bc != nil {
				out = append(out, bc)
			}
		}
	}
	return out
}

func broadcastOf(n *net.IPNet) net.IP {
	ip, mask := n.IP.To4(), n.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if ip == nil || len(mask) != net.IPv4len {
		return nil
	}
	if ones, _ := n.Mask.Size(); ones >= 31 {
		return nil
	}
	bc := make(net.IP, net.IPv4len)
	for k := range bc {
		bc[k] = ip[k] | ^mask[k]
	}
	return bc
}

// Found är en värd som hittats på nätet.
type Found struct {
	Hostname string    `json:"hostname"`
	Addr     string    `json:"addr"` // host:port för parning
	Seen     time.Time `json:"seen"`
}

// Discovery lyssnar efter annonser från värdar.
type Discovery struct {
	mu    sync.Mutex
	found map[string]Found // nyckel: Addr
}

// Listen tar emot annonser på addr (till exempel ":7445") tills ctx avbryts.
func (d *Discovery) Listen(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = pc.Close() }()
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		var a Announcement
		if json.Unmarshal(buf[:n], &a) != nil || a.Service != AnnounceService || a.Port <= 0 || a.Port > 65535 {
			continue
		}
		ip := from.(*net.UDPAddr).IP.String()
		f := Found{Hostname: a.Hostname, Addr: net.JoinHostPort(ip, fmt.Sprint(a.Port)), Seen: time.Now()}
		d.mu.Lock()
		if d.found == nil {
			d.found = map[string]Found{}
		}
		d.found[f.Addr] = f
		d.mu.Unlock()
	}
}

// Hosts returnerar värdar som hörts av inom maxAge.
func (d *Discovery) Hosts(maxAge time.Duration) []Found {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Found
	for _, f := range d.found {
		if time.Since(f.Seen) <= maxAge {
			out = append(out, f)
		}
	}
	return out
}
