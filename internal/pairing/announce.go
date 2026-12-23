package pairing

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"
)

// Announce sends an announcement as UDP broadcast at regular intervals until ctx
// is cancelled. target is normally 255.255.255.255:AnnouncePort. Such a
// broadcast only goes out on the card with the default route, so the announcement
// is also sent to each card's own broadcast address (for example 10.20.0.255).
// Otherwise the conductor does not find a host whose route to the internet goes
// via another card.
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

// AnnouncePaired says on the card, every interval, which address a paired host
// has. It only goes out on the company network's card, and to 255.255.255.255
// so that it is also heard by a conductor with an address in another network.
func AnnouncePaired(ctx context.Context, card string, a Announcement, interval time.Duration) error {
	a.Service, a.Paired = AnnounceService, true
	b, _ := json.Marshal(a)
	conn, err := listenOn(ctx, card)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	to := &net.UDPAddr{IP: net.IPv4bcast, Port: AnnouncePort}
	for {
		// Without a cable or an address the next one is tried instead.
		_, _ = conn.WriteTo(b, to)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// directedBroadcasts returns the broadcast address of each IPv4 network on
// cards that are up.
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

// Found is a host found on the network.
type Found struct {
	Hostname string    `json:"hostname"`
	Addr     string    `json:"addr"` // host:port for pairing
	Seen     time.Time `json:"seen"`
}

// Discovery listens for announcements from hosts.
type Discovery struct {
	mu    sync.Mutex
	found map[string]Found // key: Addr
	moved map[string]Found // paired hosts, key: Hostname
}

// Listen receives announcements on addr (for example ":7445") until ctx is cancelled.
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
		if a.Paired {
			if d.moved == nil {
				d.moved = map[string]Found{}
			}
			f.Addr = ip
			d.moved[f.Hostname] = f
			d.mu.Unlock()
			continue
		}
		if d.found == nil {
			d.found = map[string]Found{}
		}
		d.found[f.Addr] = f
		d.mu.Unlock()
	}
}

// Paired returns the paired hosts heard from within maxAge, with their address
// without port. An announcement proves nothing: the caller must check that the
// host answers there with its certificate.
func (d *Discovery) Paired(maxAge time.Duration) []Found {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Found
	for _, f := range d.moved {
		if time.Since(f.Seen) <= maxAge {
			out = append(out, f)
		}
	}
	return out
}

// Hosts returns hosts heard from within maxAge.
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
