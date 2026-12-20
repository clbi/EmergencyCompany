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
// avbryts. target är normalt 255.255.255.255:AnnouncePort.
func Announce(ctx context.Context, target string, a Announcement, interval time.Duration) error {
	a.Service = AnnounceService
	b, _ := json.Marshal(a)
	raddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_, _ = conn.Write(b)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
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
