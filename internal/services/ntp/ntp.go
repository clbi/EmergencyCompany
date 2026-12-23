// Package ntp is an SNTP server (RFC 4330) that serves the host's time to
// the company network. The host itself syncs with upstream NTP when there is internet.
package ntp

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration.
type Config struct {
	// Listen is the address, by default ":123".
	Listen string `json:"listen,omitempty"`
	// Stratum to announce. The default is 10 (local clock), because we do not
	// know whether the host is synced with a better source.
	Stratum uint8 `json:"stratum,omitempty"`
}

// Service is the NTP service.
var Service = svc.Service{
	Name:        "ntp",
	Description: "time server (SNTP) for the company network",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":123"
		}
		pc, err := net.ListenPacket("udp", cfg.Listen)
		if err != nil {
			return err
		}
		env.Log.Info("listening", "address", pc.LocalAddr().String())
		return Serve(ctx, pc, cfg, time.Now)
	},
}

// ntpEpochOffset is the seconds between 1900-01-01 and 1970-01-01.
const ntpEpochOffset = 2208988800

func toNTP(t time.Time) uint64 {
	secs := uint64(t.Unix()) + ntpEpochOffset
	frac := uint64(t.Nanosecond()) << 32 / 1e9
	return secs<<32 | frac
}

// FromNTP converts an NTP timestamp to time.Time.
func FromNTP(v uint64) time.Time {
	secs := int64(v>>32) - ntpEpochOffset
	nanos := (int64(v&0xffffffff) * 1e9) >> 32
	return time.Unix(secs, nanos)
}

// Serve answers NTP requests on pc until ctx is cancelled.
func Serve(ctx context.Context, pc net.PacketConn, cfg Config, now func() time.Time) error {
	if cfg.Stratum == 0 {
		cfg.Stratum = 10
	}
	go func() { <-ctx.Done(); _ = pc.Close() }()
	buf := make([]byte, 512)
	for {
		n, from, err := pc.ReadFrom(buf)
		recv := now()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		resp, ok := Response(buf[:n], recv, now, cfg.Stratum)
		if !ok {
			continue
		}
		_, _ = pc.WriteTo(resp, from)
	}
}

// Response builds the answer to a client request, or ok=false if the packet
// is not a valid client request.
func Response(req []byte, recv time.Time, now func() time.Time, stratum uint8) ([]byte, bool) {
	if len(req) < 48 {
		return nil, false
	}
	vn := (req[0] >> 3) & 0x7
	mode := req[0] & 0x7
	if mode != 3 || vn < 1 || vn > 4 {
		return nil, false
	}
	resp := make([]byte, 48)
	resp[0] = 0<<6 | vn<<3 | 4 // LI=0, same version, mode=server
	resp[1] = stratum
	resp[2] = req[2] // poll
	resp[3] = 0xEC   // precision ≈ 2^-20 s
	copy(resp[12:16], "LOCL")
	ref := toNTP(recv.Add(-time.Minute))
	binary.BigEndian.PutUint64(resp[16:24], ref)
	copy(resp[24:32], req[40:48]) // originate = klientens transmit
	binary.BigEndian.PutUint64(resp[32:40], toNTP(recv))
	binary.BigEndian.PutUint64(resp[40:48], toNTP(now()))
	return resp, true
}

// Query asks the time server on addr (host:port) for the time, to see that
// it answers.
func Query(ctx context.Context, addr string) (time.Time, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = c.Close() }()
	if t, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(t)
	}
	req := make([]byte, 48)
	req[0] = 4<<3 | 3 // version 4, mode client
	if _, err := c.Write(req); err != nil {
		return time.Time{}, err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return time.Time{}, err
	}
	if n < 48 || buf[0]&0x7 != 4 {
		return time.Time{}, errors.New("not an NTP answer")
	}
	return FromNTP(binary.BigEndian.Uint64(buf[40:48])), nil
}
