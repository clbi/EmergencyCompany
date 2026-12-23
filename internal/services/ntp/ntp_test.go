package ntp

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestServeAnswersClient(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixed := time.Date(2026, 12, 20, 12, 0, 0, 500_000_000, time.UTC)
	go func() { _ = Serve(ctx, pc, Config{}, func() time.Time { return fixed }) }()

	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	req := make([]byte, 48)
	req[0] = 4<<3 | 3 // v4, klient
	binary.BigEndian.PutUint64(req[40:48], 0x1122334455667788)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 64)
	n, err := c.Read(resp)
	if err != nil || n != 48 {
		t.Fatalf("%d %v", n, err)
	}
	if resp[0]&0x7 != 4 || (resp[0]>>3)&0x7 != 4 || resp[1] != 10 {
		t.Fatalf("wrong header: %x", resp[:4])
	}
	if binary.BigEndian.Uint64(resp[24:32]) != 0x1122334455667788 {
		t.Fatal("originate was not copied")
	}
	got := FromNTP(binary.BigEndian.Uint64(resp[40:48]))
	if d := got.Sub(fixed); d < -time.Millisecond || d > time.Millisecond {
		t.Fatalf("tid %v, ville %v", got, fixed)
	}
	qctx, qcancel := context.WithTimeout(ctx, 2*time.Second)
	defer qcancel()
	if got, err := Query(qctx, pc.LocalAddr().String()); err != nil || got.Sub(fixed).Abs() > time.Millisecond {
		t.Fatalf("Query: %v %v", got, err)
	}
}

func TestIgnoresNonClientPackets(t *testing.T) {
	req := make([]byte, 48)
	req[0] = 4<<3 | 4 // server mode
	if _, ok := Response(req, time.Now(), time.Now, 10); ok {
		t.Fatal("answered a server packet")
	}
	if _, ok := Response(req[:10], time.Now(), time.Now, 10); ok {
		t.Fatal("answered a too short packet")
	}
}
