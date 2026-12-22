package nettest

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// dialThrough connects through the card, whatever the routing table prefers.
func dialThrough(ctx context.Context, card, addr string) (net.Conn, error) {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), card) }); cerr != nil {
			return cerr
		}
		return err
	}}
	return d.DialContext(ctx, "tcp4", addr)
}
