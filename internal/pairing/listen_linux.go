package pairing

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// listenOn opens a UDP socket that only sends on the card.
func listenOn(ctx context.Context, card string) (net.PacketConn, error) {
	c := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), card) }); cerr != nil {
			return cerr
		}
		return err
	}}
	return c.ListenPacket(ctx, "udp4", ":0")
}
