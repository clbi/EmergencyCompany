//go:build !linux

package pairing

import (
	"context"
	"net"
)

// listenOn only chooses the card on Linux, which is what the hosts run.
func listenOn(ctx context.Context, _ string) (net.PacketConn, error) {
	var c net.ListenConfig
	return c.ListenPacket(ctx, "udp4", ":0")
}
