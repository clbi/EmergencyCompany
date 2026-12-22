//go:build !linux

package nettest

import (
	"context"
	"net"
)

// dialThrough only chooses the card on Linux, which is what the hosts run.
func dialThrough(ctx context.Context, _, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", addr)
}
