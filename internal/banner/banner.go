// Package banner writes messages to the machine's screens, so that the
// technician sees for example the pairing code or the conductor's address without
// signing in.
package banner

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

// Write writes text to each terminal in ttys (for example /dev/tty1 and
// /dev/ttyS0) and to w. Terminals that cannot be opened are skipped.
func Write(w io.Writer, ttys []string, text string) {
	if w != nil {
		_, _ = io.WriteString(w, text)
	}
	for _, t := range ttys {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		f, err := os.OpenFile(t, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			continue
		}
		_, _ = io.WriteString(f, strings.ReplaceAll(text, "\n", "\r\n"))
		_ = f.Close()
	}
}

// Box ramar in rader.
func Box(lines ...string) string {
	var b strings.Builder
	b.WriteString("\n  ================================================\n")
	for _, l := range lines {
		fmt.Fprintf(&b, "   %s\n", l)
	}
	b.WriteString("  ================================================\n\n")
	return b.String()
}

// Addresses returnerar maskinens globala IPv4-adresser.
func Addresses() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ipn.IP.String())
	}
	return out
}
