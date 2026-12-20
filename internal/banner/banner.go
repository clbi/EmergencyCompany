// Package banner skriver meddelanden till maskinens skärmar, så att
// teknikern ser till exempel parningskoden eller dirigentens adress utan att
// logga in.
package banner

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

// Write skriver text till varje terminal i ttys (till exempel /dev/tty1 och
// /dev/ttyS0) och till w. Terminaler som inte går att öppna hoppas över.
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
