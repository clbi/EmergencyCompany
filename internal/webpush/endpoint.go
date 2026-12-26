package webpush

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// pushServices are the hosts that browsers get their push addresses from. A
// name that begins with a dot covers every host under it.
var pushServices = []string{
	"fcm.googleapis.com",                // Chrome and other browsers based on Chromium
	"updates.push.services.mozilla.com", // Firefox
	".push.apple.com",                   // Safari and web apps on iPhone
	".notify.windows.com",               // Edge on Windows
}

// CheckEndpoint parses the address in a subscription and refuses everything
// but https to a known push service. Without that a user could make the server
// send requests to any address it can reach, for example inside the network.
func CheckEndpoint(endpoint string) (*url.URL, error) {
	if len(endpoint) > 4096 {
		return nil, errors.New("the push address is too long")
	}
	// The errors do not contain the address, since it is a secret.
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, errors.New("the push address is not valid")
	}
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("the push address must be a plain https address")
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, errors.New("the push address must use port 443")
	}
	host := strings.ToLower(u.Hostname())
	if !knownService(host) {
		return nil, fmt.Errorf("%q is not a known push service", host)
	}
	// Without the port, so that the host is also the origin that the VAPID
	// token is made for.
	u.Host = host
	return u, nil
}

func knownService(host string) bool {
	for _, s := range pushServices {
		if !strings.HasPrefix(s, ".") {
			if host == s {
				return true
			}
		} else if name, ok := strings.CutSuffix(host, s); ok && name != "" {
			return true
		}
	}
	return false
}

// newHTTPClient creates a client that only connects to public addresses, also
// if the DNS answer for a push service has been forged, and that does not
// follow redirects to somewhere else.
func newHTTPClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: onlyPublic}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 4,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// notPublic are the ranges that netip has no method for.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // shared by the operator's customers
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // IPv4 addresses behind NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"), // IPv4 addresses in 6to4
}

// onlyPublic is called with the address that the name was resolved to, just
// before the connection is made.
func onlyPublic(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap()
	ok := ip.IsGlobalUnicast() && !ip.IsPrivate()
	for _, p := range notPublic {
		ok = ok && !p.Contains(ip)
	}
	if !ok {
		return fmt.Errorf("%s is not a public address", ip)
	}
	return nil
}
