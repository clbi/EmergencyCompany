package radius

import (
	"bytes"
	"crypto/md5" //nolint:gosec
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/pki"
)

const secret = "a-long-shared-secret-1"

type fakeDir map[string]string

func (f fakeDir) Authenticate(uid, password string) (idp.Identity, error) {
	if p, ok := f[uid]; ok && p == password {
		g := []string{"personal"}
		if uid == "gäst" {
			g = []string{"gäster"}
		}
		return idp.Identity{UID: uid, Groups: g}, nil
	}
	return idp.Identity{}, idp.ErrBadCredentials
}

func TestPacketRoundTripAndAuthenticators(t *testing.T) {
	req := &packet{code: codeAccessRequest, id: 7}
	copy(req.auth[:], "0123456789abcdef")
	req.add(attrEAPMessage, bytes.Repeat([]byte{1}, 600))
	req.attrs = append(req.attrs, attr{attrMessageAuthenticator, make([]byte, 16)})
	raw := req.marshal()
	p, err := parsePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(p.joined(attrEAPMessage)); got != 600 {
		t.Fatalf("EAP-Message: %d byte", got)
	}
	if messageAuthenticatorOK(raw, []byte(secret)) {
		t.Fatal("zeroed Message-Authenticator was accepted")
	}
	resp := response(p, codeAccessAccept, nil, []byte(secret))
	// Response Authenticator = MD5(code+id+length+request auth+attributes+secret).
	chk := append([]byte(nil), resp...)
	copy(chk[4:20], req.auth[:])
	h := md5.Sum(append(chk, secret...)) //nolint:gosec
	if !bytes.Equal(h[:], resp[4:20]) {
		t.Fatal("wrong Response Authenticator")
	}
}

func TestMPPEKeyDecrypts(t *testing.T) {
	var auth [16]byte
	copy(auth[:], "authenticator!!!")
	key := bytes.Repeat([]byte{0xab}, 32)
	a := mppeKey(msMPPERecvKey, key, []byte(secret), auth)
	v := a.value
	if binary.BigEndian.Uint32(v[:4]) != vendorMicrosoft || v[4] != msMPPERecvKey || int(v[5]) != len(v)-4 {
		t.Fatal("wrong attribute header")
	}
	salt, c := v[6:8], v[8:]
	var plain []byte
	prev := append(auth[:], salt...)
	for i := 0; i < len(c); i += 16 {
		b := md5.Sum(append([]byte(secret), prev...)) //nolint:gosec
		for j := range 16 {
			plain = append(plain, c[i+j]^b[j])
		}
		prev = c[i : i+16]
	}
	if plain[0] != 32 || !bytes.Equal(plain[1:33], key) {
		t.Fatal("the key was decrypted wrongly")
	}
}

func TestParseAVPs(t *testing.T) {
	avp := func(code uint32, v string) []byte {
		b := binary.BigEndian.AppendUint32(nil, code)
		n := 8 + len(v)
		b = append(b, 0x40, byte(n>>16), byte(n>>8), byte(n))
		b = append(b, v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	b := append(avp(1, "anna"), avp(2, "hemligt\x00\x00\x00\x00\x00\x00\x00\x00\x00")...)
	u, p, ok, err := parseAVPs(b)
	if err != nil || !ok || u != "anna" || p != "hemligt" {
		t.Fatalf("%q %q %v %v", u, p, ok, err)
	}
	if _, _, ok, _ := parseAVPs(b[:10]); ok {
		t.Fatal("incomplete data was accepted")
	}
}

// startServer starts a server with a certificate from the company PKI and
// returns the address and the CA file.
func startServer(t *testing.T, groups []string, clients ...Client) (string, string) {
	t.Helper()
	dir := t.TempDir()
	ca, err := pki.NewServer(pki.Config{Domain: "exempel.lan", BaseURL: "https://pki.exempel.lan"}, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.ServerCertificate([]string{"radius.exempel.lan"})
	if err != nil {
		t.Fatal(err)
	}
	if len(clients) == 0 {
		clients = []Client{{Name: "ap1", Address: "127.0.0.0/8", Secret: secret}}
	}
	srv, err := NewServer(clients, cert, fakeDir{"anna": "rätt lösen", "gäst": "gäst-lösen"}, groups, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() { _ = srv.Serve(pc) }()
	return pc.LocalAddr().String(), filepath.Join(dir, "ca.crt")
}

func eapolTest(t *testing.T, addr, caFile, user, password, extra string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("eapol_test")
	if err != nil {
		t.Skip("eapol_test missing (apt install eapoltest)")
	}
	conf := filepath.Join(t.TempDir(), "eap.conf")
	c := fmt.Sprintf(`network={
	key_mgmt=WPA-EAP
	eap=TTLS
	identity="%s"
	anonymous_identity="anonymous"
	password="%s"
	phase2="auth=PAP"
	ca_cert="%s"
	domain_suffix_match="radius.exempel.lan"
	%s
}
`, user, password, caFile, extra)
	if err := os.WriteFile(conf, []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(addr)
	out, err := exec.Command(bin, "-c", conf, "-a", host, "-p", port, "-s", secret, "-t", "4", "-r", "0").CombinedOutput()
	return string(out), err
}

func TestEAPTTLSWithEapolTest(t *testing.T) {
	addr, caFile := startServer(t, []string{"personal"})
	out, err := eapolTest(t, addr, caFile, "anna", "rätt lösen", "")
	if err != nil || !strings.Contains(out, "MPPE keys OK: 1") {
		t.Fatalf("right password: %v\n%s", err, tail(out))
	}
	// Large fragments: force small EAP packets from the client.
	out, err = eapolTest(t, addr, caFile, "anna", "rätt lösen", "fragment_size=200")
	if err != nil || !strings.Contains(out, "MPPE keys OK: 1") {
		t.Fatalf("with fragments: %v\n%s", err, tail(out))
	}
	for _, tc := range []struct{ user, pass string }{{"anna", "fel"}, {"okänd", "x"}, {"gäst", "gäst-lösen"}} {
		out, err := eapolTest(t, addr, caFile, tc.user, tc.pass, "")
		if err == nil || !strings.Contains(out, "Access-Reject") {
			t.Fatalf("%s/%s was approved:\n%s", tc.user, tc.pass, tail(out))
		}
	}
}

func TestUnknownClientIgnored(t *testing.T) {
	addr, caFile := startServer(t, nil, Client{Name: "annan", Address: "10.0.0.1", Secret: secret})
	out, err := eapolTest(t, addr, caFile, "anna", "rätt lösen", "")
	if err == nil || strings.Contains(out, "Access-Accept") {
		t.Fatalf("unknown client got an answer:\n%s", tail(out))
	}
}

func TestShortSecretRejected(t *testing.T) {
	_, err := NewServer([]Client{{Name: "ap", Address: "10.0.0.1", Secret: "kort"}}, tls.Certificate{}, fakeDir{}, nil, nil)
	if err == nil {
		t.Fatal("short secret was accepted")
	}
	_, err = NewServer([]Client{{Name: "ap", Address: "not-an-address", Secret: secret}}, tls.Certificate{}, fakeDir{}, nil, nil)
	if err == nil {
		t.Fatal("invalid address was accepted")
	}
}

// Utan Message-Authenticator ignoreras paketet (BlastRADIUS).
func TestRequiresMessageAuthenticator(t *testing.T) {
	srv, err := NewServer([]Client{{Name: "ap", Address: "127.0.0.1", Secret: secret}}, tls.Certificate{}, fakeDir{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := &packet{code: codeAccessRequest, id: 1}
	req.add(attrEAPMessage, (&eapPacket{code: eapResponse, id: 1, typ: eapTypeIdentity, data: []byte("anna")}).marshal())
	from := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:5000"))
	if resp := srv.Handle(req.marshal(), from); resp != nil {
		t.Fatal("packet without Message-Authenticator was answered")
	}
}

func tail(s string) string {
	l := strings.Split(s, "\n")
	if len(l) > 40 {
		l = l[len(l)-40:]
	}
	return strings.Join(l, "\n")
}
