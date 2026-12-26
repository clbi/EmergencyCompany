package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// The example in RFC 8291, section 5.
const (
	rfcPlain          = "When I grow up, I want to be a watermelon"
	rfcAuth           = "BTBZMqHH6r4Tts7J_aSIgg"
	rfcBrowserPublic  = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	rfcBrowserPrivate = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
	rfcServerPublic   = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
	rfcServerPrivate  = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
	rfcSalt           = "DGv6ra1nlYgDCS1FRnbzlw"
	rfcBody           = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml" +
		"mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
		"pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
)

func TestEncryptionExampleInRFC8291(t *testing.T) {
	pub, auth, err := Keys{P256dh: rfcBrowserPublic, Auth: rfcAuth}.decode()
	if err != nil {
		t.Fatal(err)
	}
	priv := must(ecdh.P256().NewPrivateKey(must(decode64(rfcServerPrivate))))
	if got := b64(priv.PublicKey().Bytes()); got != rfcServerPublic {
		t.Fatalf("the server's public key is %s", got)
	}
	salt := must(decode64(rfcSalt))
	// The values in appendix A.
	key, nonce, err := contentKey(pub, auth, priv, salt)
	if err != nil {
		t.Fatal(err)
	}
	if b64(key) != "oIhVW04MRdy2XN9CiKLxTg" || b64(nonce) != "4h_95klXJ5E_qnoN" {
		t.Errorf("key %s, nonce %s", b64(key), b64(nonce))
	}
	body, err := seal(pub, auth, priv, salt, []byte(rfcPlain), 0)
	if err != nil {
		t.Fatal(err)
	}
	if b64(body) != rfcBody {
		t.Errorf("the body is\n%s, want\n%s", b64(body), rfcBody)
	}
}

// open decrypts a body the way a browser does.
func open(t *testing.T, priv *ecdh.PrivateKey, auth, body []byte) []byte {
	t.Helper()
	server, err := ecdh.P256().NewPublicKey(body[21:86])
	if err != nil {
		t.Fatal(err)
	}
	// The derivation is the same on both sides, apart from the order of the
	// public keys, so it is written out here from the browser's side.
	mac := func(key []byte, parts ...[]byte) []byte {
		h := hmac.New(sha256.New, key)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	shared := must(priv.ECDH(server))
	ikm := mac(mac(auth, shared), []byte("WebPush: info\x00"), priv.PublicKey().Bytes(), body[21:86], []byte{1})
	prk := mac(body[:16], ikm)
	key := mac(prk, []byte("Content-Encoding: aes128gcm\x00\x01"))[:16]
	nonce := mac(prk, []byte("Content-Encoding: nonce\x00\x01"))[:12]
	gcm := must(cipher.NewGCM(must(aes.NewCipher(key))))
	plain, err := gcm.Open(nil, nonce, body[86:], nil)
	if err != nil {
		t.Fatal(err)
	}
	plain = bytes.TrimRight(plain, "\x00")
	if len(plain) == 0 || plain[len(plain)-1] != 2 {
		t.Fatal("the padding delimiter is missing")
	}
	return plain[:len(plain)-1]
}

func TestEncryptAndDecrypt(t *testing.T) {
	priv := must(ecdh.P256().NewPrivateKey(must(decode64(rfcBrowserPrivate))))
	keys := Keys{P256dh: rfcBrowserPublic, Auth: rfcAuth + "=="}
	auth := must(decode64(rfcAuth))
	sizes := map[int]bool{}
	for _, n := range []int{0, 1, 100, 255, 256, 3900, MaxPayload} {
		payload := bytes.Repeat([]byte("x"), n)
		body, err := encrypt(keys, payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > recordSize {
			t.Errorf("%d bytes became %d", n, len(body))
		}
		if got := open(t, priv, auth, body); !bytes.Equal(got, payload) {
			t.Errorf("%d bytes came out as %d", n, len(got))
		}
		if n < paddingStep {
			sizes[len(body)] = true
		}
	}
	if len(sizes) != 1 {
		t.Error("short messages can be told apart by their length")
	}
	if _, err := encrypt(keys, make([]byte, MaxPayload+1)); err == nil {
		t.Error("a message that is too large was accepted")
	}
	a, b := must(encrypt(keys, nil)), must(encrypt(keys, nil))
	if bytes.Equal(a[:86], b[:86]) {
		t.Error("the salt and the key are reused")
	}
}

// verify checks an Authorization header and returns the token's claims.
func verify(t *testing.T, header string) map[string]any {
	t.Helper()
	rest, ok := strings.CutPrefix(header, "vapid t=")
	jwt, k, ok2 := strings.Cut(rest, ", k=")
	parts := strings.Split(jwt, ".")
	if !ok || !ok2 || len(parts) != 3 {
		t.Fatalf("the header is %q", header)
	}
	point := must(ecdh.P256().NewPublicKey(must(decode64(k))))
	pub := must(x509.ParsePKIXPublicKey(must(x509.MarshalPKIXPublicKey(point)))).(*ecdsa.PublicKey)
	sig := must(decode64(parts[2]))
	if len(sig) != 64 {
		t.Fatalf("the signature is %d bytes", len(sig))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the signature is wrong")
	}
	if h := string(must(decode64(parts[0]))); h != `{"typ":"JWT","alg":"ES256"}` {
		t.Errorf("the token's header is %s", h)
	}
	var claims map[string]any
	if err := json.Unmarshal(must(decode64(parts[1])), &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestTokenExampleInRFC8292(t *testing.T) {
	const (
		// Section 2.4.
		signed = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjE0NTM1MjM3NjgsInN1YiI6Im1haWx0bzpwdXNoQGV4YW1wbGUuY29tIn0"
		sig    = "i3CYb7t4xfxCDquptFOepC9GAu_HLGkMlMuCGSK2rpiUfnK9ojFwDXb1JrErtmysazNjjvW2L9OkSSHzvoD1oA"
		public = "BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic-dRuU_RCPCfA5aq9ojSwk5Y2EmClBPs"
	)
	// The example verifies with the same check that our own tokens pass.
	verify(t, "vapid t="+signed+"."+sig+", k="+public)
	// Our token for the same claims is the same up to the signature, which is
	// different every time.
	k := must(NewKey())
	jwt := must(k.sign("https://push.example.net", "mailto:push@example.com", time.Unix(1453523768, 0)))
	if !strings.HasPrefix(jwt, signed+".") {
		t.Errorf("the token is %s", jwt)
	}
	verify(t, "vapid t="+jwt+", k="+k.Public())
}

func TestTokensAreReused(t *testing.T) {
	now := time.Unix(1800000000, 0)
	v := &vapid{key: must(NewKey()), contact: "mailto:it@example.com", now: func() time.Time { return now }}
	first := must(v.authorization("https://a.example"))
	claims := verify(t, first)
	if claims["aud"] != "https://a.example" || claims["sub"] != "mailto:it@example.com" ||
		claims["exp"] != float64(now.Add(12*time.Hour).Unix()) {
		t.Errorf("the claims are %v", claims)
	}
	if must(v.authorization("https://b.example")) == first {
		t.Error("two push services got the same token")
	}
	now = now.Add(5 * time.Hour)
	if must(v.authorization("https://a.example")) != first {
		t.Error("the token was not reused")
	}
	now = now.Add(2 * time.Hour)
	if must(v.authorization("https://a.example")) == first {
		t.Error("the token was not renewed")
	}
	now = now.Add(-24 * time.Hour)
	if exp := verify(t, must(v.authorization("https://a.example")))["exp"].(float64); exp > float64(now.Add(24*time.Hour).Unix()) {
		t.Error("the token is valid for too long after the clock was set back")
	}
}

func TestLoadKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vapid.pem")
	a, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.Public() != b.Public() || len(must(decode64(a.Public()))) != 65 {
		t.Errorf("the keys are %s and %s", a.Public(), b.Public())
	}
	if st := must(os.Stat(path)); st.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode is %v", st.Mode())
	}
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(path); err == nil {
		t.Error("a damaged key was accepted")
	}
	if string(must(os.ReadFile(path))) != "damaged" {
		t.Error("a damaged key was replaced")
	}
}

func TestCheckEndpoint(t *testing.T) {
	for _, s := range []string{
		"https://fcm.googleapis.com/fcm/send/abc:def",
		"https://updates.push.services.mozilla.com/wpush/v2/abc",
		"https://web.push.apple.com/abc",
		"https://wns2-by3p.notify.windows.com/w/?token=abc%2f",
		"https://FCM.googleapis.com:443/fcm/send/abc",
	} {
		if u, err := CheckEndpoint(s); err != nil {
			t.Errorf("%s: %v", s, err)
		} else if u.Host != strings.ToLower(u.Hostname()) {
			t.Errorf("%s has the host %s", s, u.Host)
		}
	}
	for _, s := range []string{
		"",
		"http://fcm.googleapis.com/x",
		"https://fcm.googleapis.com:8443/x",
		"https://user@fcm.googleapis.com/x",
		"https://fcm.googleapis.com@10.0.0.1/x",
		"https://fcm.googleapis.com.evil.example/x",
		"https://storage.googleapis.com/x",
		"https://evilpush.apple.com/x",
		"https://.push.apple.com/x",
		"https://push.apple.com/x",
		"https://10.0.0.1/x",
		"https://[::1]/x",
		"https://localhost/x",
		"https://evil.example/#.push.apple.com",
		"https://evil.example\\.push.apple.com/x",
		"https://fcm.googleapis.com/" + strings.Repeat("x", 5000),
	} {
		if _, err := CheckEndpoint(s); err == nil {
			t.Errorf("%.80s was accepted", s)
		}
	}
}

func TestOnlyPublicAddresses(t *testing.T) {
	for _, a := range []string{"142.250.74.10:443", "[2a00:1450:400f:801::200a]:443"} {
		if err := onlyPublic("tcp", a, nil); err != nil {
			t.Error(err)
		}
	}
	for _, a := range []string{
		"127.0.0.1:443", "10.0.0.1:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:443",
		"100.64.0.1:443", "0.0.0.0:443", "224.0.0.1:443", "255.255.255.255:443",
		"[::1]:443", "[::]:443", "[fe80::1]:443", "[fd00::1]:443", "[::ffff:10.0.0.1]:443",
		"[64:ff9b::a00:1]:443", "[2002:a00:1::]:443",
	} {
		if err := onlyPublic("tcp", a, nil); err == nil {
			t.Errorf("%s was accepted", a)
		}
	}
	// The real client uses the check.
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	resp, err := newHTTPClient().Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the client connected to a local address")
	}
	if !strings.Contains(err.Error(), "not a public address") {
		t.Error(err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// sender gives a sender whose requests go to f instead of the internet.
func sender(t *testing.T, f roundTrip) *Sender {
	t.Helper()
	s, err := NewSender(must(NewKey()), "mailto:it@example.com")
	if err != nil {
		t.Fatal(err)
	}
	s.http.Transport = f
	return s
}

func answer(status int, body string, header http.Header) *http.Response {
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func TestSend(t *testing.T) {
	priv := must(ecdh.P256().GenerateKey(rand.Reader))
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	var sub Subscription
	// As it comes from the browser.
	if err := json.Unmarshal([]byte(`{"endpoint":"https://web.push.apple.com:443/secret","expirationTime":null,"keys":{"p256dh":"`+
		b64(priv.PublicKey().Bytes())+`","auth":"`+b64(auth)+`"}}`), &sub); err != nil {
		t.Fatal(err)
	}
	if err := sub.Check(); err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	var body []byte
	s := sender(t, func(r *http.Request) (*http.Response, error) {
		got, body = r, must(io.ReadAll(r.Body))
		return answer(http.StatusCreated, "", nil), nil
	})
	if err := s.Send(context.Background(), sub, Message{Payload: []byte("hello"), TTL: time.Hour, Urgency: High, Topic: "channel-1"}); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodPost || got.URL.String() != "https://web.push.apple.com/secret" {
		t.Errorf("%s %s", got.Method, got.URL)
	}
	for k, want := range map[string]string{"TTL": "3600", "Urgency": "high", "Topic": "channel-1", "Content-Encoding": "aes128gcm"} {
		if v := got.Header.Get(k); v != want {
			t.Errorf("%s is %q", k, v)
		}
	}
	if aud := verify(t, got.Header.Get("Authorization"))["aud"]; aud != "https://web.push.apple.com" {
		t.Errorf("the token is for %v", aud)
	}
	if p := open(t, priv, auth, body); string(p) != "hello" {
		t.Errorf("the message is %q", p)
	}
}

func TestSendErrors(t *testing.T) {
	sub := Subscription{Endpoint: "https://fcm.googleapis.com/fcm/send/secret", Keys: Keys{P256dh: rfcBrowserPublic, Auth: rfcAuth}}
	ctx := context.Background()
	calls := 0
	var resp *http.Response
	var fail error
	s := sender(t, func(*http.Request) (*http.Response, error) {
		calls++
		return resp, fail
	})

	for _, status := range []int{404, 410} {
		resp = answer(status, "", nil)
		if err := s.Send(ctx, sub, Message{}); !errors.Is(err, ErrGone) {
			t.Errorf("%d gave %v", status, err)
		}
	}

	resp = answer(429, `{"reason":"TooManyRequests"}`, http.Header{"Retry-After": {"120"}})
	var se *StatusError
	if err := s.Send(ctx, sub, Message{}); !errors.As(err, &se) || !se.Temporary() ||
		se.RetryAfter != 2*time.Minute || se.Reason != "TooManyRequests" {
		t.Errorf("429 gave %v", err)
	}
	resp = answer(403, "wrong key", nil)
	if err := s.Send(ctx, sub, Message{}); !errors.As(err, &se) || se.Temporary() || se.Reason != "wrong key" {
		t.Errorf("403 gave %v", err)
	}

	calls = 0
	resp = answer(307, "", http.Header{"Location": {"http://10.0.0.1/"}})
	if err := s.Send(ctx, sub, Message{}); !errors.As(err, &se) || calls != 1 {
		t.Errorf("a redirect gave %v after %d requests", err, calls)
	}

	resp, fail = nil, errors.New("no route")
	if err := s.Send(ctx, sub, Message{}); !errors.Is(err, fail) || strings.Contains(err.Error(), "secret") {
		t.Errorf("no connection gave %v", err)
	}

	// Nothing is sent if the message or the subscription is wrong.
	calls = 0
	local, badKey, badAuth := sub, sub, sub
	local.Endpoint = "https://10.0.0.1/"
	badKey.Keys.P256dh = b64(append([]byte{4}, make([]byte, 64)...))
	badAuth.Keys.Auth = "AAAA"
	for _, b := range []Subscription{local, badKey, badAuth} {
		if b.Check() == nil || s.Send(ctx, b, Message{}) == nil {
			t.Errorf("%+v was accepted", b)
		}
	}
	for _, m := range []Message{{TTL: -1}, {Urgency: "now"}, {Topic: "å"}, {Topic: strings.Repeat("a", 33)}, {Topic: "a\r\nb"}, {Payload: make([]byte, 5000)}} {
		if s.Send(ctx, sub, m) == nil {
			t.Errorf("TTL %v, urgency %q, topic %q, %d bytes was accepted", m.TTL, m.Urgency, m.Topic, len(m.Payload))
		}
	}
	if calls != 0 {
		t.Errorf("%d requests were sent", calls)
	}
}

func TestContact(t *testing.T) {
	k := must(NewKey())
	for _, c := range []string{"mailto:it@example.com", "https://example.com/contact"} {
		if _, err := NewSender(k, c); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	for _, c := range []string{"", "it@example.com", "http://example.com", "mailto:", "https:"} {
		if _, err := NewSender(k, c); err == nil {
			t.Errorf("%q was accepted", c)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"": 0, "x": 0, "-5": 0, "30": 30 * time.Second, "9999999999": 24 * time.Hour,
		"Sat, 26 Dec 2026 12:01:00 GMT": time.Minute, "Sat, 26 Dec 2026 11:00:00 GMT": 0,
	} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("%q gave %v", v, got)
		}
	}
}
