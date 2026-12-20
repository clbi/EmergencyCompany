package mattermost

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/services/idp"
)

func TestWorkloads(t *testing.T) {
	s := Settings{SiteURL: "https://chatt.exempel.se", BindIP: "10.20.0.5", Issuer: "https://id.exempel.se/", ClientID: "mattermost",
		ClientSecret: "hemlis", DBPassword: "dbHemlis123", CAPEM: "ca", CertPEM: "crt", KeyPEM: "key"}
	ws, err := Workloads(s)
	if err != nil {
		t.Fatal(err)
	}
	db, app := ws[0], ws[1]
	if db.Network != "ec" || app.Network != "ec" || db.Env["PGDATA"] != "/data/pgdata" {
		t.Fatalf("databasen: %+v", db)
	}
	if !strings.Contains(app.Env["MM_SQLSETTINGS_DATASOURCE"], "@ec-mattermost-db:5432/") {
		t.Fatalf("datakälla: %s", app.Env["MM_SQLSETTINGS_DATASOURCE"])
	}
	if app.Env["MM_GITLABSETTINGS_USERAPIENDPOINT"] != "https://id.exempel.se/api/v4/user" || app.Owner != 2000 {
		t.Fatalf("chatten: %+v", app.Env)
	}
	if p := app.Ports[0]; p.HostIP != "10.20.0.5" || p.Host != 443 || p.Container != 8065 {
		t.Fatalf("port: %+v", p)
	}
	if RedirectURI("https://chatt.exempel.se/") != "https://chatt.exempel.se/signup/gitlab/complete" {
		t.Fatal("RedirectURI")
	}
	for _, bad := range []Settings{{SiteURL: "http://x"}, {SiteURL: "https://x"}, func() Settings { b := s; b.DBPassword = "a@b"; return b }()} {
		if _, err := Workloads(bad); err == nil {
			t.Errorf("%+v godtogs", bad)
		}
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test-CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{c, key}
}

func (ca *testCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

func (ca *testCA) issue(t *testing.T, name string) (string, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
}

type dir map[string]string

func (d dir) Authenticate(uid, pw string) (idp.Identity, error) {
	if d[uid] == "" || d[uid] != pw {
		return idp.Identity{}, idp.ErrBadCredentials
	}
	return d.Lookup(uid)
}

func (d dir) Lookup(uid string) (idp.Identity, error) {
	return idp.Identity{UID: uid, Name: "Anna Svensson", GivenName: "Anna", Surname: "Svensson", Mail: uid + "@exempel.se"}, nil
}

// TestMattermostLoginThroughIdP kör riktiga Mattermost- och PostgreSQL-
// containrar och loggar in genom identitetstjänsten. Det tar ett par
// minuter och kräver root, podman och att imagesen finns; kör med
// EC_MATTERMOST_TEST=1.
func TestMattermostLoginThroughIdP(t *testing.T) {
	if os.Getenv("EC_MATTERMOST_TEST") == "" {
		t.Skip("sätt EC_MATTERMOST_TEST=1 (kräver root, podman och Mattermost-imagen)")
	}
	// Podman skickar annars vidare värdens proxy till containrarna.
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(k, "")
	}
	const (
		idpHost  = "host.containers.internal"
		siteHost = "localhost"
		sitePort = 18443
	)
	ca := newCA(t)
	idpCert, idpKey := ca.issue(t, idpHost)
	mmCert, mmKey := ca.issue(t, siteHost)
	site := "https://" + siteHost + ":" + strconv.Itoa(sitePort)

	// Identitetstjänsten på värden; containern når den via host.containers.internal.
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://" + idpHost + ":" + strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	srv, err := idp.NewServer(idp.Config{Issuer: issuer, Company: "Exempel AB", Clients: []idp.Client{{
		ID: "mattermost", Name: "Chatten", SecretSHA256: idp.HashSecret("mm-klient-hemlis"), RedirectURIs: []string{RedirectURI(site)}, GitLab: true,
	}}}, dir{"anna": "rätt-lösenord"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pair, _ := tls.X509KeyPair([]byte(idpCert), []byte(idpKey))
	hs := &http.Server{Handler: srv.Handler(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}}
	go func() { _ = hs.ServeTLS(l, "", "") }()
	defer func() { _ = hs.Close() }()

	ws, err := Workloads(Settings{SiteURL: site, BindIP: "127.0.0.1", Port: sitePort, Issuer: issuer, ClientID: "mattermost",
		ClientSecret: "mm-klient-hemlis", DBPassword: "dbLosen123", CAPEM: ca.pem(), CertPEM: mmCert, KeyPEM: mmKey})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	rt := &runtime.Containers{DataRoot: t.TempDir()}
	for _, w := range ws {
		if _, err := rt.Apply(ctx, w); err != nil {
			t.Fatalf("%s: %v", w.Name, err)
		}
		name := w.Name
		defer func() { _ = rt.Remove(context.Background(), name) }()
	}
	defer func() { _ = exec.Command("podman", "network", "rm", "-f", "ec").Run() }()

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	jar, _ := cookiejar.New(nil)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots},
			DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, n, strings.Replace(addr, idpHost, "127.0.0.1", 1))
			}}}

	// Vänta tills Mattermost svarar.
	deadline := time.Now().Add(5 * time.Minute)
	for {
		r, err := c.Get(site + "/api/v4/system/ping")
		if err == nil {
			_ = r.Body.Close()
			if r.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			out, _ := exec.Command("podman", "logs", "--tail", "40", "ec-mattermost").CombinedOutput()
			t.Fatalf("Mattermost startade inte: %v\n%s", err, out)
		}
		time.Sleep(3 * time.Second)
	}

	get := func(u string) *http.Response {
		r, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	read := func(r *http.Response) string {
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return string(b)
	}
	// Mattermosts GitLab-knapp → identitetstjänsten.
	r := get(site + "/oauth/gitlab/login")
	loc := r.Header.Get("Location")
	_ = read(r)
	if !strings.HasPrefix(loc, issuer+"/authorize") {
		t.Fatalf("Mattermost skickade inte till identitetstjänsten: %d %s", r.StatusCode, loc)
	}
	page := read(get(loc))
	i := strings.Index(page, `name="req" value="`)
	if i < 0 {
		t.Fatalf("ingen inloggningssida: %s", page)
	}
	req := page[i+18:]
	req = req[:strings.IndexByte(req, '"')]
	r, err = c.PostForm(issuer+"/login", url.Values{"req": {req}, "username": {"anna"}, "password": {"rätt-lösenord"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode == http.StatusOK { // erbjudande om passkey: hoppa över
		p := read(r)
		i := strings.Index(p, `<a href="`)
		href := p[i+9:]
		r = get(issuer + strings.TrimPrefix(html.UnescapeString(href[:strings.IndexByte(href, '"')]), issuer))
	}
	loc = r.Header.Get("Location")
	_ = read(r)
	if !strings.HasPrefix(loc, RedirectURI(site)) {
		t.Fatalf("identitetstjänsten skickade inte tillbaka till Mattermost: %s", loc)
	}
	r = get(loc)
	body := read(r)
	if r.StatusCode >= 400 {
		out, _ := exec.Command("podman", "logs", "--tail", "30", "ec-mattermost").CombinedOutput()
		t.Fatalf("Mattermost godtog inte inloggningen: %d %s\n%s", r.StatusCode, body, out)
	}
	meReq, _ := http.NewRequest("GET", site+"/api/v4/users/me", nil)
	meReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	r, err = c.Do(meReq)
	if err != nil {
		t.Fatal(err)
	}
	var me map[string]any
	_ = json.NewDecoder(r.Body).Decode(&me)
	_ = r.Body.Close()
	if me["username"] != "anna" || me["auth_service"] != "gitlab" || me["email"] != "anna@exempel.se" {
		t.Fatalf("inloggad som: %d %v", r.StatusCode, me)
	}
	t.Logf("inloggad i Mattermost som %v (%v %v), roller %v", me["username"], me["first_name"], me["last_name"], me["roles"])
}
