package clientmgmt

// The start page at http://klient.<domain>: how a user's own phone or computer
// comes to trust the company CA. It is on HTTP, since the device does not
// trust the company's certificates yet.

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"html/template"
	"net/http"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// CAFingerprint is the SHA-256 of the certificate in caPEM the way phones and
// computers show it, for example "AB:CD:…".
func CAFingerprint(caPEM []byte) (string, error) {
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return "", errors.New("the company CA is missing")
	}
	sum := sha256.Sum256(block.Bytes)
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i, x := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteByte(hexDigits[x>>4])
		b.WriteByte(hexDigits[x&15])
	}
	return b.String(), nil
}

// devicePlatform guesses the device from the browser, to open the right part
// of the page. An iPad can say that it is a Mac; both parts are on the page.
func devicePlatform(userAgent string) string {
	for _, p := range [][2]string{{"iPhone", "ios"}, {"iPad", "ios"}, {"Android", "android"}, {"Windows", "windows"}, {"Macintosh", "mac"}, {"Linux", "linux"}} {
		if strings.Contains(userAgent, p[0]) {
			return p[1]
		}
	}
	return ""
}

func (s *Server) startPage(w http.ResponseWriter, r *http.Request) {
	sum, err := CAFingerprint(s.CompanyCA)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	e := s.Store.Environment()
	var buf bytes.Buffer
	if err := startTmpl.Execute(&buf, struct {
		Platform, Fingerprint string
		Wifi                  *clientapi.Wifi
		Links                 []clientapi.Link
	}{devicePlatform(r.UserAgent()), sum, e.Wifi, e.Links}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	h.Set("Vary", "User-Agent")
	_, _ = w.Write(buf.Bytes())
}

var startTmpl = template.Must(template.New("start").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Set up your device</title>
<style>
:root { color-scheme:light dark; }
body { font:1rem/1.5 system-ui, sans-serif; max-width:40rem; margin:0 auto; padding:1.5rem 1rem; }
h1 { font-size:1.5rem; margin:0 0 .5rem; } h2 { font-size:1.1rem; margin:2rem 0 .5rem; }
details { border:1px solid color-mix(in srgb, CanvasText 20%, Canvas); border-radius:.5rem; padding:.75rem 1rem; margin:.5rem 0; }
summary { font-weight:600; cursor:pointer; }
a.button { display:inline-block; background:#0969da; color:white; text-decoration:none; padding:.6rem 1rem; border-radius:.35rem; }
li { margin:.35rem 0; } code { overflow-wrap:anywhere; } .note { opacity:.75; font-size:.9rem; }
</style>
</head>
<body>
<h1>Set up your device</h1>
<p>Install the company certificate on your own phone or computer, so that the company's pages open without warnings. The company's managed computers already have it.</p>

<details{{if eq .Platform "ios"}} open{{end}}><summary>iPhone and iPad</summary>
<p><a class="button" href="/foretaget.mobileconfig">Download the profile</a></p>
<ol>
<li>Open this page in Safari, tap the button and choose Allow.</li>
<li>Open Settings and tap Profile Downloaded, then Install. The phone says that the profile is not signed, which is expected.</li>
<li>Go to Settings &gt; General &gt; About &gt; Certificate Trust Settings and turn on the company's certificate.</li>
</ol></details>

<details{{if eq .Platform "android"}} open{{end}}><summary>Android</summary>
<p><a class="button" href="/ca.crt">Download the certificate</a></p>
<ol>
<li>Open Settings and search for "CA certificate".</li>
<li>Choose Install anyway and pick the downloaded file. The menus differ between phones.</li>
</ol></details>

<details{{if eq .Platform "windows"}} open{{end}}><summary>Windows</summary>
<p><a class="button" href="/ca.crt">Download the certificate</a></p>
<ol>
<li>Open the file and choose Install Certificate, then Current User.</li>
<li>Choose "Place all certificates in the following store" and Trusted Root Certification Authorities.</li>
<li>Answer Yes to the warning, and restart the browser.</li>
</ol></details>

<details{{if eq .Platform "mac"}} open{{end}}><summary>Mac</summary>
<p><a class="button" href="/foretaget.mobileconfig">Download the profile</a></p>
<ol>
<li>Open the downloaded file.</li>
<li>Open System Settings &gt; General &gt; Device Management, choose the profile and Install.</li>
</ol></details>

<details{{if eq .Platform "linux"}} open{{end}}><summary>Linux</summary>
<p><a class="button" href="/ca.crt">Download the certificate</a></p>
<p>In Firefox: Settings &gt; Privacy &amp; Security &gt; View Certificates &gt; Authorities &gt; Import. For the whole computer on Ubuntu and Debian:</p>
<p><code>sudo cp ca.crt /usr/local/share/ca-certificates/company-ca.crt &amp;&amp; sudo update-ca-certificates</code></p></details>

{{if .Wifi}}<p class="note">The profile for iPhone, iPad and Mac also has the Wi-Fi network {{.Wifi.SSID}}. Sign in to it with your username and password.</p>{{end}}

<h2>Check the certificate</h2>
<p>SHA-256 fingerprint. IT can compare it with the one on the conductor's Plan page.</p>
<p><code>{{.Fingerprint}}</code></p>
{{if .Links}}
<h2>Then continue to</h2>
<ul>{{range .Links}}<li><a href="{{.URL}}">{{.Name}}</a></li>{{end}}</ul>
{{end}}
</body>
</html>
`))
