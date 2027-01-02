package clientmgmt

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

func TestStartPage(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.LoadOrCreateCA(filepath.Join(dir, "ca"), "Contoso CA")
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(dir, "klienter.json"), clientapi.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: store, CompanyCA: pki.EncodeCert(ca.Cert), BaseURL: "https://clients.contoso.se"}
	get := func(ua string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("User-Agent", ua)
		w := httptest.NewRecorder()
		s.PublicHandler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	page := get("Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X)")
	if strings.Count(page, "<details open>") != 1 || !strings.Contains(page, "<details open><summary>iPhone") {
		t.Fatal("the iPhone part is not open")
	}
	if !strings.Contains(get("Mozilla/5.0 (Linux; Android 16; Pixel 9)"), "<details open><summary>Android") {
		t.Fatal("the Android part is not open")
	}
	sum := sha256.Sum256(ca.Cert.Raw)
	_, shown, _ := strings.Cut(page, "<p><code>"+strings.ToUpper(hex.EncodeToString(sum[:1]))+":")
	shown, _, _ = strings.Cut(shown, "</code>")
	if strings.ReplaceAll(shown, ":", "") != strings.ToUpper(hex.EncodeToString(sum[1:])) {
		t.Fatalf("fingerprint = %q", shown)
	}
	if strings.Contains(page, "Then continue to") || strings.Contains(page, "Wi-Fi network") {
		t.Fatal("Wi-Fi or links before the conductor has given them")
	}
}
