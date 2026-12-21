package intranet

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/pki"
)

func publishBody(t *testing.T, d export.Document) string {
	t.Helper()
	b, err := json.Marshal(PublishRequest{Document: d, Data: d.Data})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDocuments(t *testing.T) {
	s, _ := newTestServer(t, testGuide, fakeDirectory{})
	anna := client{t, s.handler(), s.auth.StartSession("anna")}
	if _, body := anna.do("GET", "/", ""); strings.Contains(body, `id="documents"`) {
		t.Error("an empty heading for documents")
	}

	api := documentsAPI(s.docs, slog.New(slog.DiscardHandler))
	as := func(name, method, path, body string) int {
		t.Helper()
		ca, err := pki.NewCA("test")
		if err != nil {
			t.Fatal(err)
		}
		cert, err := ca.IssueKeyPair(name, pki.Client, nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code
	}
	d, err := export.NewDocument("crisis-plan", "What to do <first>", "plan.html", []byte("<script>alert(1)</script>"))
	if err != nil {
		t.Fatal(err)
	}
	// The file server also has a certificate from the conductor's CA.
	if code := as("filserver", "PUT", "/v1/documents", publishBody(t, d)); code != http.StatusForbidden {
		t.Errorf("another service published: %d", code)
	}
	if code := as("dirigent", "PUT", "/v1/documents", publishBody(t, d)); code != http.StatusNoContent {
		t.Fatalf("publish: %d", code)
	}
	bad := d
	bad.SHA256 = "../../settings.json"
	if code := as("dirigent", "PUT", "/v1/documents", publishBody(t, bad)); code != http.StatusBadRequest {
		t.Errorf("a wrong checksum was accepted: %d", code)
	}

	if _, body := anna.do("GET", "/", ""); !strings.Contains(body, "What to do &lt;first&gt;") || !strings.Contains(body, "/documents/"+d.ID) || !strings.Contains(body, "Crisis plan") {
		t.Errorf("the page lacks the document: %s", body)
	}
	if code, body := (client{t, s.handler(), ""}).do("GET", "/documents/"+d.ID, ""); code != http.StatusFound || strings.Contains(body, "alert") {
		t.Errorf("document without sign-in: %d", code)
	}
	r := httptest.NewRequest("GET", "/documents/"+d.ID, nil)
	r.AddCookie(&http.Cookie{Name: "ec_intranet", Value: anna.cookie})
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Body.String() != string(d.Data) || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%v %s", w.Header(), w.Body)
	}
	if code := as("dirigent", "DELETE", "/v1/documents/"+d.ID, ""); code != http.StatusNoContent {
		t.Fatalf("take away: %d", code)
	}
	if code, _ := anna.do("GET", "/documents/"+d.ID, ""); code != http.StatusNotFound {
		t.Errorf("still there: %d", code)
	}
}
