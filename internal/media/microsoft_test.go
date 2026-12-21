package media

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Excerpt from the Evaluation Center (December 2026): LTSC comes before ordinary
// Enterprise and should not be chosen.
const evalPage = `<div class=" link-group ">
<a data-bi-cn="64-bit edition" class="cta" data-target="https://go.microsoft.com/fwlink/?linkid=2289033&amp;clcid=0x409&amp;culture=en-us&amp;country=us" aria-label="Download Windows 11 Enterprise ISO LTSC 64-bit (en-GB)" target="_blank" href="https://go.microsoft.com/fwlink/?linkid=2289033&clcid=0x409&culture=en-us&country=us">
<a data-bi-cn="64-bit edition" class="cta" aria-label="64-bit edition: Download Windows 11 Enterprise ISO 64-bit (en-US)" href="https://go.microsoft.com/fwlink/?LinkId=2382600&clcid=0x409&culture=en-us&country=us">
<a data-bi-cn="64-bit edition" class="cta font-weight-semibold " data-target="https://go.microsoft.com/fwlink/?LinkId=2382700&amp;clcid=0x409&amp;culture=en-us&amp;country=us" aria-label="64-bit edition: Download Windows 11 Enterprise ISO 64-bit (en-GB)" target="_blank" data-regenerate-fwlink="true" href="https://go.microsoft.com/fwlink/?LinkId=2382700&amp;clcid=0x409&amp;culture=en-us&amp;country=us">
</div>`

func TestEvalLinkFromPage(t *testing.T) {
	got, err := EvalLinkFromPage(evalPage)
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://go.microsoft.com/fwlink/?LinkId=2382700&clcid=0x409&culture=en-us&country=us"; got != want {
		t.Fatalf("fick %s", got)
	}
	if _, err := EvalLinkFromPage(strings.ReplaceAll(evalPage, "go.microsoft.com", "evil.example")); err == nil {
		t.Fatal("a link outside microsoft.com was accepted")
	}
	if _, err := EvalLinkFromPage("<html></html>"); err == nil {
		t.Fatal("an empty page was accepted")
	}
}

func TestEvalFallback(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	s := &Store{EvalPage: srv.URL}
	got, err := s.resolve(context.Background(), SourceWindows11Eval)
	if err != nil || got != evalFallback {
		t.Fatalf("%s %v", got, err)
	}
}

// fakeMicrosoft pretends to be Microsoft's download flow and checks
// that the steps come in the right order with the same session.
func fakeMicrosoft(t *testing.T, blocked bool) (*httptest.Server, *[]string) {
	var seen []string
	session := ""
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		seen = append(seen, r.URL.Path)
		switch r.URL.Path {
		case "/sida":
			_, _ = w.Write([]byte(`<select><option value="" selected>Select Download</option><option value="4001">Windows 11 (multi-edition ISO for x64 devices)</option></select>`))
		case "/tags":
			if q.Get("org_id") != msOrgID || q.Get("session_id") == "" {
				t.Errorf("tags: %v", q)
			}
			session = q.Get("session_id")
		case "/ovdf/mdt.js":
			if q.Get("session_id") != session || q.Get("instanceId") != msInstanceID {
				t.Errorf("mdt.js: %v", q)
			}
			_, _ = w.Write([]byte(`var x="https://ov-df.microsoft.com/?w=ABC123&x=1";var rticks="+4711";`))
		case "/ovdf/":
			if q.Get("session_id") != session || q.Get("w") != "ABC123" || q.Get("rticks") != "4711" || q.Get("CustomerId") != msInstanceID {
				t.Errorf("ov-df: %v", q)
			}
		case "/api/getskuinformationbyproductedition":
			if q.Get("sessionID") != session || q.Get("productEditionId") != "4001" || q.Get("profile") != msProfileID {
				t.Errorf("sku: %v", q)
			}
			_, _ = w.Write([]byte(`{"Skus":[{"Id":"100","Language":"English"},{"Id":"200","Language":"English International"},{"Id":"300","Language":"Swedish"}]}`))
		case "/api/GetProductDownloadLinksBySku":
			if q.Get("sessionID") != session || q.Get("SKU") != "200" || r.Referer() != msReferer {
				t.Errorf("links: %v %s", q, r.Referer())
			}
			if blocked {
				_, _ = w.Write([]byte(`{"Errors":[{"Key":"ErrorSettings.SentinelReject","Value":"Sentinel marked this request as rejected.","Type":9}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"ProductDownloadOptions":[{"Uri":"` + srv.URL + `/arm.iso","DownloadType":2},{"Uri":"` + srv.URL + `/Win11_EnglishInternational_x64.iso","DownloadType":1}]}`))
		case "/Win11_EnglishInternational_x64.iso":
			_, _ = w.Write([]byte("iso"))
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &seen
}

func endpoints(srv *httptest.Server) Microsoft {
	return Microsoft{Page: srv.URL + "/sida", Tags: srv.URL + "/tags", OvDf: srv.URL + "/ovdf", Connector: srv.URL + "/api"}
}

func TestWindows11Download(t *testing.T) {
	srv, seen := fakeMicrosoft(t, false)
	defer srv.Close()
	s := &Store{Root: t.TempDir(), Extract: fakeExtract, Client: srv.Client(), Microsoft: endpoints(srv)}
	if _, err := s.Prepare(context.Background(), "windows", agentapi.MediaRequest{Source: SourceWindows11}); err != nil {
		t.Fatal(err)
	}
	if st := wait(t, s, "windows"); st.State != agentapi.MediaReady || st.Source != SourceWindows11 {
		t.Fatalf("%+v", st)
	}
	want := "/sida /tags /ovdf/mdt.js /ovdf/ /api/getskuinformationbyproductedition /api/GetProductDownloadLinksBySku /Win11_EnglishInternational_x64.iso"
	if got := strings.Join(*seen, " "); got != want {
		t.Fatalf("calls:\n%s\nexpected:\n%s", got, want)
	}
}

func TestWindows11Blocked(t *testing.T) {
	srv, _ := fakeMicrosoft(t, true)
	defer srv.Close()
	_, err := endpoints(srv).Windows11Link(context.Background(), srv.Client(), Windows11Language)
	if err == nil || !strings.Contains(err.Error(), "715-123130") {
		t.Fatalf("%v", err)
	}
}

func TestSessionID(t *testing.T) {
	id, err := newSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || id[14] != '4' || url.QueryEscape(id) != id {
		t.Fatalf("%s", id)
	}
}
