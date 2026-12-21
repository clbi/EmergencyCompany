package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/services/dns"
)

func testBundle() *export.Bundle {
	b := export.New("test")
	b.Manifest.Sources = []string{"ad:corp.contoso.se"}
	b.Manifest.Suggestions = export.Suggestions{Company: "Contoso AB", Domain: "contoso.se", Subnet: "10.20.0.0/16"}
	b.Users = []export.User{
		{UID: "anna", GivenName: "Anna", Surname: "Svensson", Mail: "anna@contoso.se", Groups: []string{"ekonomi"}},
		{UID: "krbtgt", System: true},
	}
	b.Groups = []export.Group{{Name: "ekonomi", Members: []string{"anna"}}}
	b.DHCP = []export.DHCPScope{{Subnet: "10.30.0.0/24", Active: true}}
	b.DNS = []export.DNSZone{{Name: "contoso.se", Source: "ad", Records: []export.DNSRecord{
		{Name: "@", Type: "A", Value: "10.20.0.2", AD: true},
		{Name: "@", Type: "MX", Value: "10 contoso-se.mail.protection.outlook.com."},
		{Name: "@", Type: "TXT", Value: `"v=spf1 include:spf.protection.outlook.com -all"`},
		{Name: "intranat", Type: "A", Value: "10.20.0.5"},
		{Name: "webb", Type: "A", Value: "93.184.216.34"},
		{Name: "support", Type: "CNAME", Value: "contoso.zendesk.com."},
		{Name: "portal", Type: "CNAME", Value: "intranat.contoso.se."},
		{Name: "ldap", Type: "CNAME", Value: "gammal-dc.contoso.se."},
		{Name: "_sip._tls", Type: "SRV", Value: "100 1 443 sipdir.online.lync.com.", AD: false},
	}}, {Name: "annat.se", Records: []export.DNSRecord{{Name: "www", Type: "A", Value: "1.2.3.4"}}}}
	return b
}

func TestExportAnswers(t *testing.T) {
	a := exportAnswers(testBundle())
	// Nätet föreslås från installationens adresser, inte från paketet (#97).
	if a["foretag.namn"] != "Contoso AB" || a["foretag.doman"] != "contoso.se" || a["natverk.subnat"] != "" {
		t.Fatalf("förslag: %v", a)
	}
	// 10.20.0.0/16 och 10.30.0.0/24 är upptagna i det gamla nätet.
	if n := newSubnet(testBundle()); n != "10.40.0.0/24" {
		t.Fatalf("nytt nät: %s", n)
	}
	if len(exportAnswers(nil)) != 0 {
		t.Fatal("förslag utan paket")
	}
}

func TestExportDNS(t *testing.T) {
	carry, internal := exportDNS(testBundle(), "Contoso.se")
	if len(internal) != 2 || internal[0].Name != "intranat" || internal[1].Name != "portal" { // ldap är dirigentens eget namn
		t.Fatalf("interna: %+v", internal)
	}
	if len(carry) != 5 {
		t.Fatalf("med: %+v", carry)
	}
	z := dns.Zone{Name: "contoso.se", Records: []dns.Record{
		{Name: "ldap", Type: "A", Value: "10.40.0.1"},
		{Name: "contoso.se.", Type: "MX", Value: "0 contoso-se.mail.protection.outlook.com."},
	}}
	if n := addExportRecords(&z, carry); n != 4 {
		t.Fatalf("lade till %d: %+v", n, z.Records)
	}
	var got []string
	for _, r := range z.Records[2:] {
		got = append(got, r.Name+" "+r.Type)
	}
	if strings.Join(got, ",") != "@ TXT,webb A,support CNAME,_sip._tls SRV" {
		t.Fatalf("poster: %v", got)
	}
	if _, err := dns.New(dns.Config{Zones: []dns.Zone{z}}); err != nil {
		t.Fatalf("DNS godtar inte zonen: %v", err)
	}
}

func TestExportAPI(t *testing.T) {
	st, err := openExport(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Export: st}
	h := env.exportAPI(func() string { return "" }, nil)
	do := func(method, path string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := do("GET", "/api/export", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"loaded":false`) {
		t.Fatalf("tomt: %d %s", w.Code, w.Body)
	}
	var buf bytes.Buffer
	pass := "lösenfras med åäö"
	if err := export.Write(&buf, testBundle(), pass); err != nil {
		t.Fatal(err)
	}
	if w := do("POST", "/api/export", buf.Bytes(), nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("utan lösenfras: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/export", []byte("skräp"), nil); w.Code != http.StatusBadRequest {
		t.Fatalf("skräp: %d", w.Code)
	}
	w := do("POST", "/api/export", buf.Bytes(), map[string]string{"X-Losenfras": url.PathEscape(pass)})
	if w.Code != 200 {
		t.Fatalf("inläsning: %d %s", w.Code, w.Body)
	}
	var sum exportSummary
	if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if !sum.Loaded || sum.Importable != 1 || sum.System != 1 || sum.DNSDomain != "contoso.se" || len(sum.DNSInternal) != 2 {
		t.Fatalf("sammanfattning: %+v", sum)
	}
	if sum.Subnet != "10.20.0.0/24" || len(sum.NetWarnings) != 0 {
		t.Fatalf("utan kända adresser: %q %v", sum.Subnet, sum.NetWarnings)
	}
	// Dirigenten installerad i 10.20.0.0/24, som ingår i det gamla 10.20.0.0/16.
	env.LocalAddrs = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.20.0.3/24")} }
	sum = env.exportSummary("")
	if len(sum.NetWarnings) != 1 || !strings.Contains(sum.NetWarnings[0], "The conductor") || !strings.Contains(sum.NetWarnings[0], "10.40.0.0/24") {
		t.Fatalf("varning: %v", sum.NetWarnings)
	}
	if w := do("GET", "/api/export/anvandare.csv", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Anna;Svensson;anna;anna@contoso.se;ekonomi") {
		t.Fatalf("csv: %s", w.Body)
	}
	// Paketet finns kvar efter omstart.
	st2, err := openExport(strings.TrimSuffix(st.path, "/exportpaket.json"))
	if err != nil || st2.get() == nil || st2.get().Manifest.Suggestions.Company != "Contoso AB" {
		t.Fatalf("efter omstart: %v", err)
	}
	if w := do("DELETE", "/api/export", nil, nil); w.Code != http.StatusNoContent || st.get() != nil {
		t.Fatalf("ta bort: %d", w.Code)
	}
	if w := do("GET", "/api/export/anvandare.csv", nil, nil); w.Code != 404 {
		t.Fatalf("csv efter borttagning: %d", w.Code)
	}
}
