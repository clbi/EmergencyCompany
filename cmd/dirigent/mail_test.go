package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/firewall"
	"github.com/clbi/emergencycompany/internal/services/mail"
)

func TestCheckRecord(t *testing.T) {
	a := mail.Record{Type: "A", Value: "203.0.113.7"}
	mx := mail.Record{Type: "MX", Value: "10 mail.contoso.se"}
	spf := mail.Record{Type: "TXT", Value: "v=spf1 mx include:spf.example.com -all"}
	dkim := mail.Record{Type: "TXT", Value: "v=DKIM1; k=rsa; p=AAAABBBB"}
	dmarc := mail.Record{Type: "TXT", Value: "v=DMARC1; p=quarantine"}
	for _, c := range []struct {
		name  string
		rec   mail.Record
		found []string
		err   error
		want  string
	}{
		{"right", a, []string{"203.0.113.7"}, nil, recordOK},
		{"old address", a, []string{"198.51.100.1"}, nil, recordWrong},
		{"address not known here", mail.Record{Type: "A"}, []string{"198.51.100.1"}, nil, recordOK},
		{"nothing", a, nil, nil, recordMissing},
		{"no answer", a, nil, errors.New("timeout"), recordUnknown},
		{"other priority", mx, []string{"5 mail.contoso.se"}, nil, recordOK},
		{"old server too", mx, []string{"10 mail.contoso.se", "20 old.example.com"}, nil, recordWrong},
		{"other texts", spf, []string{"google-site-verification=x"}, nil, recordMissing},
		{"more senders", spf, []string{"google-site-verification=x", "v=spf1 ip4:192.0.2.1 +mx include:spf.example.com ~all"}, nil, recordOK},
		{"without the relay", spf, []string{"v=spf1 mx -all"}, nil, recordWrong},
		{"two SPF records", spf, []string{"v=spf1 mx include:spf.example.com -all", "v=spf1 -all"}, nil, recordWrong},
		{"spaces in the key", dkim, []string{"v=DKIM1; p=AAAA BBBB"}, nil, recordOK},
		{"half the key", dkim, []string{"v=DKIM1; k=rsa; p=AAAA"}, nil, recordWrong},
		{"own policy", dmarc, []string{"v=DMARC1; p=reject; rua=mailto:x@contoso.se"}, nil, recordOK},
	} {
		if got := checkRecord(c.rec, c.found, c.err); got.State != c.want {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// mailEnv is a company with its own mail and a public DNS that the test fills in.
func mailEnv(t *testing.T) (*Env, map[string]string, map[string]bool, map[string][]string) {
	t.Helper()
	env, _, answers, done := remainingEnv(t)
	secs, err := openSecrets(env.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	env.Secrets = secs
	answers["m365.choice"], answers[qMail], answers["vpn.address"] = "No", mailYes, "vpn.contoso.se:51820"
	public := map[string][]string{"A vpn.contoso.se": {"203.0.113.7"}}
	env.Mail = newMailChecker(env, slog.New(slog.DiscardHandler))
	env.Mail.lookup = func(_ context.Context, name, typ string) ([]string, error) { return public[typ+" "+name], nil }
	env.Mail.out = func(context.Context) error { return errors.New("blocked") }
	return env, answers, done, public
}

func TestMailPage(t *testing.T) {
	env, answers, done, public := mailEnv(t)
	h := env.Mail.api()
	call := func(method, path, body string) (int, mailState) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "/api/mail"+path, strings.NewReader(body)))
		var st mailState
		_ = json.Unmarshal(w.Body.Bytes(), &st)
		return w.Code, st
	}
	_, st := call(http.MethodGet, "", "")
	if st.Waiting == "" || st.Host != "mail.contoso.se" || st.Check == nil || len(st.Check.Records) != 5 || st.Check.done() != 0 ||
		st.Check.Address != "203.0.113.7" || st.Check.Out != "blocked" {
		t.Fatalf("%+v %+v", st, st.Check)
	}
	done["mail"] = true
	items := getRemaining(t, env.remainingAPI())
	if items["mail-dns"].Done || items["mail-dns"].Status != "0 of 5 records in place" || !strings.Contains(items["mail-in"].Help, "mail.contoso.se") {
		t.Fatalf("%+v", items)
	}
	if _, ok := items["mail-out"]; !ok {
		t.Error("the blocked port is not in the list")
	}

	// The records are added as shown.
	for _, r := range st.Check.Records {
		public[r.Type+" "+r.Name] = append(public[r.Type+" "+r.Name], r.Value)
	}
	public["PTR 7.113.0.203.in-addr.arpa."] = []string{"mail.contoso.se"}
	env.Mail.out = func(context.Context) error { return nil }
	_, st = call(http.MethodPost, "/check", "")
	if st.Check.done() != 5 || !st.Check.ReverseOK || st.Check.Out != "" {
		t.Fatalf("%+v", st.Check)
	}
	items = getRemaining(t, env.remainingAPI())
	if _, ok := items["mail-out"]; ok || !items["mail-dns"].Done {
		t.Fatalf("%+v", items)
	}

	// A relay changes SPF, and its password is not shown or given to another server.
	if code, _ := call(http.MethodPut, "/relay", `{"host":"smtp.example.com","port":587,"username":"u"}`); code != http.StatusBadRequest {
		t.Fatalf("no password: %d", code)
	}
	code, st := call(http.MethodPut, "/relay", `{"host":"smtp.example.com","port":587,"username":"u","password":"secret","spfInclude":"_spf.example.com"}`)
	if code != http.StatusOK || st.Relay == nil || st.Relay.Host != "smtp.example.com" || st.Check.done() != 4 {
		t.Fatalf("%d %+v", code, st)
	}
	if p := env.Plan.(*fakePlan).reran; !slices.Contains(p, "mail") {
		t.Errorf("reran %v", p)
	}
	if !slices.Contains(env.mailPortsOut(), firewall.Port{Proto: "tcp", Port: 587}) {
		t.Error("the relay's port is closed")
	}
	if code, _ = call(http.MethodPut, "/relay", `{"host":"smtp.example.com","port":465,"username":"u"}`); code != http.StatusOK || env.Secrets.value(mailRelaySecret) != "secret" {
		t.Fatalf("the same account: %d", code)
	}
	if code, _ = call(http.MethodPut, "/relay", `{"host":"other.example.com","port":465,"username":"u"}`); code != http.StatusBadRequest {
		t.Fatalf("another server got the password: %d", code)
	}
	if code, st = call(http.MethodDelete, "/relay", ""); code != http.StatusOK || st.Relay != nil || env.Secrets.value(mailRelaySecret) != "" {
		t.Fatalf("%d %+v", code, st)
	}

	// Microsoft 365 has the mail instead.
	answers["m365.choice"] = "Yes"
	if _, st = call(http.MethodGet, "", ""); st.Off == "" || st.Check != nil {
		t.Fatalf("%+v", st)
	}
	if l, err := (capabilityDeps{env}).LocalMail(); l != nil || err != nil {
		t.Fatalf("%+v %v", l, err)
	}
}

func TestMailPublicAddress(t *testing.T) {
	env, answers, _, public := mailEnv(t)
	for addr, want := range map[string]string{"203.0.113.9": "203.0.113.9", "192.168.1.2": "", "2001:db8::1": "", "vpn.contoso.se": "203.0.113.7", "gone.contoso.se": "", "inside.contoso.se": ""} {
		answers["vpn.address"] = addr
		public["A inside.contoso.se"] = []string{"10.20.0.1"}
		if got := env.publicIPv4(t.Context(), env.Mail.lookup); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}

// The company's own DNS has the same records as the public one, but the
// address inside the network. Without the mail server the name is left alone.
func TestMailZone(t *testing.T) {
	env, answers, _, _ := mailEnv(t)
	recs, err := env.mailZone("contoso.se")
	if err != nil || len(recs) != 4 || slices.ContainsFunc(recs, func(r dns.Record) bool { return r.Type == "A" }) {
		t.Fatalf("%+v %v", recs, err)
	}
	answers[qMail] = "No"
	if recs, err := env.mailZone("contoso.se"); err != nil || recs != nil {
		t.Fatalf("%+v %v", recs, err)
	}
}

// The choice is not asked for when Microsoft 365 has the mail.
func TestMailChoice(t *testing.T) {
	for m365, asks := range map[string]bool{"Yes": false, "No": true} {
		env, _, _, _ := mailEnv(t)
		e, err := plan.New(pickSteps(Steps(env), "foretag", "m365val", "mailchoice"), nil, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		answerAll(t, e, map[string]string{"company.name": "Contoso", "company.domain": "contoso.se", "m365.choice": m365, qMail: "No"})
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		if err := e.Run(ctx); err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, asked := e.Answers()[qMail]; asked != asks {
			t.Errorf("Microsoft 365 %s: asked %v", m365, asked)
		}
	}
}

// When the answer changes to No the mail server goes away, and with it the
// hole in the firewall and the DNS records.
func TestMailTurnedOff(t *testing.T) {
	defer func(d time.Duration) { deployCheckInterval = d }(deployCheckInterval)
	deployCheckInterval = time.Millisecond
	env := newIntakeEnv(t)
	st, _, _, _ := remainingEnv(t)
	env.M365 = st.M365
	rt := &removingRuntime{recordingRuntime: recordingRuntime{logRuntime: logRuntime{w: map[string]agentapi.WorkloadStatus{}}}}
	for _, n := range mailWorkloads {
		rt.w[n] = agentapi.WorkloadStatus{Name: n}
	}
	hoststest.Pair(t, env.Hosts, "router", rt, func() agentapi.HostInfo {
		return agentapi.HostInfo{Hostname: "router", Interfaces: []agentapi.Interface{
			{Name: "lan0", Addresses: []string{"10.20.0.2/24"}}, {Name: "wan0", Addresses: []string{"203.0.113.7/24"}, DefaultRoute: true}}}
	})
	answers := map[string]string{conductor.QCompanyName: "Contoso", conductor.QDomain: "contoso.se", conductor.QSubnet: "10.20.0.0/24",
		conductor.QLAN: "lan0", conductor.QWAN: "wan0", "m365.choice": "No", qMail: mailYes}
	env.Plan = &fakePlan{answers: answers}
	run := func(step func(context.Context, *plan.StepContext) error) (firewall.Config, dns.Config) {
		t.Helper()
		e, err := plan.New([]plan.Step{{ID: "x", Run: step}}, nil, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		e.Preset(answers)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		if err := e.Run(ctx); err != nil {
			t.Fatalf("%v: %+v", err, e.Snapshot())
		}
		var f firewall.Config
		var d dns.Config
		_ = json.Unmarshal([]byte(rt.applied["brandvagg"].Files["config.json"]), &f)
		_ = json.Unmarshal([]byte(rt.applied["dns"].Files["config.json"]), &d)
		return f, d
	}
	hasMail := func(d dns.Config) (a, mx bool) {
		for _, r := range d.Zones[0].Records {
			a = a || (r.Name == "mail" && r.Type == "A" && r.Value == "10.20.0.24")
			mx = mx || r.Type == "MX"
		}
		return a, mx
	}
	f, d := run(func(ctx context.Context, sc *plan.StepContext) error {
		return errors.Join(env.router(ctx, sc), env.dns(ctx, sc))
	})
	if a, mx := hasMail(d); !a || !mx || len(f.ContainerOut) != 2 {
		t.Fatalf("on: %v %v %v", a, mx, f.ContainerOut)
	}
	answers[qMail] = "No"
	f, d = run(env.mailStep)
	if a, mx := hasMail(d); a || mx || len(f.ContainerOut) != 0 {
		t.Fatalf("off: %v %v %v", a, mx, f.ContainerOut)
	}
	if !slices.Equal(rt.removed, []string{"webmail", "roundcube", "mail"}) {
		t.Fatalf("removed %v", rt.removed)
	}
}
