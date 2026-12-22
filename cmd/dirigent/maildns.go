package main

// The Email page: the DNS records to add at the domain's DNS provider, whether
// they are there, and whether mail can leave the network (ADR 0032).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/services/mail"
)

// The state of a DNS record at the provider.
const (
	recordOK      = "ok"
	recordMissing = "missing"
	recordWrong   = "wrong"
	recordUnknown = "unknown"
)

// checkedRecord is a record to add, and what the public DNS says.
type checkedRecord struct {
	mail.Record
	State string `json:"state"`
	// Found is what the public DNS has instead.
	Found []string `json:"found,omitempty"`
	// Advice says what to do when it is not right.
	Advice string `json:"advice,omitempty"`
}

// mailCheck is what a check of the public DNS and the way out has found.
type mailCheck struct {
	Time    time.Time       `json:"time"`
	Address string          `json:"address,omitempty"`
	Records []checkedRecord `json:"records"`
	// Reverse is the name that the public address has (PTR).
	Reverse   string `json:"reverse,omitempty"`
	ReverseOK bool   `json:"reverseOK"`
	// Out is empty when other mail servers can be reached on port 25.
	Out string `json:"out,omitempty"`
}

// done is how many of the records are right.
func (c *mailCheck) done() int {
	n := 0
	for _, r := range c.Records {
		if r.State == recordOK {
			n++
		}
	}
	return n
}

const (
	// mailCheckAge is how old a check may be before it is done again.
	mailCheckAge     = 5 * time.Minute
	mailCheckTimeout = 25 * time.Second
)

// mailProbes are large mail servers that take connections from everyone. Only
// their greeting is read, to see whether the internet provider blocks port 25.
var mailProbes = []string{"gmail-smtp-in.l.google.com:25", "outlook-com.olc.protection.outlook.com:25"}

// mailChecker keeps the latest check, so that the pages do not wait for it.
type mailChecker struct {
	env *Env
	log *slog.Logger
	// lookup asks the public DNS, and out tries port 25; replaced in the tests.
	lookup func(ctx context.Context, name, typ string) ([]string, error)
	out    func(ctx context.Context) error

	mu      sync.Mutex
	last    *mailCheck
	running chan struct{} // closed when the check that runs now is done
}

func newMailChecker(env *Env, log *slog.Logger) *mailChecker {
	return &mailChecker{env: env, log: log, lookup: publicLookup, out: port25Out}
}

// publicLookup asks resolvers on the internet. The company's own DNS answers
// for the domain itself and would always say that the records are there. A
// name that does not exist gives no answer and no error.
func publicLookup(ctx context.Context, name, typ string) ([]string, error) {
	q := new(mdns.Msg)
	q.SetQuestion(mdns.Fqdn(name), mdns.StringToType[typ])
	var errs []error
	for _, server := range fallbackDNS {
		// TCP, since a DKIM key does not fit in a small UDP answer.
		c := &mdns.Client{Net: "tcp", Timeout: 5 * time.Second}
		r, _, err := c.ExchangeContext(ctx, q, net.JoinHostPort(server, "53"))
		if err == nil && r.Rcode != mdns.RcodeSuccess && r.Rcode != mdns.RcodeNameError {
			err = errors.New(mdns.RcodeToString[r.Rcode])
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", server, err))
			continue
		}
		var out []string
		for _, rr := range r.Answer {
			switch v := rr.(type) {
			case *mdns.A:
				out = append(out, v.A.String())
			case *mdns.MX:
				out = append(out, fmt.Sprintf("%d %s", v.Preference, strings.TrimSuffix(strings.ToLower(v.Mx), ".")))
			case *mdns.TXT:
				out = append(out, strings.Join(v.Txt, ""))
			case *mdns.PTR:
				out = append(out, strings.TrimSuffix(strings.ToLower(v.Ptr), "."))
			}
		}
		return out, nil
	}
	return nil, errors.Join(errs...)
}

func port25Out(ctx context.Context) error {
	var errs []error
	for _, a := range mailProbes {
		err := func() error {
			c, err := (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "tcp", a)
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(6 * time.Second))
			b := make([]byte, 3)
			if _, err := c.Read(b); err != nil {
				return err
			}
			if string(b) != "220" {
				return fmt.Errorf("%s did not answer as a mail server", a)
			}
			return nil
		}()
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkRecord compares a record with what the public DNS has.
func checkRecord(r mail.Record, found []string, err error) checkedRecord {
	c := checkedRecord{Record: r, State: recordOK}
	if err != nil {
		c.State, c.Advice = recordUnknown, "The public DNS could not be asked: "+err.Error()
		return c
	}
	// Of the texts on a name only those of the same kind count.
	if kind, _, ok := strings.Cut(r.Value, " "); ok && r.Type == "TXT" {
		var same []string
		for _, f := range found {
			if strings.HasPrefix(strings.ToLower(f), strings.ToLower(strings.TrimSuffix(kind, ";"))) {
				same = append(same, f)
			}
		}
		found = same
	}
	if len(found) == 0 {
		c.State = recordMissing
		return c
	}
	c.Found = found
	wrong := func(advice string) checkedRecord {
		c.State, c.Advice = recordWrong, advice
		return c
	}
	switch {
	case r.Type == "A":
		if r.Value != "" && (len(found) != 1 || found[0] != r.Value) {
			return wrong("Change it to the company's public address.")
		}
	case r.Type == "MX":
		_, want, _ := strings.Cut(r.Value, " ")
		here, others := false, false
		for _, f := range found {
			_, h, _ := strings.Cut(f, " ")
			here, others = here || h == want, others || h != want
		}
		if others {
			return wrong("Remove the other MX records. Otherwise some of the email goes to the old server.")
		}
		if !here {
			return wrong("")
		}
	case strings.HasPrefix(r.Value, "v=spf1"):
		if len(found) > 1 {
			return wrong("There must only be one SPF record. Put everything in one.")
		}
		have := strings.Fields(strings.ToLower(found[0]))
		for _, w := range strings.Fields(strings.ToLower(r.Value))[1:] {
			ok := strings.HasSuffix(w, "all") // the existing policy is the company's choice
			for _, h := range have {
				ok = ok || strings.TrimPrefix(h, "+") == w
			}
			if !ok {
				return wrong(fmt.Sprintf("If other systems still send email for the domain, add %q to the existing record. Otherwise replace it.", w))
			}
		}
	case strings.HasPrefix(r.Value, "v=DKIM1"):
		key := func(s string) string {
			_, k, _ := strings.Cut(strings.Join(strings.Fields(s), ""), "p=")
			k, _, _ = strings.Cut(k, ";")
			return k
		}
		if len(found) > 1 || key(found[0]) != key(r.Value) {
			return wrong("Replace it. Check that the whole value was pasted; it is long.")
		}
	default: // DMARC: any policy the company has chosen will do.
		if len(found) > 1 {
			return wrong("There must only be one DMARC record.")
		}
	}
	return c
}

func (m *mailChecker) check(ctx context.Context) (*mailCheck, error) {
	domain := strings.ToLower(strings.TrimSpace(m.env.savedAnswer(conductor.QDomain)))
	c := &mailCheck{Time: time.Now().UTC(), Address: m.env.publicIPv4(ctx, m.lookup)}
	recs, err := m.env.mailRecords(domain, c.Address)
	if err != nil {
		return nil, err
	}
	c.Records = make([]checkedRecord, len(recs))
	var wg sync.WaitGroup
	for i, r := range recs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found, err := m.lookup(ctx, r.Name, r.Type)
			c.Records[i] = checkRecord(r, found, err)
		}()
	}
	relay, err := m.env.mailRelay()
	if err != nil {
		return nil, err
	}
	if relay == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.out(ctx); err != nil {
				c.Out = err.Error()
			}
		}()
		if a, err := netip.ParseAddr(c.Address); err == nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				arpa, _ := mdns.ReverseAddr(a.String())
				if names, err := m.lookup(ctx, arpa, "PTR"); err == nil && len(names) > 0 {
					c.Reverse = names[0]
					c.ReverseOK = names[0] == string(conductor.SvcMail)+"."+domain
				}
			}()
		}
	}
	wg.Wait()
	return c, nil
}

// refresh starts a check in the background and gives the channel that closes
// when it is done.
func (m *mailChecker) refresh() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running != nil {
		return m.running
	}
	done := make(chan struct{})
	m.running = done
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), mailCheckTimeout)
		defer cancel()
		c, err := m.check(ctx)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.running = nil
		if err != nil {
			m.log.Warn("the DNS records for the email could not be checked", "error", err)
			return
		}
		m.last = c
	}()
	return done
}

// latest is the latest check. When it is old a new one starts, and the first
// one is waited for as long as ctx allows.
func (m *mailChecker) latest(ctx context.Context) *mailCheck {
	m.mu.Lock()
	last := m.last
	m.mu.Unlock()
	if last != nil && time.Since(last.Time) < mailCheckAge {
		return last
	}
	done := m.refresh()
	if last != nil {
		return last
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}

// mailState is what the Email page shows.
type mailState struct {
	// Off says why there is no mail server here. Then the rest is empty.
	Off string `json:"off,omitempty"`
	// Waiting says that the plan has not got to the mail server yet.
	Waiting string       `json:"waiting,omitempty"`
	Domain  string       `json:"domain,omitempty"`
	Host    string       `json:"host,omitempty"`
	Webmail string       `json:"webmail,omitempty"`
	Server  *mail.Status `json:"server,omitempty"`
	Check   *mailCheck   `json:"check,omitempty"`
	// Forward is the router's address when TCP 25 has to be forwarded to it by
	// the internet provider's router.
	Forward string     `json:"forward,omitempty"`
	Relay   *mailRelay `json:"relay,omitempty"`
}

func (m *mailChecker) state(ctx context.Context) (mailState, error) {
	env := m.env
	var st mailState
	if !env.mailOn() {
		switch {
		case env.savedAnswer("m365.choice") == m365tenant.Yes:
			st.Off = "The company's email is in Microsoft 365."
		case env.savedAnswer(qMail) == "":
			st.Off = "The email server is chosen in the plan step “Email: choice”."
		default:
			st.Off = "The company has no email server of its own here. Change the answer in the plan step “Email: choice” to install one."
		}
		return st, nil
	}
	st.Domain = strings.ToLower(strings.TrimSpace(env.savedAnswer(conductor.QDomain)))
	st.Host = string(conductor.SvcMail) + "." + st.Domain
	st.Webmail = "https://" + st.Host
	var err error
	if st.Relay, err = env.mailRelay(); err != nil {
		return st, err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); st.Check = m.latest(ctx) }()
	if env.stepDone("mail") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var s mail.Status
			if err := env.adminCall(ctx, http.MethodGet, mailAdmin, "/v1/status", nil, &s); err != nil {
				s = mail.Status{Problem: err.Error()}
			}
			st.Server = &s
		}()
		st.Forward = env.wanPrivate(ctx)
	} else {
		st.Waiting = "The email server is not installed yet. Follow it on the Plan page. The DNS records can be added already."
	}
	wg.Wait()
	return st, nil
}

// wanPrivate is the router's address on the internet side if it is private,
// so that something in front of it has the public one.
func (env *Env) wanPrivate(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s, err := env.savedSite(ctx, true)
	if err != nil {
		return ""
	}
	wan := wanAddress(s)
	if a, err := netip.ParseAddr(wan); err != nil || publicAddr(a) {
		return ""
	}
	return wan
}

// api is /api/mail.
//
//	GET    /api/mail          -> mailState
//	POST   /api/mail/check    -> mailState after a new check
//	PUT    /api/mail/relay    mailRelay and password
//	DELETE /api/mail/relay
//	POST   /api/mail/test     {to}
func (m *mailChecker) api() http.Handler {
	mux := http.NewServeMux()
	state := func(w http.ResponseWriter, r *http.Request) {
		st, err := m.state(r.Context())
		if err != nil {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		httpjson.Write(w, http.StatusOK, st)
	}
	// relayChanged makes the mail server and the DNS follow the new relay.
	relayChanged := func(w http.ResponseWriter, r *http.Request) {
		m.log.Info("the relay for outgoing email was changed")
		if err := m.env.rerun([]string{"mail"}); err != nil && !errors.Is(err, errNoPlan) {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		m.wait(r.Context())
		state(w, r)
	}
	mux.HandleFunc("GET /api/mail", state)
	mux.HandleFunc("POST /api/mail/check", func(w http.ResponseWriter, r *http.Request) {
		if m.env.mailOn() {
			m.wait(r.Context())
		}
		state(w, r)
	})
	mux.HandleFunc("PUT /api/mail/relay", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			mailRelay
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		if err := m.env.setMailRelay(&req.mailRelay, req.Password); err != nil {
			httpjson.Error(w, http.StatusBadRequest, err)
			return
		}
		relayChanged(w, r)
	})
	mux.HandleFunc("DELETE /api/mail/relay", func(w http.ResponseWriter, r *http.Request) {
		if err := m.env.setMailRelay(nil, ""); err != nil {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		relayChanged(w, r)
	})
	mux.HandleFunc("POST /api/mail/test", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			To string `json:"to"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		if err := m.env.Phones.TestLocal(r.Context(), req.To); err != nil {
			httpjson.Error(w, http.StatusBadGateway, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// wait makes a new check and waits for it. A check that already runs may have
// started before the change, so another one follows it.
func (m *mailChecker) wait(ctx context.Context) {
	m.mu.Lock()
	running := m.running
	m.mu.Unlock()
	for _, done := range []<-chan struct{}{running, nil} {
		if done == nil {
			done = m.refresh()
		}
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}

// remainingMail is what is left before mail to and from others works.
func (env *Env) remainingMail(ctx context.Context, s *conductor.Site) []remainingItem {
	if !env.mailOn() || !env.stepDone("mail") || env.Mail == nil {
		return nil
	}
	page := remainingLink{"Email", "mail.html"}
	host := s.Name(conductor.SvcMail)
	records := remainingItem{ID: "mail-dns", Title: "Add the DNS records for the company's email", Detected: true, Links: []remainingLink{page},
		Help: "Until they are at the domain's DNS provider, email from others does not arrive and email to others may be refused. The Email page has the values to copy."}
	in := remainingItem{ID: "mail-in", Title: "Let email in from the internet", Links: []remainingLink{page},
		Help: fmt.Sprintf("Ask the internet provider to set the reverse DNS name (PTR) of the company's public address to %s; many mail servers refuse email without it. "+
			"Then send an email from an address outside the company to see that it arrives.", host)}
	if wan := env.wanPrivate(ctx); wan != "" {
		in.Help = fmt.Sprintf("Forward TCP 25 in the internet provider's router to %s. ", wan) + in.Help
	}
	c := env.Mail.latest(ctx)
	if c == nil {
		records.Status = "the public DNS has not been checked yet"
		return []remainingItem{records, in}
	}
	records.Status = fmt.Sprintf("%d of %d records in place", c.done(), len(c.Records))
	records.Done = c.done() == len(c.Records)
	out := []remainingItem{records, in}
	if c.Out != "" {
		out = append(out, remainingItem{ID: "mail-out", Title: "Let email out to the internet", Detected: true, Links: []remainingLink{page},
			Help:   "The internet connection does not let outgoing email through (TCP 25). Ask the internet provider to open it, or enter a relay on the Email page.",
			Status: "no mail server on the internet answered"})
	}
	return out
}
