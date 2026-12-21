package pki

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	problemNS    = "urn:ietf:params:acme:error:"
	orderTTL     = 24 * time.Hour
	nonceTTL     = time.Hour
	certValidity = 90 * 24 * time.Hour
)

// ACME is an ACME server (RFC 8555) with the http-01 challenge.
type ACME struct {
	ca       *CA
	base     string // for example https://pki.exempel.se:8443
	accounts *accountStore
	log      *slog.Logger
	now      func() time.Time
	// fetch fetches the http-01 answer; changed in tests.
	fetch func(ctx context.Context, url string) (string, error)

	mu     sync.Mutex
	nonces map[string]time.Time
	orders map[string]*order
	authzs map[string]*authz
	certs  map[string][]byte
}

type account struct {
	ID      string   `json:"id"`
	Key     jwk      `json:"key"`
	Thumb   string   `json:"thumb"`
	Contact []string `json:"contact,omitempty"`
	Created time.Time
}

type accountStore struct {
	path string
	mu   sync.Mutex
	byID map[string]*account
}

func openAccounts(path string) (*accountStore, error) {
	s := &accountStore{path: path, byID: map[string]*account{}}
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &s.byID)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return s, err
}

func (s *accountStore) get(id string) *account {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[id]
}

func (s *accountStore) byThumb(t string) *account {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.byID {
		if a.Thumb == t {
			return a
		}
	}
	return nil
}

func (s *accountStore) add(a *account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[a.ID] = a
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.byID, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(s.path+".tmp", s.path)
}

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type order struct {
	ID          string
	Account     string
	Status      string
	Expires     time.Time
	Identifiers []identifier
	Authzs      []string
	CertID      string
	Error       *problem
}

type authz struct {
	ID         string
	Account    string
	Identifier identifier
	Status     string
	Expires    time.Time
	Token      string
	ChalStatus string
	Validated  time.Time
	Error      *problem
}

type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status,omitempty"`
}

func (p *problem) Error() string { return p.Detail }

func acmeErr(typ string, status int, format string, a ...any) *problem {
	return &problem{Type: problemNS + typ, Detail: fmt.Sprintf(format, a...), Status: status}
}

// NewACME creates the ACME server. base is the public address without /acme.
func NewACME(ca *CA, base, accountsPath string, log *slog.Logger) (*ACME, error) {
	accts, err := openAccounts(accountsPath)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &ACME{ca: ca, base: strings.TrimSuffix(base, "/"), accounts: accts, log: log, now: time.Now, fetch: httpFetch,
		nonces: map[string]time.Time{}, orders: map[string]*order{}, authzs: map[string]*authz{}, certs: map[string][]byte{}}, nil
}

func httpFetch(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return strings.TrimSpace(string(b)), err
}

func (s *ACME) url(parts ...string) string { return s.base + "/acme/" + strings.Join(parts, "/") }

// Register adds the ACME endpoints to mux.
func (s *ACME) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /acme/directory", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"newNonce":   s.url("new-nonce"),
			"newAccount": s.url("new-account"),
			"newOrder":   s.url("new-order"),
			"revokeCert": s.url("revoke-cert"),
			"keyChange":  s.url("key-change"),
			"meta":       map[string]any{"externalAccountRequired": false},
		})
	})
	nonce := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", s.newNonce())
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNoContent)
		}
	}
	mux.HandleFunc("HEAD /acme/new-nonce", nonce)
	mux.HandleFunc("GET /acme/new-nonce", nonce)
	mux.HandleFunc("POST /acme/new-account", s.handle(s.newAccount, true))
	mux.HandleFunc("POST /acme/account/{id}", s.handle(s.getAccount, false))
	mux.HandleFunc("POST /acme/new-order", s.handle(s.newOrder, false))
	mux.HandleFunc("POST /acme/order/{id}", s.handle(s.getOrder, false))
	mux.HandleFunc("POST /acme/authz/{id}", s.handle(s.getAuthz, false))
	mux.HandleFunc("POST /acme/chall/{id}", s.handle(s.challenge, false))
	mux.HandleFunc("POST /acme/finalize/{id}", s.handle(s.finalize, false))
	mux.HandleFunc("POST /acme/cert/{id}", s.handle(s.getCert, false))
}

func (s *ACME) newNonce() string {
	n := randomID()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, t := range s.nonces {
		if now.After(t) {
			delete(s.nonces, k)
		}
	}
	s.nonces[n] = now.Add(nonceTTL)
	return n
}

func (s *ACME) useNonce(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.nonces[n]
	delete(s.nonces, n)
	return ok && s.now().Before(t)
}

// request is a verified ACME request.
type request struct {
	r       *http.Request
	payload []byte
	acct    *account
	key     jwk // at new-account
}

type handlerFunc func(req *request) (status int, body any, location string, err error)

func (s *ACME) handle(fn handlerFunc, newAccount bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", s.newNonce())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Link", "<"+s.url("directory")+`>;rel="index"`)
		req, perr := s.verify(r, newAccount)
		if perr != nil {
			writeProblem(w, perr)
			return
		}
		status, body, loc, err := fn(req)
		if err != nil {
			var p *problem
			if !errors.As(err, &p) {
				p = acmeErr("serverInternal", http.StatusInternalServerError, "%v", err)
			}
			writeProblem(w, p)
			return
		}
		if loc != "" {
			w.Header().Set("Location", loc)
		}
		if b, ok := body.([]byte); ok {
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.WriteHeader(status)
			_, _ = w.Write(b)
			return
		}
		writeJSON(w, status, body)
	}
}

func writeProblem(w http.ResponseWriter, p *problem) {
	if p.Status == 0 {
		p.Status = http.StatusBadRequest
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

func (s *ACME) verify(r *http.Request, newAccount bool) (*request, *problem) {
	if ct := r.Header.Get("Content-Type"); ct != "application/jose+json" {
		return nil, acmeErr("malformed", http.StatusUnsupportedMediaType, "Content-Type must be application/jose+json")
	}
	var j jws
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&j); err != nil {
		return nil, acmeErr("malformed", 400, "invalid JWS")
	}
	hb, err := b64.DecodeString(j.Protected)
	if err != nil {
		return nil, acmeErr("malformed", 400, "invalid protected header")
	}
	var h protectedHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, acmeErr("malformed", 400, "invalid protected header")
	}
	if !s.useNonce(h.Nonce) {
		return nil, acmeErr("badNonce", 400, "invalid or used nonce")
	}
	if h.URL != s.base+r.URL.Path {
		return nil, acmeErr("unauthorized", 401, "the url in the header does not match the request")
	}
	req := &request{r: r}
	var key jwk
	switch {
	case newAccount && len(h.JWK) > 0 && h.Kid == "":
		if err := json.Unmarshal(h.JWK, &key); err != nil {
			return nil, acmeErr("malformed", 400, "invalid jwk")
		}
		req.key = key
	case !newAccount && h.Kid != "" && len(h.JWK) == 0:
		id := strings.TrimPrefix(h.Kid, s.url("account")+"/")
		req.acct = s.accounts.get(id)
		if req.acct == nil {
			return nil, acmeErr("accountDoesNotExist", 400, "unknown account")
		}
		key = req.acct.Key
	default:
		return nil, acmeErr("malformed", 400, "use jwk for new accounts and kid otherwise")
	}
	pub, err := key.publicKey()
	if err != nil {
		return nil, acmeErr("badPublicKey", 400, "%v", err)
	}
	sig, err := b64.DecodeString(j.Signature)
	if err != nil || verifySignature(h.Alg, pub, []byte(j.Protected+"."+j.Payload), sig) != nil {
		return nil, acmeErr("malformed", 400, "invalid signature")
	}
	if req.payload, err = b64.DecodeString(j.Payload); err != nil {
		return nil, acmeErr("malformed", 400, "invalid payload")
	}
	return req, nil
}

func (s *ACME) accountJSON(a *account) map[string]any {
	return map[string]any{"status": "valid", "contact": a.Contact, "orders": s.url("account", a.ID, "orders")}
}

func (s *ACME) newAccount(req *request) (int, any, string, error) {
	var p struct {
		Contact            []string `json:"contact"`
		OnlyReturnExisting bool     `json:"onlyReturnExisting"`
	}
	if len(req.payload) > 0 {
		if err := json.Unmarshal(req.payload, &p); err != nil {
			return 0, nil, "", acmeErr("malformed", 400, "invalid payload")
		}
	}
	thumb := req.key.thumbprint()
	if a := s.accounts.byThumb(thumb); a != nil {
		return http.StatusOK, s.accountJSON(a), s.url("account", a.ID), nil
	}
	if p.OnlyReturnExisting {
		return 0, nil, "", acmeErr("accountDoesNotExist", 400, "the account does not exist")
	}
	a := &account{ID: randomID()[:22], Key: req.key, Thumb: thumb, Contact: p.Contact, Created: s.now()}
	if err := s.accounts.add(a); err != nil {
		return 0, nil, "", err
	}
	s.log.Info("new ACME account", "account", a.ID, "contact", a.Contact)
	return http.StatusCreated, s.accountJSON(a), s.url("account", a.ID), nil
}

func (s *ACME) getAccount(req *request) (int, any, string, error) {
	if req.r.PathValue("id") != req.acct.ID {
		return 0, nil, "", acmeErr("unauthorized", 403, "wrong account")
	}
	return http.StatusOK, s.accountJSON(req.acct), s.url("account", req.acct.ID), nil
}

func (s *ACME) newOrder(req *request) (int, any, string, error) {
	var p struct {
		Identifiers []identifier `json:"identifiers"`
	}
	if err := json.Unmarshal(req.payload, &p); err != nil || len(p.Identifiers) == 0 || len(p.Identifiers) > 20 {
		return 0, nil, "", acmeErr("malformed", 400, "the order must have 1–20 identifiers")
	}
	now := s.now()
	o := &order{ID: randomID()[:22], Account: req.acct.ID, Status: "pending", Expires: now.Add(orderTTL)}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	for _, id := range p.Identifiers {
		id.Value = strings.ToLower(strings.TrimSuffix(id.Value, "."))
		switch {
		case id.Type == "dns" && strings.HasPrefix(id.Value, "*."):
			return 0, nil, "", acmeErr("rejectedIdentifier", 400, "wildcards require dns-01, which is not supported")
		case id.Type == "ip":
			if _, err := netip.ParseAddr(id.Value); err != nil {
				return 0, nil, "", acmeErr("rejectedIdentifier", 400, "invalid IP address %q", id.Value)
			}
		case id.Type != "dns":
			return 0, nil, "", acmeErr("unsupportedIdentifier", 400, "the identifier type %q is not supported", id.Type)
		}
		if err := s.ca.Policy.Check(id.Value); err != nil {
			return 0, nil, "", acmeErr("rejectedIdentifier", 400, "%v", err)
		}
		a := &authz{ID: randomID()[:22], Account: req.acct.ID, Identifier: id, Status: "pending", Expires: o.Expires,
			Token: randomID(), ChalStatus: "pending"}
		s.authzs[a.ID] = a
		o.Authzs = append(o.Authzs, a.ID)
		o.Identifiers = append(o.Identifiers, id)
	}
	s.orders[o.ID] = o
	return http.StatusCreated, s.orderJSON(o), s.url("order", o.ID), nil
}

// pruneLocked forgets orders that expired more than a day ago, with
// their authorizations and certificates.
func (s *ACME) pruneLocked(now time.Time) {
	for id, o := range s.orders {
		if now.Sub(o.Expires) > 24*time.Hour {
			for _, a := range o.Authzs {
				delete(s.authzs, a)
			}
			delete(s.certs, o.CertID)
			delete(s.orders, id)
		}
	}
}

// orderJSON requires s.mu.
func (s *ACME) orderJSON(o *order) map[string]any {
	s.refreshLocked(o)
	var authzURLs []string
	for _, id := range o.Authzs {
		authzURLs = append(authzURLs, s.url("authz", id))
	}
	m := map[string]any{"status": o.Status, "expires": o.Expires.UTC().Format(time.RFC3339), "identifiers": o.Identifiers,
		"authorizations": authzURLs, "finalize": s.url("finalize", o.ID)}
	if o.CertID != "" {
		m["certificate"] = s.url("cert", o.CertID)
	}
	if o.Error != nil {
		m["error"] = o.Error
	}
	return m
}

// refreshLocked updates the order's status from its authorizations.
func (s *ACME) refreshLocked(o *order) {
	if o.Status != "pending" {
		return
	}
	if s.now().After(o.Expires) {
		o.Status = "invalid"
		return
	}
	ready := true
	for _, id := range o.Authzs {
		switch s.authzs[id].Status {
		case "invalid":
			o.Status = "invalid"
			return
		case "valid":
		default:
			ready = false
		}
	}
	if ready {
		o.Status = "ready"
	}
}

func (s *ACME) getOrder(req *request) (int, any, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[req.r.PathValue("id")]
	if !ok || o.Account != req.acct.ID {
		return 0, nil, "", acmeErr("malformed", 404, "the order does not exist")
	}
	return http.StatusOK, s.orderJSON(o), s.url("order", o.ID), nil
}

func (s *ACME) authzJSON(a *authz) map[string]any {
	ch := map[string]any{"type": "http-01", "url": s.url("chall", a.ID), "status": a.ChalStatus, "token": a.Token}
	if !a.Validated.IsZero() {
		ch["validated"] = a.Validated.UTC().Format(time.RFC3339)
	}
	if a.Error != nil {
		ch["error"] = a.Error
	}
	return map[string]any{"status": a.Status, "expires": a.Expires.UTC().Format(time.RFC3339), "identifier": a.Identifier,
		"challenges": []any{ch}}
}

func (s *ACME) getAuthz(req *request) (int, any, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.authzs[req.r.PathValue("id")]
	if !ok || a.Account != req.acct.ID {
		return 0, nil, "", acmeErr("malformed", 404, "the authorization does not exist")
	}
	return http.StatusOK, s.authzJSON(a), "", nil
}

func (s *ACME) challenge(req *request) (int, any, string, error) {
	s.mu.Lock()
	a, ok := s.authzs[req.r.PathValue("id")]
	if !ok || a.Account != req.acct.ID {
		s.mu.Unlock()
		return 0, nil, "", acmeErr("malformed", 404, "the challenge does not exist")
	}
	start := a.ChalStatus == "pending"
	if start {
		a.ChalStatus = "processing"
	}
	body := s.authzJSON(a)["challenges"].([]any)[0]
	ident, token := a.Identifier, a.Token
	s.mu.Unlock()
	if start {
		go s.validate(a.ID, ident, token, req.acct.Thumb)
	}
	return http.StatusOK, body, "", nil
}

// validate fetches the http-01 answer and updates the authorization.
func (s *ACME) validate(id string, ident identifier, token, thumb string) {
	host := ident.Value
	if ident.Type == "ip" && strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	want := token + "." + thumb
	got, err := s.fetch(context.Background(), "http://"+host+"/.well-known/acme-challenge/"+token)
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authzs[id]
	if err == nil && got == want {
		a.ChalStatus, a.Status, a.Validated = "valid", "valid", s.now()
		s.log.Info("ACME challenge approved", "name", ident.Value)
		return
	}
	if err == nil {
		err = errors.New("wrong answer to the challenge")
	}
	a.ChalStatus, a.Status = "invalid", "invalid"
	a.Error = acmeErr("connection", 0, "%v", err)
	s.log.Warn("ACME challenge failed", "name", ident.Value, "error", err)
}

func (s *ACME) finalize(req *request) (int, any, string, error) {
	var p struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &p); err != nil {
		return 0, nil, "", acmeErr("malformed", 400, "invalid payload")
	}
	der, err := b64.DecodeString(p.CSR)
	if err != nil {
		return 0, nil, "", acmeErr("badCSR", 400, "invalid CSR")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return 0, nil, "", acmeErr("badCSR", 400, "invalid CSR: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[req.r.PathValue("id")]
	if !ok || o.Account != req.acct.ID {
		return 0, nil, "", acmeErr("malformed", 404, "the order does not exist")
	}
	s.refreshLocked(o)
	if o.Status != "ready" {
		return 0, nil, "", acmeErr("orderNotReady", 403, "the order is %s, not ready", o.Status)
	}
	var names []string
	for _, id := range o.Identifiers {
		names = append(names, id.Value)
	}
	cert, err := s.ca.Sign(csr, certValidity, names)
	if err != nil {
		return 0, nil, "", acmeErr("badCSR", 400, "%v", err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), s.ca.PEM()...)
	o.CertID = randomID()[:22]
	s.certs[o.CertID] = chain
	o.Status = "valid"
	s.log.Info("certificate issued via ACME", "name", names, "valid_until", cert.NotAfter.Format("2006-01-02"))
	return http.StatusOK, s.orderJSON(o), s.url("order", o.ID), nil
}

func (s *ACME) getCert(req *request) (int, any, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chain, ok := s.certs[req.r.PathValue("id")]
	if !ok {
		return 0, nil, "", acmeErr("malformed", 404, "the certificate does not exist")
	}
	for _, o := range s.orders {
		if o.CertID == req.r.PathValue("id") && o.Account != req.acct.ID {
			return 0, nil, "", acmeErr("unauthorized", 403, "wrong account")
		}
	}
	return http.StatusOK, chain, "", nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
