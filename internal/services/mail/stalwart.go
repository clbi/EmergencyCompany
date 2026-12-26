package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AdminUser is the mail server's administrator. It is set in the mail
// server's environment, so it works whatever the directory is doing.
const AdminUser = "conductor"

// admin calls the mail server's (Stalwart's) management API, which is JMAP
// (RFC 8620) with object types of its own that start with "x:".
type admin struct {
	url      string // for example http://ec-mail:8080
	password string
	hc       *http.Client
}

type object = map[string]any

// call is one JMAP method and what it is given.
type call struct {
	method string
	args   object
}

// maxCalls is how many methods the mail server takes in one request.
const maxCalls = 16

// jmapError is the mail server's refusal of a method, or of one object.
type jmapError struct {
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Properties  []string `json:"properties"`
}

func (e *jmapError) Error() string {
	return strings.TrimSpace("the mail server refused: " + e.Type + " " + e.Description)
}

var (
	adminCapabilities = []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"}
	mailCapabilities  = []string{"urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"}
)

// request sends a request to the mail server. as is the address of the account
// to act as, or empty for the administrator. The caller closes the body.
func (a *admin) request(ctx context.Context, as, method, path, contentType string, body io.Reader, size int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.url+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.ContentLength = size
	user := AdminUser
	if as != "" {
		user = as + "%" + AdminUser
	}
	req.SetBasicAuth(user, a.password)
	return a.hc.Do(req)
}

// batch runs the methods in one request and returns their answers. A method
// that is refused gives a *jmapError, and those after it may have been done. A
// method that changes other objects when it succeeds has their answers too,
// which are left out.
func (a *admin) batch(ctx context.Context, as string, using []string, calls ...call) ([]json.RawMessage, error) {
	methods := make([]any, len(calls))
	for i, c := range calls {
		methods[i] = []any{c.method, c.args, strconv.Itoa(i)}
	}
	body, err := json.Marshal(object{"using": using, "methodCalls": methods})
	if err != nil {
		return nil, err
	}
	resp, err := a.request(ctx, as, http.MethodPost, "/jmap", "application/json", bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the mail server answered %s to %s", resp.Status, calls[0].method)
	}
	var r struct {
		MethodResponses [][]json.RawMessage `json:"methodResponses"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, len(calls))
	for _, m := range r.MethodResponses {
		var name, id string
		if len(m) != 3 || json.Unmarshal(m[0], &name) != nil || json.Unmarshal(m[2], &id) != nil {
			return nil, errors.New("unexpected answer from the mail server")
		}
		i, err := strconv.Atoi(id)
		if err != nil || i < 0 || i >= len(calls) {
			return nil, errors.New("unexpected answer from the mail server")
		}
		if name == "error" {
			e := &jmapError{}
			_ = json.Unmarshal(m[1], e)
			return nil, fmt.Errorf("%s: %w", calls[i].method, e)
		}
		if out[i] == nil {
			out[i] = m[1]
		}
	}
	for i, o := range out {
		if o == nil {
			return nil, fmt.Errorf("no answer to %s", calls[i].method)
		}
	}
	return out, nil
}

// call runs one of the management API's methods and decodes its answer into out.
func (a *admin) call(ctx context.Context, as, method string, args object, out any) error {
	r, err := a.batch(ctx, as, adminCapabilities, call{method, args})
	if err != nil {
		return err
	}
	return json.Unmarshal(r[0], out)
}

func (a *admin) list(ctx context.Context, as, typ string) ([]object, error) {
	var r struct {
		List []object `json:"list"`
	}
	err := a.call(ctx, as, typ+"/get", object{}, &r)
	return r.List, err
}

// accounts are all the accounts, also of those who are gone.
func (a *admin) accounts(ctx context.Context) ([]object, error) {
	const each = 200
	var out []object
	for {
		r, err := a.batch(ctx, "", adminCapabilities,
			call{"x:Account/query", object{"position": len(out), "limit": each}},
			call{"x:Account/get", object{"#ids": object{"resultOf": "0", "name": "x:Account/query", "path": "/ids"}}})
		if err != nil {
			return nil, err
		}
		var got struct {
			List []object `json:"list"`
		}
		if err := json.Unmarshal(r[1], &got); err != nil {
			return nil, err
		}
		out = append(out, got.List...)
		if len(got.List) < each {
			return out, nil
		}
	}
}

// setAddresses gives each mailbox the addresses it has in the directory. The
// mail server reads them from there when somebody signs in or gets an email, but
// it never takes an address from a mailbox that is no longer in the directory.
// The emails to a new person with an earlier one's address would end up there.
// The mailbox and the emails in it are left as they are.
func (a *admin) setAddresses(ctx context.Context, noReply string, want map[string][]string) error {
	accounts, err := a.accounts(ctx)
	if err != nil {
		return err
	}
	// An address must be taken from one mailbox before another can have it.
	take, give := object{}, object{}
	for _, acc := range accounts {
		id, _ := acc["id"].(string)
		mailbox, _ := acc["emailAddress"].(string)
		if id == "" || strings.EqualFold(mailbox, noReply) {
			continue
		}
		var names []string
		for _, w := range want[strings.ToLower(mailbox)] {
			name, _, _ := strings.Cut(w, "@")
			names = append(names, name)
		}
		var kept []string
		aliases, _ := acc["aliases"].(map[string]any)
		for _, v := range aliases {
			o, _ := v.(map[string]any)
			if name, _ := o["name"].(string); slices.Contains(names, name) {
				kept = append(kept, name)
			}
		}
		if len(kept) < len(aliases) {
			take[id] = object{"aliases": addressList(kept, acc["domainId"])}
		}
		if len(kept) < len(names) {
			give[id] = object{"aliases": addressList(names, acc["domainId"])}
		}
	}
	if len(take)+len(give) == 0 {
		return nil
	}
	for _, change := range []object{take, give} {
		if len(change) == 0 {
			continue
		}
		if _, err := a.set(ctx, "", "x:Account", object{"update": change}); err != nil {
			return err
		}
	}
	// It also remembers for a while who had an address.
	_, err = a.create(ctx, "", "x:Action", object{"@type": "InvalidateCaches"})
	return err
}

func addressList(names []string, domain any) object {
	o := object{}
	for i, n := range names {
		o[strconv.Itoa(i)] = object{"name": n, "domainId": domain, "enable": true}
	}
	return o
}

type setAnswer struct {
	Created      map[string]object          `json:"created"`
	NotCreated   map[string]json.RawMessage `json:"notCreated"`
	NotUpdated   map[string]json.RawMessage `json:"notUpdated"`
	NotDestroyed map[string]json.RawMessage `json:"notDestroyed"`
}

func (a *admin) set(ctx context.Context, as, typ string, args object) (setAnswer, error) {
	var r setAnswer
	if err := a.call(ctx, as, typ+"/set", args, &r); err != nil {
		return r, err
	}
	for _, m := range []map[string]json.RawMessage{r.NotCreated, r.NotUpdated, r.NotDestroyed} {
		for id, e := range m {
			return r, fmt.Errorf("the mail server refused %s %s: %s", typ, id, e)
		}
	}
	return r, nil
}

func (a *admin) create(ctx context.Context, as, typ string, o object) (object, error) {
	r, err := a.set(ctx, as, typ, object{"create": object{"new": o}})
	if err != nil {
		return nil, err
	}
	c := r.Created["new"]
	if id, _ := c["id"].(string); id == "" {
		return nil, fmt.Errorf("the mail server gave no ID for the new %s", typ)
	}
	return c, nil
}

// ensure creates the object, or updates the one that has the same values for
// the keys, and returns its ID. An object that already has all the values is
// left alone.
func (a *admin) ensure(ctx context.Context, typ string, o object, keys ...string) (string, error) {
	list, err := a.list(ctx, "", typ)
	if err != nil {
		return "", err
	}
	// Through JSON, so that the values compare with those in the answer.
	b, err := json.Marshal(o)
	if err != nil {
		return "", err
	}
	want := object{}
	if err := json.Unmarshal(b, &want); err != nil {
		return "", err
	}
	for _, have := range list {
		if slices.ContainsFunc(keys, func(k string) bool { return !reflect.DeepEqual(have[k], want[k]) }) {
			continue
		}
		id, _ := have["id"].(string)
		change := object{}
		for k, v := range want {
			if !reflect.DeepEqual(have[k], v) {
				change[k] = v
			}
		}
		if len(change) == 0 {
			return id, nil
		}
		_, err := a.set(ctx, "", typ, object{"update": object{id: change}})
		return id, err
	}
	c, err := a.create(ctx, "", typ, o)
	if err != nil {
		return "", err
	}
	return c["id"].(string), nil
}

// singleton changes settings that there is one of.
func (a *admin) singleton(ctx context.Context, typ string, o object) error {
	_, err := a.set(ctx, "", typ, object{"update": object{"singleton": o}})
	return err
}

func file(name string) object { return object{"@type": "File", "filePath": "/etc/ec/" + name} }

func set(values ...string) object {
	o := object{}
	for _, v := range values {
		o[v] = true
	}
	return o
}

// relayRoute is the name of the route through another mail server.
const relayRoute = "relay"

// configure gives the mail server all its settings. It can be done again at any
// time; what is already right is left alone.
func (a *admin) configure(ctx context.Context, c Config, trusted []string) error {
	// The log goes to the container's log and from there to socd.
	tracers, err := a.list(ctx, "", "x:Tracer")
	if err != nil {
		return err
	}
	for _, t := range tracers {
		if t["@type"] != "Stdout" {
			if _, err := a.set(ctx, "", "x:Tracer", object{"destroy": []any{t["id"]}}); err != nil {
				return err
			}
		}
	}
	if _, err := a.ensure(ctx, "x:Tracer", object{"@type": "Stdout", "ansi": false, "level": "info", "multiline": false}, "@type"); err != nil {
		return err
	}

	manual := object{"@type": "Manual"}
	// Automatic reports would go to the mail server's own suggestion of DNS
	// records, which is not the one the conductor shows.
	domain, err := a.ensure(ctx, "x:Domain", object{"name": c.Domain, "dkimManagement": manual, "dnsManagement": manual,
		"certificateManagement": manual, "reportAddressUri": nil}, "name")
	if err != nil {
		return err
	}
	if _, err := a.ensure(ctx, "x:DkimSignature", object{"@type": "Dkim1RsaSha256", "domainId": domain, "selector": DKIMSelector,
		"privateKey": file("dkim.key")}, "selector", "domainId"); err != nil {
		return err
	}
	// The certificate files are read again at every start, so one object is
	// enough for as long as the server exists.
	cert, err := a.ensure(ctx, "x:Certificate", object{"certificate": file("tls.crt"), "privateKey": file("tls.key")}, "certificate")
	if err != nil {
		return err
	}
	if err := a.singleton(ctx, "x:SystemSettings", object{"defaultHostname": c.Host, "defaultDomainId": domain, "defaultCertificateId": cert}); err != nil {
		return err
	}

	// People sign in with their password from the directory. Each group is a
	// shared mailbox for its members.
	const byAddress = "(|(ecMailbox=?)(ecMailAlias=?))"
	dir, err := a.ensure(ctx, "x:Directory", object{"@type": "Ldap", "description": "directory", "url": c.Directory.URL,
		"baseDn": c.Directory.BaseDN, "bindDn": c.Directory.BindDN, "bindSecret": file("directory.password"), "bindAuthentication": true,
		"tlsSettings": object{"@type": "Custom", "caCertificates": file("directory-ca.crt")},
		"attrEmail":   set("ecMailbox"), "attrEmailAlias": set("ecMailAlias"), "attrDescription": set("displayName", "cn"),
		"attrMemberOf": set("memberOf"), "attrSecret": object{}, "attrSecretChanged": object{}, "filterMemberOf": nil,
		"groupClass":      "groupOfNames",
		"filterLogin":     "(&(objectClass=inetOrgPerson)(!(nsAccountLock=TRUE))" + byAddress + ")",
		"filterRecipient": byAddress}, "description")
	if err != nil {
		return err
	}
	if err := a.singleton(ctx, "x:Authentication", object{"directoryId": dir}); err != nil {
		return err
	}
	// Failed sign-ins in the webmail must not block the webmail for everyone.
	for _, n := range trusted {
		if _, err := a.ensure(ctx, "x:AllowedIp", object{"address": n}, "address"); err != nil {
			return err
		}
	}
	if err := a.route(ctx, c.Relay); err != nil {
		return err
	}

	// The account that automatic messages are sent from.
	accounts, err := a.accounts(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(accounts, func(o object) bool { return o["emailAddress"] == c.noReply() }) {
		if _, err := a.create(ctx, "", "x:Account", object{"@type": "User", "name": noReplyName, "domainId": domain,
			"description": "Automatic messages"}); err != nil {
			return err
		}
	}
	for _, act := range []string{"ReloadSettings", "ReloadTlsCertificates"} {
		if _, err := a.create(ctx, "", "x:Action", object{"@type": act}); err != nil {
			return err
		}
	}
	return nil
}

// route decides how mail to others is sent: straight to the receiver's mail
// server, or through another one.
func (a *admin) route(ctx context.Context, r *Relay) error {
	name := "mx"
	if r != nil {
		auth := object{"@type": "None"}
		if r.Username != "" {
			auth = object{"@type": "Basic", "username": r.Username, "secret": file("relay.password")}
		}
		if _, err := a.ensure(ctx, "x:MtaRoute", object{"@type": "Relay", "name": relayRoute, "host": r.Host, "port": r.Port,
			"implicitTls": r.Port == 465, "protocol": "smtp", "auth": auth}, "name"); err != nil {
			return err
		}
		name = relayRoute
	}
	return a.singleton(ctx, "x:MtaOutboundStrategy", object{"route": object{
		"match": object{"0": object{"if": "is_local_domain(rcpt_domain)", "then": "'local'"}}, "else": "'" + name + "'"}})
}

// appPassword makes a new password for the account that only works in the
// mail server. Older ones with the same description are removed. The account
// is made if the person is in the directory but has not used the mail before.
func (a *admin) appPassword(ctx context.Context, address, description string, expires time.Time) (string, error) {
	old, err := a.list(ctx, address, "x:AppPassword")
	if err != nil {
		return "", err
	}
	var ids []any
	for _, o := range old {
		if o["description"] == description {
			ids = append(ids, o["id"])
		}
	}
	if len(ids) > 0 {
		if _, err := a.set(ctx, address, "x:AppPassword", object{"destroy": ids}); err != nil {
			return "", err
		}
	}
	o := object{"description": description, "permissions": object{"@type": "Inherit"}, "allowedIps": object{}}
	if !expires.IsZero() {
		o["expiresAt"] = expires.UTC().Format(time.RFC3339)
	}
	c, err := a.create(ctx, address, "x:AppPassword", o)
	if err != nil {
		return "", err
	}
	s, _ := c["secret"].(string)
	if s == "" {
		return "", errors.New("the mail server gave no password")
	}
	return s, nil
}

// Queued is a message that has not been delivered yet.
type Queued struct {
	From    string    `json:"from"`
	To      string    `json:"to"`
	Since   time.Time `json:"since"`
	Retries int       `json:"retries"`
	// Error is why the latest attempt failed.
	Error string `json:"error,omitempty"`
}

func (a *admin) queue(ctx context.Context) ([]Queued, error) {
	var r struct {
		List []struct {
			CreatedAt  time.Time `json:"createdAt"`
			ReturnPath string    `json:"returnPath"`
			Recipients map[string]struct {
				RetryCount int            `json:"retryCount"`
				Status     map[string]any `json:"status"`
			} `json:"recipients"`
		} `json:"list"`
	}
	if err := a.call(ctx, "", "x:QueuedMessage/get", object{}, &r); err != nil {
		return nil, err
	}
	out := []Queued{}
	for _, m := range r.List {
		for to, rc := range m.Recipients {
			if rc.Status["@type"] == "Completed" {
				continue
			}
			out = append(out, Queued{From: m.ReturnPath, To: to, Since: m.CreatedAt, Retries: rc.RetryCount, Error: reason(rc.Status)})
		}
	}
	slices.SortFunc(out, func(a, b Queued) int { return a.Since.Compare(b.Since) })
	return out, nil
}

// reason finds the explanation in a delivery status.
func reason(st map[string]any) string {
	if st["@type"] == "Scheduled" {
		return ""
	}
	for _, k := range []string{"errorMessage", "responseMessage", "details", "reason"} {
		if s, _ := st[k].(string); s != "" {
			return s
		}
	}
	delete(st, "@type")
	b, err := json.Marshal(st)
	if err != nil || len(st) == 0 {
		return "the delivery failed"
	}
	return strconv.Quote(string(b))
}
