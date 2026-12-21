// Package m365test is a small Microsoft 365 tenant in memory for tests and
// demos: sign-in and the parts of Microsoft Graph that the package m365 uses.
package m365test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/clbi/emergencycompany/internal/m365"
	"time"
)

// Tenant is a small Microsoft tenant in memory: sign-in and the parts
// of Graph that the package uses.
type Tenant struct {
	t   testing.TB
	srv *httptest.Server

	Mu           sync.Mutex
	n            int
	PendingPolls int // number of "authorization_pending" before the device code is accepted
	Apps         map[string]map[string]any
	SPs          map[string]map[string]any // id -> {appId, ...}
	Assignments  []map[string]string
	Domains      map[string]*m365.Domain
	TXTVisible   bool
	Users        map[string]map[string]any // upn -> user
	Groups       map[string]map[string]any
	Members      map[string][]string
	TeamRetries  int // number of 404s before the team can be created
	Teams        map[string]bool
	SKUs         []map[string]any
	// Federation is the domains' federation (internalDomainFederation).
	Federation map[string]map[string]any
	Revoked    []string // users whose sessions have been revoked
	Deleted    []string // removed users
}

// New starts a tenant with a verified onmicrosoft.com domain, a
// global administrator and 25 licences of SPB.
func New(t testing.TB) *Tenant {
	f := &Tenant{t: t, Apps: map[string]map[string]any{}, SPs: map[string]map[string]any{},
		Domains: map[string]*m365.Domain{"contoso.onmicrosoft.com": {ID: "contoso.onmicrosoft.com", IsVerified: true, IsDefault: true}},
		Users:   map[string]map[string]any{"admin@contoso.onmicrosoft.com": {"id": "admin-id", "userPrincipalName": "admin@contoso.onmicrosoft.com"}},
		Groups:  map[string]map[string]any{}, Members: map[string][]string{}, Teams: map[string]bool{},
		Federation: map[string]map[string]any{},
		SKUs:       []map[string]any{{"skuId": "sku-bp", "skuPartNumber": "SPB", "consumedUnits": 1, "capabilityStatus": "Enabled", "prepaidUnits": map[string]int{"enabled": 25}}},
	}
	roles := []map[string]string{}
	for _, p := range append(m365.AppPermissions, "Mail.Send") {
		roles = append(roles, map[string]string{"id": "role-" + p, "value": p})
	}
	f.SPs["graph-sp"] = map[string]any{"id": "graph-sp", "appId": m365.GraphAppID, "appRoles": roles}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *Tenant) id(prefix string) string {
	f.n++
	return fmt.Sprintf("%s-%d", prefix, f.n)
}

// URL is the address of both the sign-in and Graph (under /v1.0).
func (f *Tenant) URL() string { return f.srv.URL }

// HTTP is a client against the server.
func (f *Tenant) HTTP() *http.Client { return f.srv.Client() }

// Client is a Graph client with an arbitrary token, without waiting between attempts.
func (f *Tenant) Client() *m365.Client {
	return &m365.Client{HTTP: f.srv.Client(), Graph: f.srv.URL + "/v1.0", Token: m365.StaticToken("tok"),
		Sleep: func(context.Context, time.Duration) error { return nil }}
}

var filterRE = regexp.MustCompile(`^(\w+) eq '(.*)'$`)

func (f *Tenant) serve(w http.ResponseWriter, r *http.Request) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	fail := func(code int, msg string) {
		reply(code, map[string]any{"error": map[string]string{"code": "x", "message": msg}})
	}
	var body map[string]any
	if r.Body != nil && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	p := r.URL.Path

	// Inloggning.
	switch {
	case strings.HasSuffix(p, "/.well-known/openid-configuration"):
		if !strings.HasPrefix(p, "/contoso.onmicrosoft.com/") {
			reply(400, map[string]string{"error": "invalid_tenant"})
			return
		}
		reply(200, map[string]string{"issuer": "https://login.example/11111111-2222-3333-4444-555555555555/v2.0"})
		return
	case strings.HasSuffix(p, "/oauth2/v2.0/devicecode"):
		_ = r.ParseForm()
		if r.Form.Get("client_id") != m365.PowerShellClientID {
			reply(400, map[string]string{"error": "bad_client"})
			return
		}
		reply(200, map[string]any{"device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": "https://microsoft.com/devicelogin", "expires_in": 900, "interval": 1})
		return
	case strings.HasSuffix(p, "/oauth2/v2.0/token"):
		_ = r.ParseForm()
		switch r.Form.Get("grant_type") {
		case "urn:ietf:params:oauth:grant-type:device_code":
			if f.PendingPolls > 0 {
				f.PendingPolls--
				reply(400, map[string]string{"error": "authorization_pending"})
				return
			}
			reply(200, map[string]any{"access_token": "admin-token", "expires_in": 3600})
		case "client_credentials":
			for _, a := range f.Apps {
				if a["appId"] == r.Form.Get("client_id") && a["secret"] == r.Form.Get("client_secret") {
					reply(200, map[string]any{"access_token": "app-token", "expires_in": 3600})
					return
				}
			}
			reply(401, map[string]string{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret"})
		}
		return
	}

	if p == "/login.srf" && r.Method == "POST" {
		upn, mfa, err := f.signIn(r)
		if err != nil {
			reply(400, map[string]string{"error": err.Error()})
			return
		}
		reply(200, map[string]any{"upn": upn, "mfa": mfa})
		return
	}

	if r.Header.Get("Authorization") == "" {
		fail(401, "no token")
		return
	}
	p = strings.TrimPrefix(p, "/v1.0")
	seg := strings.Split(strings.Trim(p, "/"), "/")
	q := r.URL.Query()
	var flt []string
	if m := filterRE.FindStringSubmatch(q.Get("$filter")); m != nil {
		flt = m[1:]
	}
	match := func(obj map[string]any) bool { return flt == nil || fmt.Sprint(obj[flt[0]]) == flt[1] }
	values := func(objs []map[string]any) map[string]any {
		out := []map[string]any{}
		for _, o := range objs {
			if match(o) {
				out = append(out, o)
			}
		}
		return map[string]any{"value": out}
	}
	all := func(m map[string]map[string]any) []map[string]any {
		var out []map[string]any
		for _, v := range m {
			out = append(out, v)
		}
		return out
	}

	switch {
	case r.Method == "GET" && p == "/organization":
		reply(200, map[string]any{"value": []map[string]string{{"id": "11111111-2222-3333-4444-555555555555"}}})
	case r.Method == "GET" && p == "/me":
		reply(200, f.Users["admin@contoso.onmicrosoft.com"])
	case r.Method == "GET" && p == "/servicePrincipals":
		reply(200, values(all(f.SPs)))
	case r.Method == "POST" && p == "/servicePrincipals":
		id := f.id("sp")
		f.SPs[id] = map[string]any{"id": id, "appId": body["appId"]}
		reply(201, f.SPs[id])
	case r.Method == "GET" && len(seg) == 3 && seg[0] == "servicePrincipals" && seg[2] == "appRoleAssignments":
		var out []map[string]string
		for _, a := range f.Assignments {
			if a["principalId"] == seg[1] {
				out = append(out, a)
			}
		}
		reply(200, map[string]any{"value": out})
	case r.Method == "POST" && len(seg) == 3 && seg[2] == "appRoleAssignedTo":
		a := map[string]string{}
		for k, v := range body {
			a[k] = fmt.Sprint(v)
		}
		f.Assignments = append(f.Assignments, a)
		reply(201, a)
	case r.Method == "GET" && p == "/applications":
		reply(200, values(all(f.Apps)))
	case r.Method == "POST" && p == "/applications":
		id := f.id("app")
		f.Apps[id] = map[string]any{"id": id, "appId": "client-" + id, "displayName": body["displayName"]}
		reply(201, f.Apps[id])
	case r.Method == "PATCH" && len(seg) == 2 && seg[0] == "applications":
		reply(204, nil)
	case r.Method == "POST" && len(seg) == 3 && seg[2] == "addPassword":
		s := f.id("secret")
		f.Apps[seg[1]]["secret"] = s
		reply(200, map[string]string{"secretText": s})

	case r.Method == "GET" && p == "/domains":
		reply(200, map[string]any{"value": []any{}})
	case r.Method == "POST" && p == "/domains":
		d := &m365.Domain{ID: fmt.Sprint(body["id"])}
		f.Domains[d.ID] = d
		reply(201, d)
	case len(seg) >= 2 && seg[0] == "domains":
		d := f.Domains[seg[1]]
		if d == nil {
			fail(404, "no domain")
			return
		}
		switch {
		case len(seg) >= 3 && seg[2] == "federationConfiguration":
			fed := f.Federation[d.ID]
			switch {
			case r.Method == "GET":
				out := []any{}
				if fed != nil {
					out = append(out, fed)
				}
				reply(200, map[string]any{"value": out})
			case r.Method == "POST":
				if strings.HasSuffix(d.ID, ".onmicrosoft.com") || !d.IsVerified {
					fail(400, "Domain cannot be federated")
					return
				}
				if fed != nil {
					fail(409, "Domain is already federated")
					return
				}
				body["id"] = f.id("fed")
				f.Federation[d.ID] = body
				reply(201, body)
			case len(seg) == 4 && fed != nil && fed["id"] == seg[3] && r.Method == "PATCH":
				for k, v := range body {
					fed[k] = v
				}
				reply(204, nil)
			case len(seg) == 4 && fed != nil && fed["id"] == seg[3] && r.Method == "DELETE":
				delete(f.Federation, d.ID)
				reply(204, nil)
			default:
				fail(404, "no federation")
			}
		case len(seg) == 2 && r.Method == "GET":
			reply(200, d)
		case len(seg) == 2 && r.Method == "PATCH":
			if !d.IsVerified {
				fail(400, "not verified")
				return
			}
			d.IsDefault = body["isDefault"] == true
			d.SupportedServices = nil
			for _, s := range body["supportedServices"].([]any) {
				d.SupportedServices = append(d.SupportedServices, fmt.Sprint(s))
			}
			reply(204, nil)
		case seg[2] == "verificationDnsRecords":
			reply(200, map[string]any{"value": []map[string]any{
				{"@odata.type": "#microsoft.graph.domainDnsMxRecord", "label": d.ID, "recordType": "Mx", "mailExchange": "ms1.msv1.invalid", "preference": 32767},
				{"@odata.type": "#microsoft.graph.domainDnsTxtRecord", "label": d.ID, "recordType": "Txt", "text": "MS=ms12345", "ttl": 3600},
			}})
		case seg[2] == "verify":
			if !f.TXTVisible {
				fail(400, "Domain verification failed")
				return
			}
			d.IsVerified = true
			reply(200, d)
		case seg[2] == "serviceConfigurationRecords":
			if len(d.SupportedServices) == 0 {
				reply(200, map[string]any{"value": []any{}})
				return
			}
			reply(200, map[string]any{"value": []map[string]any{
				{"label": d.ID, "recordType": "Mx", "mailExchange": "contoso-se.mail.protection.outlook.com", "preference": 0, "ttl": 3600, "supportedService": "Email"},
				{"label": d.ID, "recordType": "Txt", "text": "v=spf1 include:spf.protection.outlook.com -all", "ttl": 3600, "supportedService": "Email"},
				{"label": "autodiscover." + d.ID, "recordType": "CName", "canonicalName": "autodiscover.outlook.com", "ttl": 3600, "supportedService": "Email"},
				{"label": d.ID, "recordType": "Srv", "nameTarget": "sipdir.online.lync.com", "port": 443, "priority": 100, "protocol": "_tls", "service": "_sip", "weight": 1, "ttl": 3600, "supportedService": "OfficeCommunicationsOnline"},
				{"label": "enterpriseregistration." + d.ID, "recordType": "CName", "canonicalName": "enterpriseregistration.windows.net", "ttl": 3600, "supportedService": "Intune"},
			}})
		}

	case r.Method == "GET" && p == "/subscribedSkus":
		reply(200, map[string]any{"value": f.SKUs})
	case r.Method == "GET" && len(seg) == 2 && seg[0] == "users":
		upn, _ := url.PathUnescape(seg[1])
		if u := f.Users[upn]; u != nil {
			reply(200, u)
			return
		}
		fail(404, "Resource does not exist")
	case r.Method == "POST" && p == "/users":
		upn := fmt.Sprint(body["userPrincipalName"])
		pw := body["passwordProfile"].(map[string]any)["password"].(string)
		if len(pw) < 8 {
			fail(400, "password too short")
			return
		}
		if f.federated(upn) && body["onPremisesImmutableId"] == nil {
			fail(400, "Property onPremisesImmutableId is required for a user in a federated domain")
			return
		}
		u := map[string]any{"id": f.id("user"), "assignedLicenses": []any{}}
		for k, v := range body {
			if k != "passwordProfile" {
				u[k] = v
			}
		}
		f.Users[upn] = u
		reply(201, u)
	case r.Method == "PATCH" && len(seg) == 2 && seg[0] == "users":
		for upn, u := range f.Users {
			if u["id"] == seg[1] {
				if v, ok := body["onPremisesImmutableId"]; ok && v != u["onPremisesImmutableId"] && f.federated(upn) {
					fail(400, "Unable to update immutableId of a user in a federated domain")
					return
				}
				for k, v := range body {
					u[k] = v
				}
			}
		}
		reply(204, nil)
	case r.Method == "POST" && len(seg) == 3 && seg[0] == "users" && seg[2] == "revokeSignInSessions":
		f.Revoked = append(f.Revoked, seg[1])
		reply(200, map[string]any{"value": true})
	case r.Method == "DELETE" && len(seg) == 2 && seg[0] == "users":
		for upn, u := range f.Users {
			if u["id"] == seg[1] {
				delete(f.Users, upn)
				f.Deleted = append(f.Deleted, seg[1])
				reply(204, nil)
				return
			}
		}
		fail(404, "Resource does not exist")
	case r.Method == "POST" && len(seg) == 3 && seg[0] == "users" && seg[2] == "assignLicense":
		for _, u := range f.Users {
			if u["id"] == seg[1] {
				if u["usageLocation"] == nil {
					fail(400, "License assignment cannot be done for user with invalid usage location.")
					return
				}
				add := body["addLicenses"].([]any)[0].(map[string]any)
				u["assignedLicenses"] = append(u["assignedLicenses"].([]any), map[string]any{"skuId": add["skuId"]})
			}
		}
		reply(200, nil)

	case r.Method == "GET" && p == "/groups":
		reply(200, values(all(f.Groups)))
	case r.Method == "POST" && p == "/groups":
		id := f.id("group")
		g := map[string]any{"id": id, "displayName": body["displayName"], "mailNickname": body["mailNickname"], "mail": fmt.Sprint(body["mailNickname"]) + "@contoso.se", "resourceProvisioningOptions": []string{}}
		f.Groups[id] = g
		for _, ref := range body["members@odata.bind"].([]any) {
			s := fmt.Sprint(ref)
			f.Members[id] = append(f.Members[id], s[strings.LastIndex(s, "/")+1:])
		}
		reply(201, g)
	case len(seg) >= 3 && seg[0] == "groups":
		g := f.Groups[seg[1]]
		if g == nil {
			fail(404, "no group")
			return
		}
		switch {
		case r.Method == "GET" && seg[2] == "members":
			var out []map[string]string
			for _, m := range f.Members[seg[1]] {
				out = append(out, map[string]string{"id": m})
			}
			reply(200, map[string]any{"value": out})
		case r.Method == "POST" && seg[2] == "members":
			s := fmt.Sprint(body["@odata.id"])
			f.Members[seg[1]] = append(f.Members[seg[1]], s[strings.LastIndex(s, "/")+1:])
			reply(204, nil)
		case r.Method == "PUT" && seg[2] == "team":
			if f.TeamRetries > 0 {
				f.TeamRetries--
				fail(404, "No team found with Group Id")
				return
			}
			f.Teams[seg[1]] = true
			g["resourceProvisioningOptions"] = []string{"Team"}
			reply(201, map[string]any{})
		case r.Method == "GET" && seg[2] == "sites":
			reply(200, map[string]string{"webUrl": "https://contoso.sharepoint.com/sites/" + fmt.Sprint(g["mailNickname"])})
		}
	default:
		f.t.Errorf("unexpected call %s %s", r.Method, r.URL)
		fail(404, "unknown")
	}
}
