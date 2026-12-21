package m365

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Domain is a domain in the tenant.
type Domain struct {
	ID                string   `json:"id"`
	IsVerified        bool     `json:"isVerified"`
	IsDefault         bool     `json:"isDefault"`
	SupportedServices []string `json:"supportedServices"`
}

// DNSRecord is a DNS record that should exist for the domain. Name is fully qualified
// without a trailing dot and Value is written as in a zone file.
type DNSRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Value   string `json:"value"`
	TTL     int    `json:"ttl,omitempty"`
	Purpose string `json:"purpose,omitempty"`
}

func (r DNSRecord) String() string {
	return fmt.Sprintf("%s %s %s", r.Name, r.Type, r.Value)
}

// DomainServices are the services the company's domain is used for: email,
// Teams and Intune (which gives the records for Windows join to Entra ID).
var DomainServices = []string{"Email", "OfficeCommunicationsOnline", "Intune"}

// EnsureDomain adds the domain to the tenant if it does not already exist.
func (c *Client) EnsureDomain(ctx context.Context, name string) (*Domain, error) {
	var d Domain
	err := c.Do(ctx, http.MethodGet, "/domains/"+url.PathEscape(name), nil, &d)
	if IsNotFound(err) {
		err = c.Do(ctx, http.MethodPost, "/domains", map[string]string{"id": name}, &d)
	}
	if err != nil {
		return nil, fmt.Errorf("the domain %s: %w", name, err)
	}
	return &d, nil
}

// graphRecord is a domainDnsRecord in Graph, with the fields for all record types.
type graphRecord struct {
	Label         string `json:"label"`
	RecordType    string `json:"recordType"`
	TTL           int    `json:"ttl"`
	Service       string `json:"supportedService"`
	Text          string `json:"text"`
	MailExchange  string `json:"mailExchange"`
	Preference    int    `json:"preference"`
	CanonicalName string `json:"canonicalName"`
	NameTarget    string `json:"nameTarget"`
	Port          int    `json:"port"`
	Priority      int    `json:"priority"`
	Protocol      string `json:"protocol"`
	SrvService    string `json:"service"`
	Weight        int    `json:"weight"`
}

func (g graphRecord) record() (DNSRecord, bool) {
	r := DNSRecord{Name: strings.TrimSuffix(strings.ToLower(g.Label), "."), TTL: g.TTL, Purpose: g.Service}
	fqdn := func(s string) string { return strings.TrimSuffix(s, ".") + "." }
	switch strings.ToLower(g.RecordType) {
	case "txt":
		r.Type, r.Value = "TXT", g.Text
	case "mx":
		r.Type, r.Value = "MX", fmt.Sprintf("%d %s", g.Preference, fqdn(g.MailExchange))
	case "cname":
		r.Type, r.Value = "CNAME", fqdn(g.CanonicalName)
	case "srv":
		r.Type = "SRV"
		r.Name = g.SrvService + "." + g.Protocol + "." + r.Name
		r.Value = fmt.Sprintf("%d %d %d %s", g.Priority, g.Weight, g.Port, fqdn(g.NameTarget))
	default:
		return r, false
	}
	return r, r.Value != "" && r.Name != ""
}

func (c *Client) records(ctx context.Context, path string) ([]DNSRecord, error) {
	raw, err := list[json.RawMessage](ctx, c, path)
	if err != nil {
		return nil, err
	}
	var out []DNSRecord
	for _, m := range raw {
		var g graphRecord
		if err := json.Unmarshal(m, &g); err != nil {
			return nil, err
		}
		if r, ok := g.record(); ok {
			out = append(out, r)
		}
	}
	return out, nil
}

// VerificationRecord gives the TXT record that proves the company owns the domain.
func (c *Client) VerificationRecord(ctx context.Context, name string) (DNSRecord, error) {
	rs, err := c.records(ctx, "/domains/"+url.PathEscape(name)+"/verificationDnsRecords")
	if err != nil {
		return DNSRecord{}, err
	}
	for _, r := range rs {
		if r.Type == "TXT" {
			r.Purpose = "Verifiering"
			return r, nil
		}
	}
	return DNSRecord{}, fmt.Errorf("no TXT record from Microsoft to verify %s", name)
}

// VerifyDomain asks Microsoft to check the verification record. It gives false
// if the record is not visible yet.
func (c *Client) VerifyDomain(ctx context.Context, name string) (bool, error) {
	var d Domain
	err := c.Do(ctx, http.MethodPost, "/domains/"+url.PathEscape(name)+"/verify", nil, &d)
	if statusIs(err, http.StatusBadRequest) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return d.IsVerified, nil
}

// ConfigureDomain makes the domain the default and turns on DomainServices.
func (c *Client) ConfigureDomain(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodPatch, "/domains/"+url.PathEscape(name), map[string]any{
		"isDefault":         true,
		"supportedServices": DomainServices,
	}, nil)
}

// EntraJoinRecords are the records Windows needs to find Entra ID
// and Intune when joining.
func EntraJoinRecords(domain string) []DNSRecord {
	return []DNSRecord{
		{Name: "enterpriseregistration." + domain, Type: "CNAME", Value: "enterpriseregistration.windows.net.", TTL: 3600, Purpose: "Intune"},
		{Name: "enterpriseenrollment." + domain, Type: "CNAME", Value: "enterpriseenrollment-s.manage.microsoft.com.", TTL: 3600, Purpose: "Intune"},
	}
}

// ServiceRecords gives the DNS records for email, Teams and Windows join.
func (c *Client) ServiceRecords(ctx context.Context, name string) ([]DNSRecord, error) {
	rs, err := c.records(ctx, "/domains/"+url.PathEscape(name)+"/serviceConfigurationRecords")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []DNSRecord
	for _, r := range append(rs, EntraJoinRecords(name)...) {
		k := strings.ToLower(r.Name + " " + r.Type)
		if r.Type == "CNAME" && seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out, nil
}
