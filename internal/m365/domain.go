package m365

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Domain är en domän i tenanten.
type Domain struct {
	ID                string   `json:"id"`
	IsVerified        bool     `json:"isVerified"`
	IsDefault         bool     `json:"isDefault"`
	SupportedServices []string `json:"supportedServices"`
}

// DNSRecord är en DNS-post som ska finnas för domänen. Name är fullständigt
// utan avslutande punkt och Value skrivs som i en zonfil.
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

// DomainServices är tjänsterna som företagets domän används för: e-post,
// Teams och Intune (som ger posterna för Windows-anslutning till Entra ID).
var DomainServices = []string{"Email", "OfficeCommunicationsOnline", "Intune"}

// EnsureDomain lägger till domänen i tenanten om den inte redan finns.
func (c *Client) EnsureDomain(ctx context.Context, name string) (*Domain, error) {
	var d Domain
	err := c.Do(ctx, http.MethodGet, "/domains/"+url.PathEscape(name), nil, &d)
	if IsNotFound(err) {
		err = c.Do(ctx, http.MethodPost, "/domains", map[string]string{"id": name}, &d)
	}
	if err != nil {
		return nil, fmt.Errorf("domänen %s: %w", name, err)
	}
	return &d, nil
}

// graphRecord är en domainDnsRecord i Graph, med fälten för alla posttyper.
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

// VerificationRecord ger TXT-posten som bevisar att företaget äger domänen.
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
	return DNSRecord{}, fmt.Errorf("ingen TXT-post från Microsoft för att verifiera %s", name)
}

// VerifyDomain ber Microsoft kontrollera verifieringsposten. Den ger false
// om posten inte syns än.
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

// ConfigureDomain gör domänen till standard och slår på DomainServices.
func (c *Client) ConfigureDomain(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodPatch, "/domains/"+url.PathEscape(name), map[string]any{
		"isDefault":         true,
		"supportedServices": DomainServices,
	}, nil)
}

// EntraJoinRecords är posterna som Windows behöver för att hitta Entra ID
// och Intune vid anslutning.
func EntraJoinRecords(domain string) []DNSRecord {
	return []DNSRecord{
		{Name: "enterpriseregistration." + domain, Type: "CNAME", Value: "enterpriseregistration.windows.net.", TTL: 3600, Purpose: "Intune"},
		{Name: "enterpriseenrollment." + domain, Type: "CNAME", Value: "enterpriseenrollment-s.manage.microsoft.com.", TTL: 3600, Purpose: "Intune"},
	}
}

// ServiceRecords ger DNS-posterna för e-post, Teams och Windows-anslutning.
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
