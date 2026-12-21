package main

// The export package from ec-export (ADR 0012): the technician reads it in in
// the GUI. It gives suggestions for the plan's first questions, users and
// groups for the directory (via the CSV import on the Users page) and DNS
// records for the internal DNS.

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/services/dns"
)

// exportStore keeps the read-in package, decrypted, in the state directory.
type exportStore struct {
	path string

	mu sync.Mutex
	b  *export.Bundle
}

func openExport(stateDir string) (*exportStore, error) {
	s := &exportStore{path: filepath.Join(stateDir, "exportpaket.json")}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var b export.Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	s.b = &b
	return s, nil
}

// get gives the package or nil. It must not be changed.
func (s *exportStore) get() *export.Bundle {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b
}

func (s *exportStore) set(b *export.Bundle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b == nil {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		s.b = nil
		return nil
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.b = b
	return nil
}

// subnetCandidates are networks to suggest for the new environment, in order.
var subnetCandidates = []string{"10.20.0.0/24", "10.30.0.0/24", "10.40.0.0/24", "172.20.0.0/24", "192.168.200.0/24"}

// newSubnet suggests a network that does not collide with any of the old ones.
func newSubnet(b *export.Bundle) string {
	old := oldSubnets(b)
next:
	for _, c := range subnetCandidates {
		p := netip.MustParsePrefix(c)
		for _, o := range old {
			if o.Overlaps(p) {
				continue next
			}
		}
		return c
	}
	return ""
}

// oldSubnets are the old network's IP networks according to the package.
func oldSubnets(b *export.Bundle) []netip.Prefix {
	var old []netip.Prefix
	for _, sc := range b.DHCP {
		if p, err := netip.ParsePrefix(sc.Subnet); err == nil {
			old = append(old, p.Masked())
		}
	}
	if p, err := netip.ParsePrefix(b.Manifest.Suggestions.Subnet); err == nil {
		old = append(old, p.Masked())
	}
	return old
}

// exportAnswers are suggestions for the plan's questions, by question ID.
func exportAnswers(b *export.Bundle) map[string]string {
	out := map[string]string{}
	if b == nil {
		return out
	}
	s := b.Manifest.Suggestions
	if s.Company != "" {
		out[conductor.QCompanyName] = s.Company
	}
	if s.Domain != "" && validDomain(s.Domain) == nil {
		out[conductor.QDomain] = s.Domain
	}
	// The network is not suggested from here: the plan's network must be the one
	// the conductor and the host were installed in (#97). The Export package page
	// instead warns if they are in the old network.
	return out
}

// exportDNS splits the zone domain in the package into records that can be
// taken to the internal DNS and internal names that pointed to the old
// network. The latter must be recreated by hand once the service exists in the new network.
func exportDNS(b *export.Bundle, domain string) (carry []dns.Record, internal []export.DNSRecord) {
	if b == nil {
		return nil, nil
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, z := range b.DNS {
		if z.Name != domain {
			continue
		}
		for _, r := range z.Records {
			if r.AD || r.Type == "NS" || r.Type == "SOA" {
				continue
			}
			if r.Type == "A" || r.Type == "AAAA" {
				if a, err := netip.ParseAddr(r.Value); err != nil || !a.IsGlobalUnicast() || a.IsPrivate() {
					internal = append(internal, r)
					continue
				}
			}
			carry = append(carry, dns.Record{Name: r.Name, Type: r.Type, Value: r.Value, TTL: r.TTL})
		}
	}
	// Names the conductor itself uses are not included, nor CNAMEs to names in
	// the zone that are not brought along.
	kept := map[string]bool{}
	for _, r := range carry {
		if !reservedName(r.Name) {
			kept[strings.ToLower(r.Name)+"."+domain+"."] = true
		}
	}
	out := carry[:0]
	for _, r := range carry {
		target := strings.ToLower(r.Value)
		switch {
		case reservedName(r.Name):
			continue
		case r.Type == "CNAME" && strings.HasSuffix(target, "."+domain+".") && !kept[target]:
			internal = append(internal, export.DNSRecord{Name: r.Name, Type: r.Type, Value: r.Value, TTL: r.TTL})
			continue
		}
		out = append(out, r)
	}
	return out, internal
}

// reservedName says whether name is a name the conductor's DNS step itself
// puts in the zone.
func reservedName(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "gw", "dns", "ntp", "ldap", "radius", "_ldap._tcp", "_ldaps._tcp", "_ntp._udp":
		return true
	}
	return slices.Contains(conductor.ServiceNames, conductor.ServiceName(name))
}

// addExportRecords adds the package's records to the zone, except names and
// types the zone already has (the conductor's own records and M365 take
// precedence). A CNAME may not share its name with other records.
func addExportRecords(z *dns.Zone, recs []dns.Record) int {
	norm := func(name string) string {
		name = strings.ToLower(name)
		switch {
		case name == z.Name+".":
			return "@"
		case strings.HasSuffix(name, "."+z.Name+"."):
			return strings.TrimSuffix(name, "."+z.Name+".")
		}
		return name
	}
	types := map[string]map[string]bool{}
	add := func(r dns.Record) {
		n := norm(r.Name)
		if types[n] == nil {
			types[n] = map[string]bool{}
		}
		types[n][r.Type] = true
	}
	for _, r := range z.Records {
		add(r)
	}
	n := 0
	for _, r := range recs {
		have := types[norm(r.Name)]
		if have[r.Type] || have["CNAME"] || (r.Type == "CNAME" && len(have) > 0) {
			continue
		}
		z.Records = append(z.Records, r)
		add(r)
		n++
	}
	return n
}

// exportSummary is what the GUI's Export package page shows.
type exportSummary struct {
	Loaded      bool                     `json:"loaded"`
	Manifest    *export.Manifest         `json:"manifest,omitempty"`
	Answers     map[string]string        `json:"answers"`
	Users       int                      `json:"users"`
	Importable  int                      `json:"importable"`
	Disabled    int                      `json:"disabled"`
	System      int                      `json:"system"`
	Groups      []export.Group           `json:"groups,omitempty"`
	Computers   []export.Computer        `json:"computers,omitempty"`
	DNS         []dns.Record             `json:"dns,omitempty"`
	DNSInternal []export.DNSRecord       `json:"dnsInternal,omitempty"`
	DNSDomain   string                   `json:"dnsDomain,omitempty"`
	DHCP        []export.DHCPScope       `json:"dhcp,omitempty"`
	Domains     []export.Domain          `json:"domains,omitempty"`
	Licenses    []export.License         `json:"licenses,omitempty"`
	Checklist   []string                 `json:"checklist"`
	Extra       map[string]exportZoneSum `json:"zones,omitempty"`
	// Subnet is the network the plan suggests, from the installation's addresses.
	Subnet string `json:"subnet,omitempty"`
	// NetWarnings warns if the conductor or the host was installed in the old network.
	NetWarnings []string `json:"netWarnings,omitempty"`
}

type exportZoneSum struct {
	Records int  `json:"records"`
	Reverse bool `json:"reverse,omitempty"`
}

func (env *Env) exportSummary(domain string) exportSummary {
	b := env.Export.get()
	s := exportSummary{Answers: exportAnswers(b), Checklist: export.Checklist(env.Documents.list())}
	if b == nil {
		return s
	}
	s.Loaded = true
	s.Manifest = &b.Manifest
	dirigent, hostsAt := env.installedAddrs()
	s.Subnet = suggestSubnet(dirigent, hostsAt)
	var installed []machineAddr
	for _, d := range dirigent {
		if ap, err := conductor.PlanAddresses(s.Subnet); err == nil && ap.Subnet.Contains(d.Addr) {
			installed = append(installed, d)
		}
	}
	s.NetWarnings = oldNetWarnings(oldSubnets(b), append(installed, hostsAt...), newSubnet(b))
	s.Users = len(b.Users)
	s.Importable = len(export.ImportableUsers(b))
	for _, u := range b.Users {
		if u.System {
			s.System++
		} else if u.Disabled {
			s.Disabled++
		}
	}
	for _, g := range b.Groups {
		if !g.System {
			s.Groups = append(s.Groups, g)
		}
	}
	s.Computers, s.DHCP, s.Domains, s.Licenses = b.Computers, b.DHCP, b.Domains, b.Licenses
	if domain == "" {
		domain = b.Manifest.Suggestions.Domain
	}
	s.DNSDomain = domain
	s.DNS, s.DNSInternal = exportDNS(b, domain)
	s.Extra = map[string]exportZoneSum{}
	for _, z := range b.DNS {
		n := 0
		for _, r := range z.Records {
			if !r.AD {
				n++
			}
		}
		s.Extra[z.Name] = exportZoneSum{Records: n, Reverse: z.Reverse}
	}
	return s
}

func (env *Env) exportAPI(domain func() string, user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/export", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, env.exportSummary(domain()))
	})
	mux.HandleFunc("GET /api/export/forslag", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, exportAnswers(env.Export.get()))
	})
	mux.HandleFunc("GET /api/export/anvandare.csv", func(w http.ResponseWriter, r *http.Request) {
		b := env.Export.get()
		if b == nil {
			http.NotFound(w, r)
			return
		}
		data, err := export.UsersCSV(b)
		if err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("POST /api/export", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, export.MaxSize))
		if err != nil {
			httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "the file is too large"})
			return
		}
		// The passphrase may contain åäö and is therefore sent URL-encoded.
		pass, err := url.PathUnescape(r.Header.Get("X-Losenfras"))
		if err != nil {
			pass = r.Header.Get("X-Losenfras")
		}
		b, err := export.Read(data, pass)
		if errors.Is(err, export.ErrPassphrase) {
			httpjson.Write(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			return
		}
		if err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// A foretaget.yaml in the package becomes the desired environment (ADR 0022).
		if b.Company != "" && env.Env != nil {
			who := conductorAuthor
			if user != nil {
				who = env.Env.author(user(r))
			}
			if _, err := env.Env.importFile(r.Context(), []byte(b.Company), "the export package", who); err != nil {
				httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		// The documents are kept apart: they stay when the package is removed.
		if err := env.Documents.add(b.Documents); err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		b.Documents = nil
		if err := env.Export.set(b); err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, env.exportSummary(domain()))
	})
	mux.HandleFunc("DELETE /api/export", func(w http.ResponseWriter, _ *http.Request) {
		if err := env.Export.set(nil); err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
