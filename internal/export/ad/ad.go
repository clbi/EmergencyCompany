// Package ad takes users, groups, computers and AD-integrated DNS zones
// out of Active Directory over LDAP. An ordinary domain account is enough; nothing
// is changed in AD.
package ad

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/clbi/emergencycompany/internal/export"
)

// Searcher is what is used from *ldap.Conn.
type Searcher interface {
	SearchWithPaging(req *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error)
}

// Options styr exporten.
type Options struct {
	// Base is the domain's DN. Empty means defaultNamingContext from RootDSE.
	Base string
	// SkipDNS skips the DNS zones.
	SkipDNS bool
	// Progress gets progress messages.
	Progress func(string)
}

const pageSize = 500

// Export takes everything out of AD.
func Export(s Searcher, opt Options) (*export.Bundle, error) {
	progress := opt.Progress
	if progress == nil {
		progress = func(string) {}
	}
	base, root := opt.Base, ""
	rootDSE, err := search(s, "", ldap.ScopeBaseObject, "(objectClass=*)", "defaultNamingContext", "rootDomainNamingContext")
	if err == nil && len(rootDSE) == 1 {
		if base == "" {
			base = rootDSE[0].GetAttributeValue("defaultNamingContext")
		}
		root = rootDSE[0].GetAttributeValue("rootDomainNamingContext")
	}
	if base == "" {
		if err != nil {
			return nil, fmt.Errorf("read RootDSE: %w", err)
		}
		return nil, errors.New("cannot find the domain's DN; give it with -ad-base")
	}
	if root == "" {
		root = base
	}
	domain := DNSName(base)
	b := export.New("")
	b.Manifest.Sources = []string{"ad:" + domain}
	b.Manifest.Suggestions.ADDomain = domain

	progress("users")
	users, err := search(s, base, ldap.ScopeWholeSubtree, "(&(objectCategory=person)(objectClass=user))",
		"sAMAccountName", "userPrincipalName", "givenName", "sn", "displayName", "mail", "proxyAddresses",
		"title", "department", "company", "physicalDeliveryOfficeName", "telephoneNumber", "mobile",
		"employeeID", "manager", "userAccountControl", "lastLogonTimestamp", "isCriticalSystemObject",
		"servicePrincipalName", "objectSid")
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	uidByDN := map[string]string{}
	taken := map[string]bool{}
	for _, e := range users {
		u := export.User{
			GivenName:   e.GetAttributeValue("givenName"),
			Surname:     e.GetAttributeValue("sn"),
			DisplayName: e.GetAttributeValue("displayName"),
			Mail:        strings.ToLower(e.GetAttributeValue("mail")),
			UPN:         e.GetAttributeValue("userPrincipalName"),
			Title:       e.GetAttributeValue("title"),
			Department:  e.GetAttributeValue("department"),
			Company:     e.GetAttributeValue("company"),
			Office:      e.GetAttributeValue("physicalDeliveryOfficeName"),
			Phone:       e.GetAttributeValue("telephoneNumber"),
			Mobile:      e.GetAttributeValue("mobile"),
			EmployeeID:  e.GetAttributeValue("employeeID"),
			Sources:     []string{"ad"},
			SourceIDs:   map[string]string{"ad": e.DN},
		}
		sam := e.GetAttributeValue("sAMAccountName")
		if u.GivenName == "" && u.Surname == "" {
			u.GivenName, u.Surname = export.SplitName(u.DisplayName)
		}
		u.UID = unique(export.UID(sam, u.GivenName, u.Surname), taken)
		if u.UID == "" {
			b.Warn(fmt.Sprintf("the AD account %q got no valid user name and was not included", sam))
			continue
		}
		uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
		u.Disabled = uac&0x2 != 0
		u.System = isSystemUser(sam, e)
		u.LastLogon = fileTime(e.GetAttributeValue("lastLogonTimestamp"))
		for _, a := range e.GetAttributeValues("proxyAddresses") {
			if strings.HasPrefix(strings.ToLower(a), "smtp:") {
				addr := strings.ToLower(a[5:])
				if addr != u.Mail {
					u.Aliases = append(u.Aliases, addr)
				}
			}
		}
		uidByDN[strings.ToLower(e.DN)] = u.UID
		b.Users = append(b.Users, u)
	}
	// Managers point to DNs; look them up after everyone has a user name.
	byUID := map[string]int{}
	for i, u := range b.Users {
		byUID[u.UID] = i
	}
	for _, e := range users {
		uid := uidByDN[strings.ToLower(e.DN)]
		if mgr := uidByDN[strings.ToLower(e.GetAttributeValue("manager"))]; mgr != "" && uid != "" {
			b.Users[byUID[uid]].Manager = mgr
		}
	}

	progress("grupper")
	groups, err := search(s, base, ldap.ScopeWholeSubtree, "(objectClass=group)",
		"cn", "sAMAccountName", "description", "mail", "groupType", "member", "isCriticalSystemObject", "objectSid")
	if err != nil {
		return nil, fmt.Errorf("read groups: %w", err)
	}
	groupByDN := map[string]*ldap.Entry{}
	for _, e := range groups {
		groupByDN[strings.ToLower(e.DN)] = e
	}
	var members func(dn string, seen map[string]bool) []string
	members = func(dn string, seen map[string]bool) []string {
		if seen[dn] {
			return nil
		}
		seen[dn] = true
		var out []string
		for _, m := range groupByDN[dn].GetAttributeValues("member") {
			m = strings.ToLower(m)
			if uid := uidByDN[m]; uid != "" {
				out = append(out, uid)
			} else if groupByDN[m] != nil {
				out = append(out, members(m, seen)...)
			}
		}
		return out
	}
	gtaken := map[string]bool{}
	for _, e := range groups {
		name := e.GetAttributeValue("sAMAccountName")
		if name == "" {
			name = e.GetAttributeValue("cn")
		}
		g := export.Group{
			DisplayName: name,
			Description: e.GetAttributeValue("description"),
			Mail:        strings.ToLower(e.GetAttributeValue("mail")),
			Sources:     []string{"ad"},
			Members:     members(strings.ToLower(e.DN), map[string]bool{}),
		}
		gt, _ := strconv.ParseInt(e.GetAttributeValue("groupType"), 10, 64)
		g.Kind = "distribution"
		if gt&0x80000000 != 0 {
			g.Kind = "security"
		}
		rid := sidRID(e.GetRawAttributeValue("objectSid"))
		switch {
		case rid == 512: // Domain Admins become the new environment's administrators.
			g.Name = "admins"
		case strings.EqualFold(e.GetAttributeValue("isCriticalSystemObject"), "TRUE"),
			strings.Contains(strings.ToLower(e.DN), ",cn=builtin,"),
			rid > 0 && rid < 1000:
			g.System = true
		}
		if g.Name == "" {
			g.Name = export.GroupName(name)
		}
		if g.Name == "" {
			b.Warn(fmt.Sprintf("the AD group %q got no valid group name and was not included", name))
			continue
		}
		g.Name = unique(g.Name, gtaken)
		b.Groups = append(b.Groups, g)
	}

	progress("datorer")
	comps, err := search(s, base, ldap.ScopeWholeSubtree, "(objectClass=computer)",
		"name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl", "lastLogonTimestamp")
	if err != nil {
		return nil, fmt.Errorf("read computers: %w", err)
	}
	for _, e := range comps {
		uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
		os := e.GetAttributeValue("operatingSystem")
		b.Computers = append(b.Computers, export.Computer{
			Name:      e.GetAttributeValue("name"),
			DNSName:   strings.ToLower(e.GetAttributeValue("dNSHostName")),
			OS:        os,
			OSVersion: e.GetAttributeValue("operatingSystemVersion"),
			Server:    strings.Contains(os, "Server"),
			Disabled:  uac&0x2 != 0,
			LastLogon: fileTime(e.GetAttributeValue("lastLogonTimestamp")),
			Join:      "ad",
			OU:        parentOf(e.DN),
			Sources:   []string{"ad"},
		})
	}

	if !opt.SkipDNS {
		progress("DNS-zoner")
		zones, warn := dnsZones(s, base, root, domain)
		b.DNS = zones
		for _, w := range warn {
			b.Warn(w)
		}
	}
	b.Manifest.Suggestions.Domain = export.MailDomain(b.Users)
	b.Normalize()
	return b, nil
}

func search(s Searcher, base string, scope int, filter string, attrs ...string) ([]*ldap.Entry, error) {
	req := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	res, err := s.SearchWithPaging(req, pageSize)
	if err != nil {
		return nil, err
	}
	return res.Entries, nil
}

var systemAccounts = map[string]bool{"krbtgt": true, "guest": true, "defaultaccount": true, "wdagutilityaccount": true, "administrator": true}

func isSystemUser(sam string, e *ldap.Entry) bool {
	l := strings.ToLower(sam)
	return systemAccounts[l] ||
		strings.HasSuffix(l, "$") ||
		strings.HasPrefix(l, "healthmailbox") ||
		strings.HasPrefix(l, "sm_") ||
		strings.HasPrefix(l, "msol_") ||
		strings.HasPrefix(l, "aad_") ||
		strings.EqualFold(e.GetAttributeValue("isCriticalSystemObject"), "TRUE") ||
		len(e.GetAttributeValues("servicePrincipalName")) > 0
}

// unique gives name, or name2, name3 ... if it is already taken.
func unique(name string, taken map[string]bool) string {
	if name == "" {
		return ""
	}
	cand := name
	for n := 2; taken[cand]; n++ {
		cand = fmt.Sprintf("%s%d", name, n)
	}
	taken[cand] = true
	return cand
}

// DNSName turns DC=corp,DC=exempel,DC=se into corp.exempel.se.
func DNSName(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(k, "DC") {
			parts = append(parts, strings.ToLower(v))
		}
	}
	return strings.Join(parts, ".")
}

func parentOf(dn string) string {
	if _, rest, ok := strings.Cut(dn, ","); ok {
		return rest
	}
	return ""
}

// fileTime interprets AD's timestamps (100 ns since 1601).
func fileTime(s string) *time.Time {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v == 0x7fffffffffffffff {
		return nil
	}
	t := time.Unix((v-116444736000000000)/10000000, 0).UTC()
	return &t
}

// sidRID gives the last part (RID) of a binary SID, 0 if it cannot be read.
func sidRID(sid []byte) uint32 {
	if len(sid) < 12 {
		return 0
	}
	n := int(sid[1])
	if n == 0 || len(sid) < 8+4*n {
		return 0
	}
	return binary.LittleEndian.Uint32(sid[8+4*(n-1):])
}
