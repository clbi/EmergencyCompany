// Package entra takes users, groups, devices, domains and licences out of
// Entra ID (Microsoft 365) via Microsoft Graph. The sign-in only needs
// read permission (Directory.Read.All); nothing is changed in the tenant.
package entra

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/m365"
)

// Scopes are the delegated permissions the sign-in asks for.
var Scopes = []string{
	"https://graph.microsoft.com/Directory.Read.All",
	"https://graph.microsoft.com/User.Read",
}

type graphUser struct {
	ID                string   `json:"id"`
	UPN               string   `json:"userPrincipalName"`
	GivenName         string   `json:"givenName"`
	Surname           string   `json:"surname"`
	DisplayName       string   `json:"displayName"`
	Mail              string   `json:"mail"`
	ProxyAddresses    []string `json:"proxyAddresses"`
	JobTitle          string   `json:"jobTitle"`
	Department        string   `json:"department"`
	CompanyName       string   `json:"companyName"`
	OfficeLocation    string   `json:"officeLocation"`
	BusinessPhones    []string `json:"businessPhones"`
	MobilePhone       string   `json:"mobilePhone"`
	EmployeeID        string   `json:"employeeId"`
	AccountEnabled    *bool    `json:"accountEnabled"`
	UserType          string   `json:"userType"`
	OnPremSam         string   `json:"onPremisesSamAccountName"`
	OnPremSyncEnabled *bool    `json:"onPremisesSyncEnabled"`
	Manager           *struct {
		ID string `json:"id"`
	} `json:"manager"`
}

type graphGroup struct {
	ID                 string   `json:"id"`
	DisplayName        string   `json:"displayName"`
	Description        string   `json:"description"`
	Mail               string   `json:"mail"`
	MailNickname       string   `json:"mailNickname"`
	GroupTypes         []string `json:"groupTypes"`
	SecurityEnabled    bool     `json:"securityEnabled"`
	MailEnabled        bool     `json:"mailEnabled"`
	ResourceProvisions []string `json:"resourceProvisioningOptions"`
}

type graphDevice struct {
	DisplayName    string     `json:"displayName"`
	OS             string     `json:"operatingSystem"`
	OSVersion      string     `json:"operatingSystemVersion"`
	TrustType      string     `json:"trustType"`
	AccountEnabled *bool      `json:"accountEnabled"`
	LastSignIn     *time.Time `json:"approximateLastSignInDateTime"`
}

type graphDomain struct {
	ID                 string   `json:"id"`
	IsVerified         bool     `json:"isVerified"`
	IsDefault          bool     `json:"isDefault"`
	IsInitial          bool     `json:"isInitial"`
	SupportedServices  []string `json:"supportedServices"`
	AuthenticationType string   `json:"authenticationType"`
}

// Export takes everything out of the tenant that c is signed in to.
func Export(ctx context.Context, c *m365.Client, progress func(string)) (*export.Bundle, error) {
	if progress == nil {
		progress = func(string) {}
	}
	b := export.New("")

	progress("organisation and domains")
	orgs, err := m365.List[struct {
		DisplayName string `json:"displayName"`
	}](ctx, c, "/organization?$select=displayName")
	if err != nil {
		return nil, fmt.Errorf("read the organisation: %w", err)
	}
	if len(orgs) > 0 {
		b.Manifest.Suggestions.Company = orgs[0].DisplayName
	}
	domains, err := m365.List[graphDomain](ctx, c, "/domains")
	if err != nil {
		return nil, fmt.Errorf("read domains: %w", err)
	}
	tenant := ""
	for _, d := range domains {
		b.Domains = append(b.Domains, export.Domain{Name: d.ID, Verified: d.IsVerified, Default: d.IsDefault, Services: d.SupportedServices})
		if d.IsInitial {
			tenant = d.ID
		}
		if d.IsDefault && d.IsVerified && !strings.HasSuffix(d.ID, ".onmicrosoft.com") {
			b.Manifest.Suggestions.Domain = strings.ToLower(d.ID)
		}
		if d.AuthenticationType == "Federated" {
			b.Warn(fmt.Sprintf("the domain %s is federated; sign-in depends on a local federation service (AD FS) that may also be affected", d.ID))
		}
	}
	b.Manifest.Suggestions.TenantDomain = tenant
	b.Manifest.Sources = []string{"entra:" + tenant}

	progress("licenser")
	if skus, err := c.SKUs(ctx); err != nil {
		b.Warn(fmt.Sprintf("the licences could not be read: %v", err))
	} else {
		for _, s := range skus {
			b.Licenses = append(b.Licenses, export.License{SKU: s.PartNumber, Enabled: s.Enabled, Consumed: s.Consumed})
		}
	}

	progress("users")
	gus, err := m365.List[graphUser](ctx, c, "/users?$select=id,userPrincipalName,givenName,surname,displayName,mail,proxyAddresses,"+
		"jobTitle,department,companyName,officeLocation,businessPhones,mobilePhone,employeeId,accountEnabled,userType,"+
		"onPremisesSamAccountName,onPremisesSyncEnabled&$expand=manager($select=id)&$top=999")
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	uidByID := map[string]string{}
	taken := map[string]bool{}
	for _, g := range gus {
		u := export.User{
			GivenName:   g.GivenName,
			Surname:     g.Surname,
			DisplayName: g.DisplayName,
			Mail:        strings.ToLower(g.Mail),
			UPN:         g.UPN,
			Title:       g.JobTitle,
			Department:  g.Department,
			Company:     g.CompanyName,
			Office:      g.OfficeLocation,
			Mobile:      g.MobilePhone,
			EmployeeID:  g.EmployeeID,
			Disabled:    g.AccountEnabled != nil && !*g.AccountEnabled,
			System:      strings.EqualFold(g.UserType, "Guest") || strings.Contains(g.UPN, "#EXT#"),
			Sources:     []string{"entra"},
			SourceIDs:   map[string]string{"entra": g.ID},
		}
		if len(g.BusinessPhones) > 0 {
			u.Phone = g.BusinessPhones[0]
		}
		if u.GivenName == "" && u.Surname == "" {
			u.GivenName, u.Surname = export.SplitName(u.DisplayName)
		}
		account := g.OnPremSam
		if account == "" {
			account = g.UPN
		}
		u.UID = export.UID(account, u.GivenName, u.Surname)
		if u.UID == "" || taken[u.UID] {
			b.Warn(fmt.Sprintf("the Entra account %s got no unique user name and was not included", g.UPN))
			continue
		}
		taken[u.UID] = true
		for _, a := range g.ProxyAddresses {
			if strings.HasPrefix(strings.ToLower(a), "smtp:") {
				addr := strings.ToLower(a[5:])
				if addr != u.Mail && !strings.HasSuffix(addr, ".onmicrosoft.com") {
					u.Aliases = append(u.Aliases, addr)
				}
			}
		}
		uidByID[g.ID] = u.UID
		b.Users = append(b.Users, u)
	}
	for _, g := range gus {
		if g.Manager == nil {
			continue
		}
		uid, mgr := uidByID[g.ID], uidByID[g.Manager.ID]
		if uid == "" || mgr == "" {
			continue
		}
		for j := range b.Users {
			if b.Users[j].UID == uid {
				b.Users[j].Manager = mgr
			}
		}
	}

	progress("grupper")
	ggs, err := m365.List[graphGroup](ctx, c, "/groups?$select=id,displayName,description,mail,mailNickname,groupTypes,"+
		"securityEnabled,mailEnabled,resourceProvisioningOptions&$top=999")
	if err != nil {
		return nil, fmt.Errorf("read groups: %w", err)
	}
	gtaken := map[string]bool{}
	for i, g := range ggs {
		progress(fmt.Sprintf("groups (%d of %d)", i+1, len(ggs)))
		// Security groups often have a made-up mailNickname; then use
		// the display name.
		first, second := g.DisplayName, g.MailNickname
		if g.MailEnabled {
			first, second = second, first
		}
		name := export.GroupName(first)
		if name == "" {
			name = export.GroupName(second)
		}
		if name == "" || gtaken[name] {
			b.Warn(fmt.Sprintf("the Entra group %q got no unique group name and was not included", g.DisplayName))
			continue
		}
		gtaken[name] = true
		grp := export.Group{Name: name, DisplayName: g.DisplayName, Description: g.Description, Mail: strings.ToLower(g.Mail), Sources: []string{"entra"}}
		switch {
		case slices.Contains(g.GroupTypes, "Unified") && slices.Contains(g.ResourceProvisions, "Team"):
			grp.Kind = "team"
		case slices.Contains(g.GroupTypes, "Unified"):
			grp.Kind = "m365"
		case g.SecurityEnabled:
			grp.Kind = "security"
		default:
			grp.Kind = "distribution"
		}
		members, err := m365.List[struct {
			ID string `json:"id"`
		}](ctx, c, "/groups/"+g.ID+"/transitiveMembers/microsoft.graph.user?$select=id&$top=999")
		if err != nil {
			b.Warn(fmt.Sprintf("the members of the Entra group %q could not be read: %v", g.DisplayName, err))
		}
		for _, m := range members {
			if uid := uidByID[m.ID]; uid != "" {
				grp.Members = append(grp.Members, uid)
			}
		}
		b.Groups = append(b.Groups, grp)
	}

	progress("enheter")
	devs, err := m365.List[graphDevice](ctx, c, "/devices?$select=displayName,operatingSystem,operatingSystemVersion,"+
		"trustType,accountEnabled,approximateLastSignInDateTime&$top=999")
	if err != nil {
		b.Warn(fmt.Sprintf("the devices could not be read: %v", err))
	}
	for _, d := range devs {
		join := map[string]string{"AzureAd": "entra", "ServerAd": "hybrid"}[d.TrustType]
		if join == "" {
			continue // private and registered devices
		}
		b.Computers = append(b.Computers, export.Computer{
			Name: d.DisplayName, OS: d.OS, OSVersion: d.OSVersion, Join: join,
			Server:    strings.Contains(d.OS, "Server"),
			Disabled:  d.AccountEnabled != nil && !*d.AccountEnabled,
			LastLogon: d.LastSignIn, Sources: []string{"entra"},
		})
	}

	if b.Manifest.Suggestions.Domain == "" {
		b.Manifest.Suggestions.Domain = export.MailDomain(b.Users)
	}
	b.Normalize()
	return b, nil
}
