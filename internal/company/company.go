// Package miljo is the company description company.yaml (ADR 0022): the whole
// desired environment in one file, without secrets. The package reads, validates and
// writes the file, compares two versions and saves it in the environment repo.
package company

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileName is the company description's name in the environment repo.
const FileName = "company.yaml"

// Version is the version of the format that the package writes and reads.
const Version = 2

// Schema is the JSON Schema for the file. docs/company.schema.json is a copy.
//
//go:embed company.schema.json
var Schema []byte

// Description is the whole desired environment.
type Description struct {
	Version  int      `yaml:"version" json:"version"`
	Company  Company  `yaml:"company" json:"company"`
	Network  Network  `yaml:"network,omitempty" json:"network,omitzero"`
	DNS      DNS      `yaml:"dns,omitempty" json:"dns,omitzero"`
	Firewall Firewall `yaml:"firewall,omitempty" json:"firewall,omitzero"`
	VPN      VPN      `yaml:"vpn,omitempty" json:"vpn,omitzero"`
	Wifi     Wifi     `yaml:"wifi,omitempty" json:"wifi,omitzero"`
	Windows  Windows  `yaml:"windows,omitempty" json:"windows,omitzero"`
	Ubuntu   Ubuntu   `yaml:"ubuntu,omitempty" json:"ubuntu,omitzero"`
	M365     M365     `yaml:"m365,omitempty" json:"m365,omitzero"`
	Mail     Mail     `yaml:"mail,omitempty" json:"mail,omitzero"`
	Backup   Backup   `yaml:"backup,omitempty" json:"backup,omitzero"`
	// Clients is client management's policy for the company's computers.
	// Without it client management keeps its default: automatic updates at 03:00.
	Clients *ClientPolicy `yaml:"clients,omitempty" json:"clients,omitempty"`
	// Hosts are the paired hosts and the services on them.
	Hosts []Host `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	// Apps are the company's own containers (ADR 0026).
	Apps []App `yaml:"apps,omitempty" json:"apps,omitempty"`
	// WAF is the web application firewall in front of them (ADR 0035).
	WAF    WAF     `yaml:"waf,omitempty" json:"waf,omitzero"`
	Groups []Group `yaml:"groups,omitempty" json:"groups,omitempty"`
	Users  []User  `yaml:"users,omitempty" json:"users,omitempty"`
	// Secrets are the names of the secrets in the conductor's vault. The values
	// are never in the file.
	Secrets []string `yaml:"secrets,omitempty" json:"secrets,omitempty"`
}

// Company is the company's name and domain.
type Company struct {
	Name   string `yaml:"name,omitempty" json:"name,omitempty"`
	Domain string `yaml:"domain,omitempty" json:"domain,omitempty"`
}

// Network is the company network and the router's network cards.
type Network struct {
	Subnet string `yaml:"subnet,omitempty" json:"subnet,omitempty"`
	LAN    string `yaml:"lan,omitempty" json:"lan,omitempty"`
	WAN    string `yaml:"wan,omitempty" json:"wan,omitempty"`
}

// DNS is the company's own records, in addition to those the plan adds itself.
type DNS struct {
	Records []DNSPost `yaml:"records,omitempty" json:"records,omitempty"`
}

// DNSPost is a record in the company's zone. Namn is relative to the domain, or
// fully qualified if it ends with a dot.
type DNSPost struct {
	Name  string `yaml:"name" json:"name"`
	Type  string `yaml:"type" json:"type"`
	Value string `yaml:"value" json:"value"`
	TTL   int    `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

// Firewall is what is opened from the internet in addition to the VPN.
type Firewall struct {
	Open []Port `yaml:"open,omitempty" json:"open,omitempty"`
}

// Port is a port that is opened from the internet.
type Port struct {
	Proto string `yaml:"proto" json:"proto"`
	Port  int    `yaml:"port" json:"port"`
}

// VPN is the VPN's public address and the users' own devices.
type VPN struct {
	Address string `yaml:"address,omitempty" json:"address,omitempty"`
	// Devices are the devices the users have added on the VPN page. The
	// conductor writes the list; a device that is removed from the file is
	// removed from the VPN. The company's computers are not here; client
	// management keeps their tunnels (ADR 0018).
	Devices []VPNDevice `yaml:"devices,omitempty" json:"devices,omitempty"`
}

// VPNDevice is a user's device in the VPN, for example a phone.
type VPNDevice struct {
	ID        string `yaml:"id" json:"id"`
	User      string `yaml:"user" json:"user"`
	Name      string `yaml:"name" json:"name"`
	PublicKey string `yaml:"publicKey" json:"publicKey"`
}

// key identifies the device in diffs and merges.
func (d VPNDevice) key() string { return d.User + "/" + d.ID }

// Wifi is the company's wireless network.
type Wifi struct {
	SSID string `yaml:"ssid,omitempty" json:"ssid,omitempty"`
}

// Windows is how the Windows computers are joined and how many run as VMs.
type Windows struct {
	Join    string `yaml:"join,omitempty" json:"join,omitempty"`
	VMCount string `yaml:"vmCount,omitempty" json:"vmCount,omitempty"`
	// Download is where the Windows installation media comes from.
	Download string `yaml:"download,omitempty" json:"download,omitempty"`
}

// Ubuntu is whether Ubuntu is installed over the network (ADR 0048).
type Ubuntu struct {
	Download string `yaml:"download,omitempty" json:"download,omitempty"`
}

// M365 is the Microsoft 365 option.
type M365 struct {
	Choice  string `yaml:"choice,omitempty" json:"choice,omitempty"`
	Tenant  string `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	License string `yaml:"license,omitempty" json:"license,omitempty"`
	Country string `yaml:"country,omitempty" json:"country,omitempty"`
	// Passkey is whether the users sign in to Microsoft 365 with their
	// passkey (the domain is federated to the identity service, ADR 0011).
	Passkey string `yaml:"passkey,omitempty" json:"passkey,omitempty"`
}

// Mail is the company's own mail server (ADR 0032).
type Mail struct {
	Choice string `yaml:"choice,omitempty" json:"choice,omitempty"`
}

// Backup is the backup's schedule, cloud copy and disks.
type Backup struct {
	Time   string `yaml:"time,omitempty" json:"time,omitempty"`
	Cloud  string `yaml:"cloud,omitempty" json:"cloud,omitempty"`
	Bucket string `yaml:"bucket,omitempty" json:"bucket,omitempty"`
	// Disks are the labels of the backup disks that have been prepared. The
	// conductor writes the list; the disks themselves are prepared on the
	// Backup page, since that needs the disk in the backup host.
	Disks []string `yaml:"disks,omitempty" json:"disks,omitempty"`
}

// ClientPolicy is what client management makes the company's computers do
// (ADR 0008, 0015 and 0016 for the built-in hardening, which is not here).
type ClientPolicy struct {
	Updates  ClientUpdates   `yaml:"updates" json:"updates"`
	Registry []RegistryValue `yaml:"registry,omitempty" json:"registry,omitempty"`
	Programs []Program       `yaml:"programs,omitempty" json:"programs,omitempty"`
	// Apps are winget ids of programs for the Windows computers (ADR 0030).
	Apps []string `yaml:"apps,omitempty" json:"apps,omitempty"`
	// UbuntuApps are ids of programs for the Ubuntu computers (ADR 0050).
	UbuntuApps []string `yaml:"ubuntuApps,omitempty" json:"ubuntuApps,omitempty"`
	// CheckinMinutes is the time between the computers' check-ins, default 5.
	CheckinMinutes int `yaml:"checkinMinutes,omitempty" json:"checkinMinutes,omitempty"`
}

// ClientUpdates is when the computers install updates. The deferrals only
// apply to Windows.
type ClientUpdates struct {
	Automatic        bool `yaml:"automatic" json:"automatic"`
	Hour             int  `yaml:"hour" json:"hour"`
	DeferFeatureDays int  `yaml:"deferFeatureDays,omitempty" json:"deferFeatureDays,omitempty"`
	DeferQualityDays int  `yaml:"deferQualityDays,omitempty" json:"deferQualityDays,omitempty"`
}

// RegistryValue is a value under HKLM\SOFTWARE or HKLM\SYSTEM on the Windows
// computers.
type RegistryValue struct {
	Key   string `yaml:"key" json:"key"`
	Name  string `yaml:"name" json:"name"`
	Type  string `yaml:"type" json:"type"`
	Value string `yaml:"value" json:"value"`
}

// Program is a program that should be installed on the computers. A program
// uploaded to client management needs no url and sha256.
type Program struct {
	Name       string   `yaml:"name" json:"name"`
	Platform   string   `yaml:"platform,omitempty" json:"platform,omitempty"`
	URL        string   `yaml:"url,omitempty" json:"url,omitempty"`
	SHA256     string   `yaml:"sha256,omitempty" json:"sha256,omitempty"`
	Args       []string `yaml:"arguments,omitempty" json:"arguments,omitempty"`
	DetectKey  string   `yaml:"detectKey,omitempty" json:"detectKey,omitempty"`
	DetectFile string   `yaml:"detectFile,omitempty" json:"detectFile,omitempty"`
	Upgrade    bool     `yaml:"upgrade,omitempty" json:"upgrade,omitempty"`
}

// key identifies the program in diffs and merges.
func (p Program) key() string {
	if p.Platform == "" {
		return p.Name
	}
	return p.Platform + "/" + p.Name
}

// MovableServices are the services that hosts[].services can place on any
// host (ADR 0024). A service that is listed under no host runs on the router,
// the first paired host. The router's own services (firewall, DNS, NTP, DHCP,
// the directory, RADIUS and the VPN) and the backup store, which is tied to
// the backup disks, stay on the router and cannot be listed.
var MovableServices = []string{"pki", "idp", "valv", "chatt", "socd", "cccp",
	"filserver", "sambaad", "klienthantering", "windeploy", "intranet", "waf"}

// Placement gives the host for each service listed under hosts[].services.
func (f *Description) Placement() map[string]string {
	out := map[string]string{}
	for _, v := range f.Hosts {
		for _, t := range v.Services {
			out[t] = v.Name
		}
	}
	return out
}

// Host is a paired host.
type Host struct {
	Name     string   `yaml:"name" json:"name"`
	Address  string   `yaml:"address,omitempty" json:"address,omitempty"`
	Services []string `yaml:"services,omitempty" json:"services,omitempty"`
}

// Group is a group in the directory. The members are listed with the users. Each
// group gets a share on the file server (ADR 0013).
type Group struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// User is a user in the directory. Passwords and passkeys are never
// in the file.
type User struct {
	Username    string   `yaml:"username" json:"username"`
	GivenName   string   `yaml:"givenName,omitempty" json:"givenName,omitempty"`
	Surname     string   `yaml:"surname,omitempty" json:"surname,omitempty"`
	DisplayName string   `yaml:"displayName,omitempty" json:"displayName,omitempty"`
	Email       string   `yaml:"email,omitempty" json:"email,omitempty"`
	Phone       string   `yaml:"phone,omitempty" json:"phone,omitempty"`
	Title       string   `yaml:"title,omitempty" json:"title,omitempty"`
	Disabled    bool     `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	Groups      []string `yaml:"groups,omitempty" json:"groups,omitempty"`
}

// Field is a field in the file that is the answer to one of the plan's questions.
type Field struct {
	// Question is the question's ID in the plan.
	Question string
	// Path is the field's place in the file, for example "company.domain".
	Path string
	// Fixed means that the field cannot be changed in a running environment without
	// reinstalling.
	Fixed bool
	ref   func(*Description) *string
}

// Get gives the field's value in f.
func (fl Field) Get(f *Description) string { return *fl.ref(f) }

// Set sets the field's value in f.
func (fl Field) Set(f *Description, v string) { *fl.ref(f) = v }

// Answers are the fields that answer the plan's questions. Questions that are not here, for
// example about restore and pairing, belong to the installation and not
// to the desired environment.
var Answers = []Field{
	{Question: "company.name", Path: "company.name", ref: func(f *Description) *string { return &f.Company.Name }},
	{Question: "company.domain", Path: "company.domain", Fixed: true, ref: func(f *Description) *string { return &f.Company.Domain }},
	{Question: "network.subnet", Path: "network.subnet", Fixed: true, ref: func(f *Description) *string { return &f.Network.Subnet }},
	{Question: "network.lan", Path: "network.lan", ref: func(f *Description) *string { return &f.Network.LAN }},
	{Question: "network.wan", Path: "network.wan", ref: func(f *Description) *string { return &f.Network.WAN }},
	{Question: "vpn.address", Path: "vpn.address", ref: func(f *Description) *string { return &f.VPN.Address }},
	{Question: "wifi.ssid", Path: "wifi.ssid", ref: func(f *Description) *string { return &f.Wifi.SSID }},
	{Question: "windows.join", Path: "windows.join", Fixed: true, ref: func(f *Description) *string { return &f.Windows.Join }},
	{Question: "windows.vmCount", Path: "windows.vmCount", ref: func(f *Description) *string { return &f.Windows.VMCount }},
	{Question: "m365.choice", Path: "m365.choice", ref: func(f *Description) *string { return &f.M365.Choice }},
	{Question: "m365.tenant", Path: "m365.tenant", ref: func(f *Description) *string { return &f.M365.Tenant }},
	{Question: "m365.license", Path: "m365.license", ref: func(f *Description) *string { return &f.M365.License }},
	{Question: "m365.country", Path: "m365.country", ref: func(f *Description) *string { return &f.M365.Country }},
	{Question: "m365.passkey", Path: "m365.passkey", ref: func(f *Description) *string { return &f.M365.Passkey }},
	{Question: "mail.choice", Path: "mail.choice", ref: func(f *Description) *string { return &f.Mail.Choice }},
	{Question: "windows.download", Path: "windows.download", ref: func(f *Description) *string { return &f.Windows.Download }},
	{Question: "ubuntu.download", Path: "ubuntu.download", ref: func(f *Description) *string { return &f.Ubuntu.Download }},
	{Question: "backup.cloud", Path: "backup.cloud", ref: func(f *Description) *string { return &f.Backup.Cloud }},
	{Question: "backup.cloud.bucket", Path: "backup.bucket", ref: func(f *Description) *string { return &f.Backup.Bucket }},
}

// FieldForQuestion gives the field that answers the question, if any.
func FieldForQuestion(id string) (Field, bool) {
	for _, fl := range Answers {
		if fl.Question == id {
			return fl, true
		}
	}
	return Field{}, false
}

// SetAnswers fills in the fields from the plan's answers. Missing answers leave the field
// untouched.
func (f *Description) SetAnswers(answers map[string]string) {
	for _, fl := range Answers {
		if v, ok := answers[fl.Question]; ok {
			fl.Set(f, v)
		}
	}
}

// AnswersInFile gives those of the plan's answers that are in the file.
func (f *Description) AnswersInFile() map[string]string {
	out := map[string]string{}
	for _, fl := range Answers {
		if v := fl.Get(f); v != "" {
			out[fl.Question] = v
		}
	}
	return out
}

// New gives an empty company description.
func New() *Description { return &Description{Version: Version} }

// Parse reads and validates a company description.
func Parse(b []byte) (*Description, error) {
	b, err := upgrade(b)
	if err != nil {
		return nil, err
	}
	j, err := parseAny(b)
	if err != nil {
		return nil, err
	}
	if errs := Validate(j); len(errs) > 0 {
		return nil, &ValidationError{Problem: errs}
	}
	var f Description
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("read %s: %w", FileName, err)
	}
	if errs := f.check(); len(errs) > 0 {
		return nil, &ValidationError{Problem: errs}
	}
	for _, fl := range Answers {
		if v := fl.Get(&f); v != "" {
			fl.Set(&f, NewAnswer(fl.Question, v))
		}
	}
	return &f, nil
}

// oldAnswers are choices that an older conductor wrote in Swedish, with the
// English choice they correspond to.
var oldAnswers = map[string]string{
	"Nej":                            "No",
	"Ja":                             "Yes",
	"Ja, en S3-hink med Object Lock": "Yes, to an S3 bucket with Object Lock",
}

// NewAnswer translates an answer that an older conductor wrote in Swedish into
// the English choice that the plan asks today. Other answers are left as they are.
func NewAnswer(fraga, v string) string {
	switch fraga {
	case "wifi.ssid":
		if v == "inget" {
			return "none"
		}
	case "m365.choice", "backup.cloud":
		if n, ok := oldAnswers[v]; ok {
			return n
		}
	}
	return v
}

// ValidationError is a file that does not match the schema or itself.
type ValidationError struct{ Problem []string }

func (e *ValidationError) Error() string {
	return FileName + " is not valid: " + strings.Join(e.Problem, "; ")
}

// check what the schema cannot express: unique names and that
// the groups exist.
func (f *Description) check() []string {
	var errs []string
	grupper := map[string]bool{}
	for _, g := range f.Groups {
		if grupper[g.Name] {
			errs = append(errs, fmt.Sprintf("groups: %q appears twice", g.Name))
		}
		grupper[g.Name] = true
	}
	anv := map[string]bool{}
	for _, a := range f.Users {
		if anv[a.Username] {
			errs = append(errs, fmt.Sprintf("users: %q appears twice", a.Username))
		}
		anv[a.Username] = true
		for _, g := range a.Groups {
			if !grupper[g] {
				errs = append(errs, fmt.Sprintf("users: %s is a member of the group %q, which is not under groups", a.Username, g))
			}
		}
	}
	seenHosts := map[string]bool{}
	placed := map[string]string{}
	for _, v := range f.Hosts {
		if seenHosts[v.Name] {
			errs = append(errs, fmt.Sprintf("hosts: %q appears twice", v.Name))
		}
		seenHosts[v.Name] = true
		for _, t := range v.Services {
			switch {
			case !slices.Contains(MovableServices, t):
				errs = append(errs, fmt.Sprintf("hosts: %s: the service %q cannot be placed on a host; choose among %s", v.Name, t, strings.Join(MovableServices, ", ")))
			case placed[t] == v.Name:
				errs = append(errs, fmt.Sprintf("hosts: %s: the service %q appears twice", v.Name, t))
			case placed[t] != "":
				errs = append(errs, fmt.Sprintf("hosts: the service %q is on both %s and %s", t, placed[t], v.Name))
			}
			placed[t] = v.Name
		}
	}
	enheter := map[string]bool{}
	for _, d := range f.VPN.Devices {
		if enheter[d.ID] {
			errs = append(errs, fmt.Sprintf("vpn.devices: %q appears twice", d.ID))
		}
		enheter[d.ID] = true
	}
	if f.Clients != nil {
		program := map[string]bool{}
		for _, p := range f.Clients.Programs {
			if program[p.key()] {
				errs = append(errs, fmt.Sprintf("clients.programs: %q appears twice", p.key()))
			}
			program[p.key()] = true
		}
		for list, ids := range map[string][]string{"apps": f.Clients.Apps, "ubuntuApps": f.Clients.UbuntuApps} {
			seen := map[string]bool{}
			for _, id := range ids {
				if seen[id] {
					errs = append(errs, fmt.Sprintf("clients.%s: %q appears twice", list, id))
				}
				seen[id] = true
			}
		}
	}
	return append(append(errs, f.checkApps()...), f.checkWAF()...)
}

// Marshal writes the file in a stable format: lists are sorted so that the same
// environment always gives the same file and the diffs stay small.
func (f *Description) Marshal() ([]byte, error) {
	c := f.Copy()
	c.normalize()
	var buf bytes.Buffer
	buf.WriteString("# The company's desired environment (ADR 0022). Changed in the conductor's GUI or with a\n")
	buf.WriteString("# proposal; the conductor reconciles when main changes. No secrets here.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Copy gives a deep copy.
func (f *Description) Copy() *Description {
	b, _ := json.Marshal(f)
	var c Description
	_ = json.Unmarshal(b, &c)
	return &c
}

func (f *Description) normalize() {
	if f.Version == 0 {
		f.Version = Version
	}
	slices.SortFunc(f.Groups, func(a, b Group) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(f.Users, func(a, b User) int { return strings.Compare(a.Username, b.Username) })
	for i := range f.Users {
		slices.Sort(f.Users[i].Groups)
	}
	slices.SortFunc(f.Hosts, func(a, b Host) int { return strings.Compare(a.Name, b.Name) })
	for i := range f.Hosts {
		slices.Sort(f.Hosts[i].Services)
	}
	slices.SortFunc(f.Apps, func(a, b App) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(f.Secrets)
	slices.SortFunc(f.VPN.Devices, func(a, b VPNDevice) int { return strings.Compare(a.key(), b.key()) })
	slices.Sort(f.Backup.Disks)
	if f.Clients != nil {
		slices.SortFunc(f.Clients.Programs, func(a, b Program) int { return strings.Compare(a.key(), b.key()) })
		slices.Sort(f.Clients.Apps)
		slices.Sort(f.Clients.UbuntuApps)
	}
}

// Equal is true when a and b describe the same environment.
func Equal(a, b *Description) bool {
	x, err1 := a.Marshal()
	y, err2 := b.Marshal()
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// parseAny reads YAML into JSON form, which the schema describes.
func parseAny(b []byte) (any, error) {
	var raw any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("%s is not valid YAML: %w", FileName, err)
	}
	if raw == nil {
		return nil, fmt.Errorf("%s is empty", FileName)
	}
	return toJSONValue(raw)
}

// toJSONValue turns YAML's values into JSON's, so that the schema can be tried.
func toJSONValue(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read as JSON: %w", FileName, err)
	}
	var out any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return out, d.Decode(&out)
}
