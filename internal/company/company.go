// Package miljo is the company description foretaget.yaml (ADR 0022): the whole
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
const FileName = "foretaget.yaml"

// Version is the version of the format that the package writes and reads.
const Version = 1

// Schema is the JSON Schema for the file. docs/foretaget.schema.json is a copy.
//
//go:embed foretaget.schema.json
var Schema []byte

// Description is the whole desired environment.
type Description struct {
	Version  int      `yaml:"version" json:"version"`
	Company  Company  `yaml:"foretag" json:"foretag"`
	Network  Network  `yaml:"natverk,omitempty" json:"natverk,omitzero"`
	DNS      DNS      `yaml:"dns,omitempty" json:"dns,omitzero"`
	Firewall Firewall `yaml:"brandvagg,omitempty" json:"brandvagg,omitzero"`
	VPN      VPN      `yaml:"vpn,omitempty" json:"vpn,omitzero"`
	Wifi     Wifi     `yaml:"wifi,omitempty" json:"wifi,omitzero"`
	Windows  Windows  `yaml:"windows,omitempty" json:"windows,omitzero"`
	M365     M365     `yaml:"m365,omitempty" json:"m365,omitzero"`
	Backup   Backup   `yaml:"backup,omitempty" json:"backup,omitzero"`
	// Clients is client management's policy for the company's computers.
	// Without it client management keeps its default: automatic updates at 03:00.
	Clients *ClientPolicy `yaml:"klienter,omitempty" json:"klienter,omitempty"`
	// Hosts are the paired hosts and the services on them.
	Hosts []Host `yaml:"varder,omitempty" json:"varder,omitempty"`
	// Apps are the company's own containers (ADR 0026).
	Apps   []App   `yaml:"apps,omitempty" json:"apps,omitempty"`
	Groups []Group `yaml:"grupper,omitempty" json:"grupper,omitempty"`
	Users  []User  `yaml:"anvandare,omitempty" json:"anvandare,omitempty"`
	// Secrets are the names of the secrets in the conductor's vault. The values
	// are never in the file.
	Secrets []string `yaml:"hemligheter,omitempty" json:"hemligheter,omitempty"`
}

// Company is the company's name and domain.
type Company struct {
	Name   string `yaml:"namn,omitempty" json:"namn,omitempty"`
	Domain string `yaml:"doman,omitempty" json:"doman,omitempty"`
}

// Network is the company network and the router's network cards.
type Network struct {
	Subnet string `yaml:"subnat,omitempty" json:"subnat,omitempty"`
	LAN    string `yaml:"lan,omitempty" json:"lan,omitempty"`
	WAN    string `yaml:"wan,omitempty" json:"wan,omitempty"`
}

// DNS is the company's own records, in addition to those the plan adds itself.
type DNS struct {
	Records []DNSPost `yaml:"poster,omitempty" json:"poster,omitempty"`
}

// DNSPost is a record in the company's zone. Namn is relative to the domain, or
// fully qualified if it ends with a dot.
type DNSPost struct {
	Name  string `yaml:"namn" json:"namn"`
	Type  string `yaml:"typ" json:"typ"`
	Value string `yaml:"varde" json:"varde"`
	TTL   int    `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

// Firewall is what is opened from the internet in addition to the VPN.
type Firewall struct {
	Open []Port `yaml:"oppna,omitempty" json:"oppna,omitempty"`
}

// Port is a port that is opened from the internet.
type Port struct {
	Proto string `yaml:"proto" json:"proto"`
	Port  int    `yaml:"port" json:"port"`
}

// VPN is the VPN's public address and the users' own devices.
type VPN struct {
	Address string `yaml:"adress,omitempty" json:"adress,omitempty"`
	// Devices are the devices the users have added on the VPN page. The
	// conductor writes the list; a device that is removed from the file is
	// removed from the VPN. The company's computers are not here; client
	// management keeps their tunnels (ADR 0018).
	Devices []VPNDevice `yaml:"enheter,omitempty" json:"enheter,omitempty"`
}

// VPNDevice is a user's device in the VPN, for example a phone.
type VPNDevice struct {
	ID        string `yaml:"id" json:"id"`
	User      string `yaml:"anvandare" json:"anvandare"`
	Name      string `yaml:"namn" json:"namn"`
	PublicKey string `yaml:"nyckel" json:"nyckel"`
}

// key identifies the device in diffs and merges.
func (d VPNDevice) key() string { return d.User + "/" + d.ID }

// Wifi is the company's wireless network.
type Wifi struct {
	SSID string `yaml:"ssid,omitempty" json:"ssid,omitempty"`
}

// Windows is how the Windows computers are joined and how many run as VMs.
type Windows struct {
	Join    string `yaml:"anslutning,omitempty" json:"anslutning,omitempty"`
	VMCount string `yaml:"vmantal,omitempty" json:"vmantal,omitempty"`
	// Download is where the Windows installation media comes from.
	Download string `yaml:"hamta,omitempty" json:"hamta,omitempty"`
}

// M365 is the Microsoft 365 option.
type M365 struct {
	Choice  string `yaml:"val,omitempty" json:"val,omitempty"`
	Tenant  string `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	License string `yaml:"licens,omitempty" json:"licens,omitempty"`
	Country string `yaml:"land,omitempty" json:"land,omitempty"`
	// Passkey is whether the users sign in to Microsoft 365 with their
	// passkey (the domain is federated to the identity service, ADR 0011).
	Passkey string `yaml:"passkey,omitempty" json:"passkey,omitempty"`
}

// Backup is the backup's schedule, cloud copy and disks.
type Backup struct {
	Time   string `yaml:"klockslag,omitempty" json:"klockslag,omitempty"`
	Cloud  string `yaml:"moln,omitempty" json:"moln,omitempty"`
	Bucket string `yaml:"hink,omitempty" json:"hink,omitempty"`
	// Disks are the labels of the backup disks that have been prepared. The
	// conductor writes the list; the disks themselves are prepared on the
	// Backup page, since that needs the disk in the backup host.
	Disks []string `yaml:"diskar,omitempty" json:"diskar,omitempty"`
}

// ClientPolicy is what client management makes the company's computers do
// (ADR 0008, 0015 and 0016 for the built-in hardening, which is not here).
type ClientPolicy struct {
	Updates  ClientUpdates   `yaml:"uppdateringar" json:"uppdateringar"`
	Registry []RegistryValue `yaml:"register,omitempty" json:"register,omitempty"`
	Programs []Program       `yaml:"program,omitempty" json:"program,omitempty"`
	// Apps are winget ids of programs for the Windows computers (ADR 0030).
	Apps []string `yaml:"apps,omitempty" json:"apps,omitempty"`
	// CheckinMinutes is the time between the computers' check-ins, default 5.
	CheckinMinutes int `yaml:"incheckning,omitempty" json:"incheckning,omitempty"`
}

// ClientUpdates is when the computers install updates. The deferrals only
// apply to Windows.
type ClientUpdates struct {
	Automatic        bool `yaml:"automatiska" json:"automatiska"`
	Hour             int  `yaml:"timme" json:"timme"`
	DeferFeatureDays int  `yaml:"skjutUppFunktion,omitempty" json:"skjutUppFunktion,omitempty"`
	DeferQualityDays int  `yaml:"skjutUppKvalitet,omitempty" json:"skjutUppKvalitet,omitempty"`
}

// RegistryValue is a value under HKLM\SOFTWARE or HKLM\SYSTEM on the Windows
// computers.
type RegistryValue struct {
	Key   string `yaml:"nyckel" json:"nyckel"`
	Name  string `yaml:"namn" json:"namn"`
	Type  string `yaml:"typ" json:"typ"`
	Value string `yaml:"varde" json:"varde"`
}

// Program is a program that should be installed on the computers. A program
// uploaded to client management needs no url and sha256.
type Program struct {
	Name       string   `yaml:"namn" json:"namn"`
	Platform   string   `yaml:"plattform,omitempty" json:"plattform,omitempty"`
	URL        string   `yaml:"url,omitempty" json:"url,omitempty"`
	SHA256     string   `yaml:"sha256,omitempty" json:"sha256,omitempty"`
	Args       []string `yaml:"argument,omitempty" json:"argument,omitempty"`
	DetectKey  string   `yaml:"finnsNyckel,omitempty" json:"finnsNyckel,omitempty"`
	DetectFile string   `yaml:"finnsFil,omitempty" json:"finnsFil,omitempty"`
	Upgrade    bool     `yaml:"uppgradera,omitempty" json:"uppgradera,omitempty"`
}

// key identifies the program in diffs and merges.
func (p Program) key() string {
	if p.Platform == "" {
		return p.Name
	}
	return p.Platform + "/" + p.Name
}

// MovableServices are the services that varder[].tjanster can place on any
// host (ADR 0024). A service that is listed under no host runs on the router,
// the first paired host. The router's own services (firewall, DNS, NTP, DHCP,
// the directory, RADIUS and the VPN) and the backup store, which is tied to
// the backup disks, stay on the router and cannot be listed.
var MovableServices = []string{"pki", "idp", "valv", "chatt", "socd", "cccp", "git",
	"filserver", "sambaad", "klienthantering", "windeploy"}

// Placement gives the host for each service listed under varder[].tjanster.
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
	Name     string   `yaml:"namn" json:"namn"`
	Address  string   `yaml:"adress,omitempty" json:"adress,omitempty"`
	Services []string `yaml:"tjanster,omitempty" json:"tjanster,omitempty"`
}

// Group is a group in the directory. The members are listed with the users. Each
// group gets a share on the file server (ADR 0013).
type Group struct {
	Name        string `yaml:"namn" json:"namn"`
	Description string `yaml:"beskrivning,omitempty" json:"beskrivning,omitempty"`
}

// User is a user in the directory. Passwords and passkeys are never
// in the file.
type User struct {
	Username    string   `yaml:"anvandarnamn" json:"anvandarnamn"`
	GivenName   string   `yaml:"fornamn,omitempty" json:"fornamn,omitempty"`
	Surname     string   `yaml:"efternamn,omitempty" json:"efternamn,omitempty"`
	DisplayName string   `yaml:"visningsnamn,omitempty" json:"visningsnamn,omitempty"`
	Email       string   `yaml:"epost,omitempty" json:"epost,omitempty"`
	Disabled    bool     `yaml:"avstangd,omitempty" json:"avstangd,omitempty"`
	Groups      []string `yaml:"grupper,omitempty" json:"grupper,omitempty"`
}

// Field is a field in the file that is the answer to one of the plan's questions.
type Field struct {
	// Question is the question's ID in the plan.
	Question string
	// Path is the field's place in the file, for example "foretag.doman".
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
	{Question: "foretag.namn", Path: "foretag.namn", ref: func(f *Description) *string { return &f.Company.Name }},
	{Question: "foretag.doman", Path: "foretag.doman", Fixed: true, ref: func(f *Description) *string { return &f.Company.Domain }},
	{Question: "natverk.subnat", Path: "natverk.subnat", Fixed: true, ref: func(f *Description) *string { return &f.Network.Subnet }},
	{Question: "natverk.lan", Path: "natverk.lan", ref: func(f *Description) *string { return &f.Network.LAN }},
	{Question: "natverk.wan", Path: "natverk.wan", ref: func(f *Description) *string { return &f.Network.WAN }},
	{Question: "vpn.adress", Path: "vpn.adress", ref: func(f *Description) *string { return &f.VPN.Address }},
	{Question: "wifi.ssid", Path: "wifi.ssid", ref: func(f *Description) *string { return &f.Wifi.SSID }},
	{Question: "windows.anslutning", Path: "windows.anslutning", Fixed: true, ref: func(f *Description) *string { return &f.Windows.Join }},
	{Question: "windows.vmantal", Path: "windows.vmantal", ref: func(f *Description) *string { return &f.Windows.VMCount }},
	{Question: "m365.val", Path: "m365.val", ref: func(f *Description) *string { return &f.M365.Choice }},
	{Question: "m365.tenant", Path: "m365.tenant", ref: func(f *Description) *string { return &f.M365.Tenant }},
	{Question: "m365.licens", Path: "m365.licens", ref: func(f *Description) *string { return &f.M365.License }},
	{Question: "m365.land", Path: "m365.land", ref: func(f *Description) *string { return &f.M365.Country }},
	{Question: "m365.passkey", Path: "m365.passkey", ref: func(f *Description) *string { return &f.M365.Passkey }},
	{Question: "windows.hamta", Path: "windows.hamta", ref: func(f *Description) *string { return &f.Windows.Download }},
	{Question: "backup.moln", Path: "backup.moln", ref: func(f *Description) *string { return &f.Backup.Cloud }},
	{Question: "backup.moln.hink", Path: "backup.hink", ref: func(f *Description) *string { return &f.Backup.Bucket }},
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
	case "m365.val", "backup.moln":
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
			errs = append(errs, fmt.Sprintf("grupper: %q appears twice", g.Name))
		}
		grupper[g.Name] = true
	}
	anv := map[string]bool{}
	for _, a := range f.Users {
		if anv[a.Username] {
			errs = append(errs, fmt.Sprintf("anvandare: %q appears twice", a.Username))
		}
		anv[a.Username] = true
		for _, g := range a.Groups {
			if !grupper[g] {
				errs = append(errs, fmt.Sprintf("anvandare: %s is a member of the group %q, which is not under grupper", a.Username, g))
			}
		}
	}
	varder := map[string]bool{}
	placed := map[string]string{}
	for _, v := range f.Hosts {
		if varder[v.Name] {
			errs = append(errs, fmt.Sprintf("varder: %q appears twice", v.Name))
		}
		varder[v.Name] = true
		for _, t := range v.Services {
			switch {
			case !slices.Contains(MovableServices, t):
				errs = append(errs, fmt.Sprintf("varder: %s: the service %q cannot be placed on a host; choose among %s", v.Name, t, strings.Join(MovableServices, ", ")))
			case placed[t] == v.Name:
				errs = append(errs, fmt.Sprintf("varder: %s: the service %q appears twice", v.Name, t))
			case placed[t] != "":
				errs = append(errs, fmt.Sprintf("varder: the service %q is on both %s and %s", t, placed[t], v.Name))
			}
			placed[t] = v.Name
		}
	}
	enheter := map[string]bool{}
	for _, d := range f.VPN.Devices {
		if enheter[d.ID] {
			errs = append(errs, fmt.Sprintf("vpn.enheter: %q appears twice", d.ID))
		}
		enheter[d.ID] = true
	}
	if f.Clients != nil {
		program := map[string]bool{}
		for _, p := range f.Clients.Programs {
			if program[p.key()] {
				errs = append(errs, fmt.Sprintf("klienter.program: %q appears twice", p.key()))
			}
			program[p.key()] = true
		}
		apps := map[string]bool{}
		for _, id := range f.Clients.Apps {
			if apps[id] {
				errs = append(errs, fmt.Sprintf("klienter.apps: %q appears twice", id))
			}
			apps[id] = true
		}
	}
	return append(errs, f.checkApps()...)
}

// Marshal writes the file in a stable format: lists are sorted so that the same
// environment always gives the same file and the diffs stay small.
func (f *Description) Marshal() ([]byte, error) {
	c := f.Copy()
	c.normalize()
	var buf bytes.Buffer
	buf.WriteString("# The company's desired environment (ADR 0022). Changed in the conductor's GUI or with a\n")
	buf.WriteString("# pull request; the conductor reconciles when main changes. No secrets here.\n")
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
