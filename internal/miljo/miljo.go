// Package miljo is the company description foretaget.yaml (ADR 0022): the whole
// desired environment in one file, without secrets. The package reads, validates and
// writes the file, compares two versions and saves it in the environment repo.
package miljo

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Filnamn is the company description's name in the environment repo.
const Filnamn = "foretaget.yaml"

// Version is the version of the format that the package writes and reads.
const Version = 1

// Schema is the JSON Schema for the file. docs/foretaget.schema.json is a copy.
//
//go:embed foretaget.schema.json
var Schema []byte

// Foretaget is the whole desired environment.
type Foretaget struct {
	Version   int       `yaml:"version" json:"version"`
	Foretag   Foretag   `yaml:"foretag" json:"foretag"`
	Natverk   Natverk   `yaml:"natverk,omitempty" json:"natverk,omitzero"`
	DNS       DNS       `yaml:"dns,omitempty" json:"dns,omitzero"`
	Brandvagg Brandvagg `yaml:"brandvagg,omitempty" json:"brandvagg,omitzero"`
	VPN       VPN       `yaml:"vpn,omitempty" json:"vpn,omitzero"`
	Wifi      Wifi      `yaml:"wifi,omitempty" json:"wifi,omitzero"`
	Windows   Windows   `yaml:"windows,omitempty" json:"windows,omitzero"`
	M365      M365      `yaml:"m365,omitempty" json:"m365,omitzero"`
	Backup    Backup    `yaml:"backup,omitempty" json:"backup,omitzero"`
	// Clients is client management's policy for the company's computers.
	// Without it client management keeps its default: automatic updates at 03:00.
	Clients *ClientPolicy `yaml:"klienter,omitempty" json:"klienter,omitempty"`
	// Varder are the paired hosts and the services on them.
	Varder    []Vard      `yaml:"varder,omitempty" json:"varder,omitempty"`
	Grupper   []Grupp     `yaml:"grupper,omitempty" json:"grupper,omitempty"`
	Anvandare []Anvandare `yaml:"anvandare,omitempty" json:"anvandare,omitempty"`
	// Hemligheter are the names of the secrets in the conductor's vault. The values
	// are never in the file.
	Hemligheter []string `yaml:"hemligheter,omitempty" json:"hemligheter,omitempty"`
}

// Foretag is the company's name and domain.
type Foretag struct {
	Namn  string `yaml:"namn,omitempty" json:"namn,omitempty"`
	Doman string `yaml:"doman,omitempty" json:"doman,omitempty"`
}

// Natverk is the company network and the router's network cards.
type Natverk struct {
	Subnat string `yaml:"subnat,omitempty" json:"subnat,omitempty"`
	LAN    string `yaml:"lan,omitempty" json:"lan,omitempty"`
	WAN    string `yaml:"wan,omitempty" json:"wan,omitempty"`
}

// DNS is the company's own records, in addition to those the plan adds itself.
type DNS struct {
	Poster []DNSPost `yaml:"poster,omitempty" json:"poster,omitempty"`
}

// DNSPost is a record in the company's zone. Namn is relative to the domain, or
// fully qualified if it ends with a dot.
type DNSPost struct {
	Namn  string `yaml:"namn" json:"namn"`
	Typ   string `yaml:"typ" json:"typ"`
	Varde string `yaml:"varde" json:"varde"`
	TTL   int    `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

// Brandvagg is what is opened from the internet in addition to the VPN.
type Brandvagg struct {
	Oppna []Port `yaml:"oppna,omitempty" json:"oppna,omitempty"`
}

// Port is a port that is opened from the internet.
type Port struct {
	Proto string `yaml:"proto" json:"proto"`
	Port  int    `yaml:"port" json:"port"`
}

// VPN is the VPN's public address and the users' own devices.
type VPN struct {
	Adress string `yaml:"adress,omitempty" json:"adress,omitempty"`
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
	Anslutning string `yaml:"anslutning,omitempty" json:"anslutning,omitempty"`
	VMAntal    string `yaml:"vmantal,omitempty" json:"vmantal,omitempty"`
	// Download is where the Windows installation media comes from.
	Download string `yaml:"hamta,omitempty" json:"hamta,omitempty"`
}

// M365 is the Microsoft 365 option.
type M365 struct {
	Val    string `yaml:"val,omitempty" json:"val,omitempty"`
	Tenant string `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	Licens string `yaml:"licens,omitempty" json:"licens,omitempty"`
	Land   string `yaml:"land,omitempty" json:"land,omitempty"`
	// Passkey is whether the users sign in to Microsoft 365 with their
	// passkey (the domain is federated to the identity service, ADR 0011).
	Passkey string `yaml:"passkey,omitempty" json:"passkey,omitempty"`
}

// Backup is the backup's schedule, cloud copy and disks.
type Backup struct {
	Klockslag string `yaml:"klockslag,omitempty" json:"klockslag,omitempty"`
	Moln      string `yaml:"moln,omitempty" json:"moln,omitempty"`
	Hink      string `yaml:"hink,omitempty" json:"hink,omitempty"`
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
func (f *Foretaget) Placement() map[string]string {
	out := map[string]string{}
	for _, v := range f.Varder {
		for _, t := range v.Tjanster {
			out[t] = v.Namn
		}
	}
	return out
}

// Vard is a paired host.
type Vard struct {
	Namn     string   `yaml:"namn" json:"namn"`
	Adress   string   `yaml:"adress,omitempty" json:"adress,omitempty"`
	Tjanster []string `yaml:"tjanster,omitempty" json:"tjanster,omitempty"`
}

// Grupp is a group in the directory. The members are listed with the users. Each
// group gets a share on the file server (ADR 0013).
type Grupp struct {
	Namn        string `yaml:"namn" json:"namn"`
	Beskrivning string `yaml:"beskrivning,omitempty" json:"beskrivning,omitempty"`
}

// Anvandare is a user in the directory. Passwords and passkeys are never
// in the file.
type Anvandare struct {
	Anvandarnamn string   `yaml:"anvandarnamn" json:"anvandarnamn"`
	Fornamn      string   `yaml:"fornamn,omitempty" json:"fornamn,omitempty"`
	Efternamn    string   `yaml:"efternamn,omitempty" json:"efternamn,omitempty"`
	Visningsnamn string   `yaml:"visningsnamn,omitempty" json:"visningsnamn,omitempty"`
	Epost        string   `yaml:"epost,omitempty" json:"epost,omitempty"`
	Avstangd     bool     `yaml:"avstangd,omitempty" json:"avstangd,omitempty"`
	Grupper      []string `yaml:"grupper,omitempty" json:"grupper,omitempty"`
}

// Falt is a field in the file that is the answer to one of the plan's questions.
type Falt struct {
	// Fraga is the question's ID in the plan.
	Fraga string
	// Sokvag is the field's place in the file, for example "foretag.doman".
	Sokvag string
	// Fast means that the field cannot be changed in a running environment without
	// reinstalling.
	Fast bool
	ref  func(*Foretaget) *string
}

// Get gives the field's value in f.
func (fl Falt) Get(f *Foretaget) string { return *fl.ref(f) }

// Set sets the field's value in f.
func (fl Falt) Set(f *Foretaget, v string) { *fl.ref(f) = v }

// Svar are the fields that answer the plan's questions. Questions that are not here, for
// example about restore and pairing, belong to the installation and not
// to the desired environment.
var Svar = []Falt{
	{Fraga: "foretag.namn", Sokvag: "foretag.namn", ref: func(f *Foretaget) *string { return &f.Foretag.Namn }},
	{Fraga: "foretag.doman", Sokvag: "foretag.doman", Fast: true, ref: func(f *Foretaget) *string { return &f.Foretag.Doman }},
	{Fraga: "natverk.subnat", Sokvag: "natverk.subnat", Fast: true, ref: func(f *Foretaget) *string { return &f.Natverk.Subnat }},
	{Fraga: "natverk.lan", Sokvag: "natverk.lan", ref: func(f *Foretaget) *string { return &f.Natverk.LAN }},
	{Fraga: "natverk.wan", Sokvag: "natverk.wan", ref: func(f *Foretaget) *string { return &f.Natverk.WAN }},
	{Fraga: "vpn.adress", Sokvag: "vpn.adress", ref: func(f *Foretaget) *string { return &f.VPN.Adress }},
	{Fraga: "wifi.ssid", Sokvag: "wifi.ssid", ref: func(f *Foretaget) *string { return &f.Wifi.SSID }},
	{Fraga: "windows.anslutning", Sokvag: "windows.anslutning", Fast: true, ref: func(f *Foretaget) *string { return &f.Windows.Anslutning }},
	{Fraga: "windows.vmantal", Sokvag: "windows.vmantal", ref: func(f *Foretaget) *string { return &f.Windows.VMAntal }},
	{Fraga: "m365.val", Sokvag: "m365.val", ref: func(f *Foretaget) *string { return &f.M365.Val }},
	{Fraga: "m365.tenant", Sokvag: "m365.tenant", ref: func(f *Foretaget) *string { return &f.M365.Tenant }},
	{Fraga: "m365.licens", Sokvag: "m365.licens", ref: func(f *Foretaget) *string { return &f.M365.Licens }},
	{Fraga: "m365.land", Sokvag: "m365.land", ref: func(f *Foretaget) *string { return &f.M365.Land }},
	{Fraga: "m365.passkey", Sokvag: "m365.passkey", ref: func(f *Foretaget) *string { return &f.M365.Passkey }},
	{Fraga: "windows.hamta", Sokvag: "windows.hamta", ref: func(f *Foretaget) *string { return &f.Windows.Download }},
	{Fraga: "backup.moln", Sokvag: "backup.moln", ref: func(f *Foretaget) *string { return &f.Backup.Moln }},
	{Fraga: "backup.moln.hink", Sokvag: "backup.hink", ref: func(f *Foretaget) *string { return &f.Backup.Hink }},
}

// FaltForFraga gives the field that answers the question, if any.
func FaltForFraga(id string) (Falt, bool) {
	for _, fl := range Svar {
		if fl.Fraga == id {
			return fl, true
		}
	}
	return Falt{}, false
}

// SattSvar fills in the fields from the plan's answers. Missing answers leave the field
// untouched.
func (f *Foretaget) SattSvar(answers map[string]string) {
	for _, fl := range Svar {
		if v, ok := answers[fl.Fraga]; ok {
			fl.Set(f, v)
		}
	}
}

// SvarIFilen gives those of the plan's answers that are in the file.
func (f *Foretaget) SvarIFilen() map[string]string {
	out := map[string]string{}
	for _, fl := range Svar {
		if v := fl.Get(f); v != "" {
			out[fl.Fraga] = v
		}
	}
	return out
}

// Ny gives an empty company description.
func Ny() *Foretaget { return &Foretaget{Version: Version} }

// Parse reads and validates a company description.
func Parse(b []byte) (*Foretaget, error) {
	j, err := parseAny(b)
	if err != nil {
		return nil, err
	}
	if errs := Validera(j); len(errs) > 0 {
		return nil, &Fel{Problem: errs}
	}
	var f Foretaget
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("read %s: %w", Filnamn, err)
	}
	if errs := f.kontrollera(); len(errs) > 0 {
		return nil, &Fel{Problem: errs}
	}
	for _, fl := range Svar {
		if v := fl.Get(&f); v != "" {
			fl.Set(&f, NyttSvar(fl.Fraga, v))
		}
	}
	return &f, nil
}

// gamlaSvar are choices that an older conductor wrote in Swedish, with the
// English choice they correspond to.
var gamlaSvar = map[string]string{
	"Nej":                            "No",
	"Ja":                             "Yes",
	"Ja, en S3-hink med Object Lock": "Yes, to an S3 bucket with Object Lock",
}

// NyttSvar translates an answer that an older conductor wrote in Swedish into
// the English choice that the plan asks today. Other answers are left as they are.
func NyttSvar(fraga, v string) string {
	switch fraga {
	case "wifi.ssid":
		if v == "inget" {
			return "none"
		}
	case "m365.val", "backup.moln":
		if n, ok := gamlaSvar[v]; ok {
			return n
		}
	}
	return v
}

// Fel is a file that does not match the schema or itself.
type Fel struct{ Problem []string }

func (e *Fel) Error() string {
	return Filnamn + " is not valid: " + strings.Join(e.Problem, "; ")
}

// check what the schema cannot express: unique names and that
// the groups exist.
func (f *Foretaget) kontrollera() []string {
	var errs []string
	grupper := map[string]bool{}
	for _, g := range f.Grupper {
		if grupper[g.Namn] {
			errs = append(errs, fmt.Sprintf("grupper: %q appears twice", g.Namn))
		}
		grupper[g.Namn] = true
	}
	anv := map[string]bool{}
	for _, a := range f.Anvandare {
		if anv[a.Anvandarnamn] {
			errs = append(errs, fmt.Sprintf("anvandare: %q appears twice", a.Anvandarnamn))
		}
		anv[a.Anvandarnamn] = true
		for _, g := range a.Grupper {
			if !grupper[g] {
				errs = append(errs, fmt.Sprintf("anvandare: %s is a member of the group %q, which is not under grupper", a.Anvandarnamn, g))
			}
		}
	}
	varder := map[string]bool{}
	placed := map[string]string{}
	for _, v := range f.Varder {
		if varder[v.Namn] {
			errs = append(errs, fmt.Sprintf("varder: %q appears twice", v.Namn))
		}
		varder[v.Namn] = true
		for _, t := range v.Tjanster {
			switch {
			case !slices.Contains(MovableServices, t):
				errs = append(errs, fmt.Sprintf("varder: %s: the service %q cannot be placed on a host; choose among %s", v.Namn, t, strings.Join(MovableServices, ", ")))
			case placed[t] == v.Namn:
				errs = append(errs, fmt.Sprintf("varder: %s: the service %q appears twice", v.Namn, t))
			case placed[t] != "":
				errs = append(errs, fmt.Sprintf("varder: the service %q is on both %s and %s", t, placed[t], v.Namn))
			}
			placed[t] = v.Namn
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
	}
	return errs
}

// Marshal writes the file in a stable format: lists are sorted so that the same
// environment always gives the same file and the diffs stay small.
func (f *Foretaget) Marshal() ([]byte, error) {
	c := f.Kopia()
	c.normalisera()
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

// Kopia gives a deep copy.
func (f *Foretaget) Kopia() *Foretaget {
	b, _ := json.Marshal(f)
	var c Foretaget
	_ = json.Unmarshal(b, &c)
	return &c
}

func (f *Foretaget) normalisera() {
	if f.Version == 0 {
		f.Version = Version
	}
	slices.SortFunc(f.Grupper, func(a, b Grupp) int { return strings.Compare(a.Namn, b.Namn) })
	slices.SortFunc(f.Anvandare, func(a, b Anvandare) int { return strings.Compare(a.Anvandarnamn, b.Anvandarnamn) })
	for i := range f.Anvandare {
		slices.Sort(f.Anvandare[i].Grupper)
	}
	slices.SortFunc(f.Varder, func(a, b Vard) int { return strings.Compare(a.Namn, b.Namn) })
	for i := range f.Varder {
		slices.Sort(f.Varder[i].Tjanster)
	}
	slices.Sort(f.Hemligheter)
	slices.SortFunc(f.VPN.Devices, func(a, b VPNDevice) int { return strings.Compare(a.key(), b.key()) })
	slices.Sort(f.Backup.Disks)
	if f.Clients != nil {
		slices.SortFunc(f.Clients.Programs, func(a, b Program) int { return strings.Compare(a.key(), b.key()) })
	}
}

// Lika is true when a and b describe the same environment.
func Lika(a, b *Foretaget) bool {
	x, err1 := a.Marshal()
	y, err2 := b.Marshal()
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// parseAny reads YAML into JSON form, which the schema describes.
func parseAny(b []byte) (any, error) {
	var raw any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("%s is not valid YAML: %w", Filnamn, err)
	}
	if raw == nil {
		return nil, fmt.Errorf("%s is empty", Filnamn)
	}
	return toJSONValue(raw)
}

// toJSONValue turns YAML's values into JSON's, so that the schema can be tried.
func toJSONValue(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read as JSON: %w", Filnamn, err)
	}
	var out any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return out, d.Decode(&out)
}
