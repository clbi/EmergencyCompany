// Package miljo är företagsbeskrivningen foretaget.yaml (ADR 0022): hela den
// önskade miljön i en fil, utan hemligheter. Paketet läser, validerar och
// skriver filen, jämför två versioner och sparar den i miljörepot.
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

// Filnamn är företagsbeskrivningens namn i miljörepot.
const Filnamn = "foretaget.yaml"

// Version är den version av formatet som paketet skriver och läser.
const Version = 1

// Schema är JSON Schema för filen. docs/foretaget.schema.json är en kopia.
//
//go:embed foretaget.schema.json
var Schema []byte

// Foretaget är hela den önskade miljön.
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
	// Varder är de parade värdarna och tjänsterna på dem.
	Varder    []Vard      `yaml:"varder,omitempty" json:"varder,omitempty"`
	Grupper   []Grupp     `yaml:"grupper,omitempty" json:"grupper,omitempty"`
	Anvandare []Anvandare `yaml:"anvandare,omitempty" json:"anvandare,omitempty"`
	// Hemligheter är namnen på hemligheterna i dirigentens valv. Värdena
	// finns aldrig i filen.
	Hemligheter []string `yaml:"hemligheter,omitempty" json:"hemligheter,omitempty"`
}

// Foretag är företagets namn och domän.
type Foretag struct {
	Namn  string `yaml:"namn,omitempty" json:"namn,omitempty"`
	Doman string `yaml:"doman,omitempty" json:"doman,omitempty"`
}

// Natverk är företagets nät och routerns nätverkskort.
type Natverk struct {
	Subnat string `yaml:"subnat,omitempty" json:"subnat,omitempty"`
	LAN    string `yaml:"lan,omitempty" json:"lan,omitempty"`
	WAN    string `yaml:"wan,omitempty" json:"wan,omitempty"`
}

// DNS är företagets egna poster, utöver dem som planen själv lägger in.
type DNS struct {
	Poster []DNSPost `yaml:"poster,omitempty" json:"poster,omitempty"`
}

// DNSPost är en post i företagets zon. Namn är relativt domänen, eller
// fullständigt om det slutar med punkt.
type DNSPost struct {
	Namn  string `yaml:"namn" json:"namn"`
	Typ   string `yaml:"typ" json:"typ"`
	Varde string `yaml:"varde" json:"varde"`
	TTL   int    `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

// Brandvagg är det som öppnas från internet utöver VPN:et.
type Brandvagg struct {
	Oppna []Port `yaml:"oppna,omitempty" json:"oppna,omitempty"`
}

// Port är en port som öppnas från internet.
type Port struct {
	Proto string `yaml:"proto" json:"proto"`
	Port  int    `yaml:"port" json:"port"`
}

// VPN är VPN:ets publika adress.
type VPN struct {
	Adress string `yaml:"adress,omitempty" json:"adress,omitempty"`
}

// Wifi är företagets trådlösa nät.
type Wifi struct {
	SSID string `yaml:"ssid,omitempty" json:"ssid,omitempty"`
}

// Windows är hur Windows-datorerna ansluts och hur många som körs som VM:ar.
type Windows struct {
	Anslutning string `yaml:"anslutning,omitempty" json:"anslutning,omitempty"`
	VMAntal    string `yaml:"vmantal,omitempty" json:"vmantal,omitempty"`
}

// M365 är tillvalet Microsoft 365.
type M365 struct {
	Val    string `yaml:"val,omitempty" json:"val,omitempty"`
	Tenant string `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	Licens string `yaml:"licens,omitempty" json:"licens,omitempty"`
	Land   string `yaml:"land,omitempty" json:"land,omitempty"`
}

// Backup är backupens schema och molnkopia.
type Backup struct {
	Klockslag string `yaml:"klockslag,omitempty" json:"klockslag,omitempty"`
	Moln      string `yaml:"moln,omitempty" json:"moln,omitempty"`
	Hink      string `yaml:"hink,omitempty" json:"hink,omitempty"`
}

// Vard är en parad värd.
type Vard struct {
	Namn     string   `yaml:"namn" json:"namn"`
	Adress   string   `yaml:"adress,omitempty" json:"adress,omitempty"`
	Tjanster []string `yaml:"tjanster,omitempty" json:"tjanster,omitempty"`
}

// Grupp är en grupp i katalogen. Medlemmarna står hos användarna. Varje
// grupp får en utdelning på filservern (ADR 0013).
type Grupp struct {
	Namn        string `yaml:"namn" json:"namn"`
	Beskrivning string `yaml:"beskrivning,omitempty" json:"beskrivning,omitempty"`
}

// Anvandare är en användare i katalogen. Lösenord och passkeys finns aldrig
// i filen.
type Anvandare struct {
	Anvandarnamn string   `yaml:"anvandarnamn" json:"anvandarnamn"`
	Fornamn      string   `yaml:"fornamn,omitempty" json:"fornamn,omitempty"`
	Efternamn    string   `yaml:"efternamn,omitempty" json:"efternamn,omitempty"`
	Visningsnamn string   `yaml:"visningsnamn,omitempty" json:"visningsnamn,omitempty"`
	Epost        string   `yaml:"epost,omitempty" json:"epost,omitempty"`
	Avstangd     bool     `yaml:"avstangd,omitempty" json:"avstangd,omitempty"`
	Grupper      []string `yaml:"grupper,omitempty" json:"grupper,omitempty"`
}

// Falt är ett fält i filen som är svaret på en av planens frågor.
type Falt struct {
	// Fraga är frågans ID i planen.
	Fraga string
	// Sokvag är fältets plats i filen, till exempel "foretag.doman".
	Sokvag string
	// Fast betyder att fältet inte kan ändras i en körande miljö utan att
	// installera om.
	Fast bool
	ref  func(*Foretaget) *string
}

// Get ger fältets värde i f.
func (fl Falt) Get(f *Foretaget) string { return *fl.ref(f) }

// Set sätter fältets värde i f.
func (fl Falt) Set(f *Foretaget, v string) { *fl.ref(f) = v }

// Svar är fälten som besvarar planens frågor. Frågor som inte står här, till
// exempel om återställning och parning, hör till installationen och inte
// till den önskade miljön.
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
	{Fraga: "backup.moln", Sokvag: "backup.moln", ref: func(f *Foretaget) *string { return &f.Backup.Moln }},
	{Fraga: "backup.moln.hink", Sokvag: "backup.hink", ref: func(f *Foretaget) *string { return &f.Backup.Hink }},
}

// FaltForFraga ger fältet som besvarar frågan, om något.
func FaltForFraga(id string) (Falt, bool) {
	for _, fl := range Svar {
		if fl.Fraga == id {
			return fl, true
		}
	}
	return Falt{}, false
}

// SattSvar fyller i fälten från planens svar. Svar som saknas lämnar fältet
// orört.
func (f *Foretaget) SattSvar(answers map[string]string) {
	for _, fl := range Svar {
		if v, ok := answers[fl.Fraga]; ok {
			fl.Set(f, v)
		}
	}
}

// SvarIFilen ger de av planens svar som står i filen.
func (f *Foretaget) SvarIFilen() map[string]string {
	out := map[string]string{}
	for _, fl := range Svar {
		if v := fl.Get(f); v != "" {
			out[fl.Fraga] = v
		}
	}
	return out
}

// Ny ger en tom företagsbeskrivning.
func Ny() *Foretaget { return &Foretaget{Version: Version} }

// Parse läser och validerar en företagsbeskrivning.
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

// gamlaSvar är val som en äldre dirigent skrev på svenska, med det
// engelska valet de motsvarar.
var gamlaSvar = map[string]string{
	"Nej":                            "No",
	"Ja":                             "Yes",
	"Ja, en S3-hink med Object Lock": "Yes, to an S3 bucket with Object Lock",
}

// NyttSvar översätter ett svar som en äldre dirigent skrev på svenska till
// det engelska val som planen ställer i dag. Andra svar lämnas som de är.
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

// Fel är en fil som inte stämmer med schemat eller med sig själv.
type Fel struct{ Problem []string }

func (e *Fel) Error() string {
	return Filnamn + " is not valid: " + strings.Join(e.Problem, "; ")
}

// kontrollera det som schemat inte kan uttrycka: unika namn och att
// grupperna finns.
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
	for _, v := range f.Varder {
		if varder[v.Namn] {
			errs = append(errs, fmt.Sprintf("varder: %q appears twice", v.Namn))
		}
		varder[v.Namn] = true
	}
	return errs
}

// Marshal skriver filen i ett stabilt format: listor sorteras så att samma
// miljö alltid ger samma fil och diffarna blir små.
func (f *Foretaget) Marshal() ([]byte, error) {
	c := f.Kopia()
	c.normalisera()
	var buf bytes.Buffer
	buf.WriteString("# Företagets önskade miljö (ADR 0022). Ändras i dirigentens GUI eller med en\n")
	buf.WriteString("# pull request; dirigenten stämmer av när main ändras. Inga hemligheter här.\n")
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

// Kopia ger en djup kopia.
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
}

// Lika är sant när a och b beskriver samma miljö.
func Lika(a, b *Foretaget) bool {
	x, err1 := a.Marshal()
	y, err2 := b.Marshal()
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// parseAny läser YAML till JSON-form, som schemat beskriver.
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

// toJSONValue gör om YAML:s värden till JSON:s, så att schemat kan prövas.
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
