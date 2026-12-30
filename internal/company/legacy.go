package company

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/clbi/emergencycompany/internal/oldnames"
)

// OldFileName is the company description's name in version 1 of the format,
// which had Swedish keys. Old commits, USB sticks and export packages still
// have it; it is read and written back as company.yaml with English keys.
const OldFileName = "foretaget.yaml"

// oldKeys are version 1's Swedish keys with their English names.
var oldKeys = map[string]string{
	"adress":           "address",
	"anslutning":       "join",
	"anvandare":        "users",
	"anvandarnamn":     "username",
	"argument":         "arguments",
	"automatiska":      "automatic",
	"avstangd":         "disabled",
	"beskrivning":      "description",
	"brandvagg":        "firewall",
	"diskar":           "disks",
	"doman":            "domain",
	"efternamn":        "surname",
	"enheter":          "devices",
	"epost":            "email",
	"finnsFil":         "detectFile",
	"finnsNyckel":      "detectKey",
	"foretag":          "company",
	"fornamn":          "givenName",
	"grupper":          "groups",
	"hamta":            "download",
	"hemligheter":      "secrets",
	"hink":             "bucket",
	"incheckning":      "checkinMinutes",
	"klienter":         "clients",
	"klockslag":        "time",
	"land":             "country",
	"licens":           "license",
	"moln":             "cloud",
	"namn":             "name",
	"natverk":          "network",
	"nyckel":           "key",
	"oppna":            "open",
	"plattform":        "platform",
	"poster":           "records",
	"program":          "programs",
	"register":         "registry",
	"skjutUppFunktion": "deferFeatureDays",
	"skjutUppKvalitet": "deferQualityDays",
	"subnat":           "subnet",
	"timme":            "hour",
	"tjanster":         "services",
	"typ":              "type",
	"uppdateringar":    "updates",
	"uppgradera":       "upgrade",
	"val":              "choice",
	"varde":            "value",
	"varder":           "hosts",
	"visningsnamn":     "displayName",
	"vmantal":          "vmCount",
}

// oldDeviceKeys are the keys that mean something else in a VPN device.
var oldDeviceKeys = map[string]string{"anvandare": "user", "nyckel": "publicKey"}

// OldQuestionIDs are the plan's question IDs before they became English, with
// today's ID. Saved plans and export packages are translated with it.
var OldQuestionIDs = map[string]string{
	"backup.moln":        "backup.cloud",
	"backup.moln.hink":   "backup.cloud.bucket",
	"backup.nyckel":      "backup.key",
	"foretag.doman":      "company.domain",
	"foretag.namn":       "company.name",
	"m365.dnsposter":     "m365.dnsrecords",
	"m365.inloggning":    "m365.signin",
	"m365.land":          "m365.country",
	"m365.licens":        "m365.license",
	"m365.val":           "m365.choice",
	"m365.verifiering":   "m365.verification",
	"natverk.lan":        "network.lan",
	"natverk.subnat":     "network.subnet",
	"natverk.wan":        "network.wan",
	"start.kalla":        "start.source",
	"start.moln.hink":    "start.cloud.bucket",
	"start.natet":        "start.network",
	"start.nyckel":       "start.key",
	"start.tidpunkt":     "start.time",
	"start.val":          "start.choice",
	"vard.kod":           "host.code",
	"vard.val":           "host.choice",
	"vpn.adress":         "vpn.address",
	"windows.anslutning": "windows.join",
	"windows.hamta":      "windows.download",
	"windows.vmantal":    "windows.vmCount",
	"windows.vmvard":     "windows.vmHost",
}

// QuestionID gives today's ID for a question ID an older conductor saved.
func QuestionID(id string) string {
	if n, ok := OldQuestionIDs[id]; ok {
		return n
	}
	return id
}

// upgrade turns a version 1 file (Swedish keys) and a file with the services'
// Swedish names (ADR 0053) into today's format. Other files are returned as
// they are. Comments are kept.
func upgrade(b []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s is not valid YAML: %w", FileName, err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return b, nil
	}
	root := doc.Content[0]
	old := isOld(root)
	if old {
		renameKeys(root, oldKeys, "")
	}
	if !renameServices(root) && !old {
		return b, nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "version" {
			root.Content[i+1].Value = fmt.Sprint(Version)
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}

// renameServices gives the services their new names under hosts[].services and
// waf.apps. It says whether anything changed.
func renameServices(root *yaml.Node) bool {
	changed := false
	rename := func(n *yaml.Node) {
		if v := oldnames.Service(n.Value); v != n.Value {
			n.Value, changed = v, true
		}
	}
	if hosts := child(root, "hosts"); hosts != nil {
		for _, h := range hosts.Content {
			if list := child(h, "services"); list != nil {
				for _, s := range list.Content {
					rename(s)
				}
			}
		}
	}
	if apps := child(child(root, "waf"), "apps"); apps != nil && apps.Kind == yaml.MappingNode {
		for i := 0; i < len(apps.Content); i += 2 {
			rename(apps.Content[i])
		}
	}
	return changed
}

// child is the value of key in the mapping n, or nil.
func child(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// isOld is true for a version 1 file: it has version 1 or the Swedish key foretag.
func isOld(root *yaml.Node) bool {
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i].Value, root.Content[i+1]
		if k == "foretag" || (k == "version" && v.Value == "1") {
			return true
		}
	}
	return false
}

// renameKeys renames the keys in n and below. parent is the key n is under.
func renameKeys(n *yaml.Node, keys map[string]string, parent string) {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			old := k.Value
			if parent == "enheter" {
				if v, ok := oldDeviceKeys[old]; ok {
					k.Value = v
				} else if v, ok := keys[old]; ok {
					k.Value = v
				}
			} else if v, ok := keys[old]; ok {
				k.Value = v
			}
			// An app's env and secrets are variable names the user chose.
			if parent == "apps" && (old == "env" || old == "secrets") {
				continue
			}
			renameKeys(n.Content[i+1], keys, old)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			renameKeys(c, keys, parent)
		}
	}
}
