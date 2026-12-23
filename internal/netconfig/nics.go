package netconfig

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// NIC is a physical network card.
type NIC struct {
	Name    string `json:"name"`
	MAC     string `json:"mac"`
	Carrier bool   `json:"carrier"` // cable connected
}

func (n NIC) String() string {
	s := n.Name + "  " + n.MAC
	if n.Carrier {
		return s + "  (cable connected)"
	}
	return s + "  (no cable)"
}

// ListNICs lists physical network cards (those with a device in /sys), sorted
// by name.
func ListNICs(sysRoot string) ([]NIC, error) {
	dir := filepath.Join(sysRoot, "class", "net")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []NIC
	for _, e := range entries {
		base := filepath.Join(dir, e.Name())
		if _, err := os.Stat(filepath.Join(base, "device")); err != nil {
			continue // virtual card: lo, bridges, veth
		}
		mac, _ := os.ReadFile(filepath.Join(base, "address"))
		carrier, _ := os.ReadFile(filepath.Join(base, "carrier"))
		out = append(out, NIC{
			Name:    e.Name(),
			MAC:     strings.TrimSpace(string(mac)),
			Carrier: strings.TrimSpace(string(carrier)) == "1",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
