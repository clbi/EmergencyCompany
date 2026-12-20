package installer

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// NIC är ett fysiskt nätverkskort.
type NIC struct {
	Name    string
	MAC     string
	Carrier bool // kabel ansluten
}

func (n NIC) String() string {
	s := n.Name + "  " + n.MAC
	if n.Carrier {
		return s + "  (kabel ansluten)"
	}
	return s + "  (ingen kabel)"
}

// ListNICs listar fysiska nätverkskort (de som har en enhet i /sys), sorterade
// efter namn.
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
			continue // virtuellt kort: lo, bryggor, veth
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
