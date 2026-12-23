package installer

import "github.com/clbi/emergencycompany/internal/netconfig"

// NIC is a physical network card.
type NIC = netconfig.NIC

// ListNICs lists physical network cards, sorted by name.
func ListNICs(sysRoot string) ([]NIC, error) { return netconfig.ListNICs(sysRoot) }
