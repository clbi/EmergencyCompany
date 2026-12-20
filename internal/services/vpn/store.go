package vpn

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Peer är en användares enhet.
type Peer struct {
	ID        string     `json:"id"`
	User      string     `json:"user"`
	Name      string     `json:"name"`
	PublicKey string     `json:"publicKey"`
	Address   netip.Addr `json:"address"`
	Created   time.Time  `json:"created"`
	// Computer betyder att enheten är en av företagets datorer, med en
	// tunnel som klientagenten håller uppe (ADR 0018). Den har ingen User.
	Computer bool `json:"computer,omitempty"`
}

// ErrNoAddress betyder att tunnelns nät är fullt.
var ErrNoAddress = errors.New("det finns inga lediga adresser i VPN-nätet")

// Store håller enheterna i en JSON-fil.
type Store struct {
	path   string
	prefix netip.Prefix // tunnelns nät
	server netip.Addr

	mu    sync.Mutex
	peers []Peer
}

// OpenStore läser path. server är serverns adress och nät i tunneln.
func OpenStore(path string, server netip.Prefix) (*Store, error) {
	s := &Store{path: path, prefix: server.Masked(), server: server.Addr()}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.peers); err != nil {
		return nil, fmt.Errorf("%s är skadad: %w", path, err)
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.peers, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(s.path+".tmp", s.path)
}

func (s *Store) freeAddressLocked() (netip.Addr, error) {
	used := map[netip.Addr]bool{s.server: true}
	for _, p := range s.peers {
		used[p.Address] = true
	}
	for a := s.prefix.Addr().Next(); s.prefix.Contains(a); a = a.Next() {
		if !s.prefix.Contains(a.Next()) {
			break // broadcastadressen
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, ErrNoAddress
}

// Add lägger till en enhet med en ny adress.
func (s *Store) Add(user, name string, pub wgtypes.Key, max int) (Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.peers {
		if p.User == user {
			n++
		}
	}
	if max > 0 && n >= max {
		return Peer{}, fmt.Errorf("du har redan %d enheter, ta bort en först", n)
	}
	addr, err := s.freeAddressLocked()
	if err != nil {
		return Peer{}, err
	}
	p := Peer{ID: randomID(), User: user, Name: name, PublicKey: pub.String(), Address: addr, Created: time.Now().UTC()}
	s.peers = append(s.peers, p)
	if err := s.saveLocked(); err != nil {
		s.peers = s.peers[:len(s.peers)-1]
		return Peer{}, err
	}
	return p, nil
}

// PutComputer lägger till eller uppdaterar en av företagets datorer. id är
// klienthanteringens id för datorn. Den ger enheten och om något ändrades.
func (s *Store) PutComputer(id, name string, pub wgtypes.Key) (Peer, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pid := "dator-" + id
	for i, p := range s.peers {
		if p.ID != pid {
			continue
		}
		if p.PublicKey == pub.String() && p.Name == name {
			return p, false, nil
		}
		old := p
		s.peers[i].PublicKey, s.peers[i].Name = pub.String(), name
		if err := s.saveLocked(); err != nil {
			s.peers[i] = old
			return Peer{}, false, err
		}
		return s.peers[i], true, nil
	}
	addr, err := s.freeAddressLocked()
	if err != nil {
		return Peer{}, false, err
	}
	p := Peer{ID: pid, Name: name, PublicKey: pub.String(), Address: addr, Created: time.Now().UTC(), Computer: true}
	s.peers = append(s.peers, p)
	if err := s.saveLocked(); err != nil {
		s.peers = s.peers[:len(s.peers)-1]
		return Peer{}, false, err
	}
	return p, true, nil
}

// Remove tar bort en enhet. user måste äga den, om inte user är "".
func (s *Store) Remove(id, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.peers {
		if p.ID == id && (user == "" || p.User == user) {
			old := append([]Peer(nil), s.peers...)
			s.peers = append(s.peers[:i], s.peers[i+1:]...)
			if err := s.saveLocked(); err != nil {
				s.peers = old
				return err
			}
			return nil
		}
	}
	return errors.New("enheten finns inte")
}

// List returnerar enheterna för user, eller alla om user är "".
// Företagets datorer har ingen användare och syns bara i alla.
func (s *Store) List(user string) []Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Peer{}
	for _, p := range s.peers {
		if user == "" || (p.User == user && !p.Computer) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// PeerConfigs är enheterna som motparter för servern.
func (s *Store) PeerConfigs() []PeerConfig {
	var out []PeerConfig
	for _, p := range s.List("") {
		k, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			continue
		}
		out = append(out, PeerConfig{PublicKey: k, AllowedIPs: []netip.Prefix{netip.PrefixFrom(p.Address, p.Address.BitLen())}})
	}
	return out
}

// ClientSettings är det som behövs för en klients konfiguration.
type ClientSettings struct {
	ServerPublic wgtypes.Key
	Endpoint     string
	DNS          []string
	// Routes är tunnelns nät och LAN.
	Routes []netip.Prefix
	// LAN är bara näten bakom routern (Config.Routes).
	LAN []netip.Prefix
}

// ClientConfig skriver en konfiguration i wg-quick-format, som WireGuards
// appar för Windows, macOS, iOS och Android kan läsa in eller skanna.
func ClientConfig(key wgtypes.Key, addr netip.Addr, s ClientSettings) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", key, netip.PrefixFrom(addr, addr.BitLen()))
	if len(s.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(s.DNS, ", "))
	}
	routes := make([]string, len(s.Routes))
	for i, r := range s.Routes {
		routes[i] = r.String()
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		s.ServerPublic, s.Endpoint, strings.Join(routes, ", "))
	return b.String()
}
