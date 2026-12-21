package clientmgmt

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Store is the clients and the policy, saved as JSON in the data directory.
type Store struct {
	path string

	mu      sync.Mutex
	clients map[string]*clientapi.Client
	policy  clientapi.Policy
	env     clientapi.Environment
	// secrets are the secrets the computers have handed over (ADR 0016), per computer.
	// They are outside Client so that the list of computers does not show them.
	secrets map[string][]clientapi.Escrow
}

type stored struct {
	Clients []*clientapi.Client `json:"clients"`
	Policy  *clientapi.Policy   `json:"policy,omitempty"`
	// Environment is Wi-Fi, shares and services for Mac and Linux.
	Environment clientapi.Environment `json:"environment"`
	// Secrets are administrator passwords and BitLocker keys per computer.
	Secrets map[string][]clientapi.Escrow `json:"secrets,omitempty"`
}

// OpenStore reads path, or starts with initial as the policy.
func OpenStore(path string, initial clientapi.Policy) (*Store, error) {
	s := &Store{path: path, clients: map[string]*clientapi.Client{}, policy: initial, secrets: map[string][]clientapi.Escrow{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var st stored
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	for _, c := range st.Clients {
		s.clients[c.ID] = c
	}
	if st.Policy != nil {
		s.policy = *st.Policy
	}
	s.env = st.Environment
	if st.Secrets != nil {
		s.secrets = st.Secrets
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	st := stored{Policy: &s.policy, Environment: s.env, Secrets: s.secrets}
	for _, c := range s.clients {
		st.Clients = append(st.Clients, c)
	}
	sort.Slice(st.Clients, func(i, j int) bool { return st.Clients[i].Hostname < st.Clients[j].Hostname })
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Add registers a new computer and gives its id.
func (s *Store) Add(hostname string) (string, error) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[id] = &clientapi.Client{ID: id, Hostname: hostname, Enrolled: time.Now().UTC()}
	return id, s.saveLocked()
}

// Get gives a computer.
func (s *Store) Get(id string) (clientapi.Client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return clientapi.Client{}, false
	}
	return *c, true
}

// Checkin saves a report.
func (s *Store) Checkin(id string, r clientapi.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return errors.New("unknown computer")
	}
	c.LastSeen = time.Now().UTC()
	c.Report = &r
	if r.Hostname != "" {
		c.Hostname = r.Hostname
	}
	return s.saveLocked()
}

// Escrow saves a secret from a computer. A secret of the same kind and
// with the same name is replaced; the previous one is kept as previous, so that it
// remains if the computer did not manage to switch to the new one.
func (s *Store) Escrow(id string, e clientapi.Escrow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[id]; !ok {
		return errors.New("unknown computer")
	}
	e.Updated = time.Now().UTC()
	var keep []clientapi.Escrow
	for _, old := range s.secrets[id] {
		switch {
		case old.Kind == e.Kind && old.Name == e.Name:
			old.Name = e.Name + " (previous)"
			keep = append(keep, old)
		case old.Kind == e.Kind && (old.Name == e.Name+" (previous)" || old.Name == e.Name+" (föregående)"):
			// the oldest is removed (" (föregående)" from older versions)
		default:
			keep = append(keep, old)
		}
	}
	s.secrets[id] = append([]clientapi.Escrow{e}, keep...)
	return s.saveLocked()
}

// Secrets gives the secrets for a computer, newest first.
func (s *Store) Secrets(id string) ([]clientapi.Escrow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[id]; !ok {
		return nil, false
	}
	return append([]clientapi.Escrow{}, s.secrets[id]...), true
}

// Revoke blocks a computer.
func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return errors.New("unknown computer")
	}
	c.Revoked = true
	return s.saveLocked()
}

// Clients gives all computers, sorted by name.
func (s *Store) Clients() []clientapi.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]clientapi.Client, 0, len(s.clients))
	for _, c := range s.clients {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// Policy gives the policy.
func (s *Store) Policy() clientapi.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// SetPolicy replaces the policy.
func (s *Store) SetPolicy(p clientapi.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = p
	return s.saveLocked()
}

// Environment gives what the conductor has said about the network.
func (s *Store) Environment() clientapi.Environment {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.env
}

// SetEnvironment replaces it.
func (s *Store) SetEnvironment(e clientapi.Environment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.env = e
	return s.saveLocked()
}

// SetVPN saves the computer's VPN setting.
func (s *Store) SetVPN(id string, v *clientapi.ClientVPN) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return errors.New("unknown computer")
	}
	c.VPN = v
	return s.saveLocked()
}
