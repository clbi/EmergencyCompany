package klient

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Store är klienterna och policyn, sparade som JSON i datakatalogen.
type Store struct {
	path string

	mu      sync.Mutex
	clients map[string]*klientapi.Client
	policy  klientapi.Policy
	env     klientapi.Environment
	// secrets är hemligheterna som datorerna lämnat (ADR 0016), per dator.
	// De ligger utanför Client så att listan över datorer inte visar dem.
	secrets map[string][]klientapi.Escrow
}

type stored struct {
	Clients []*klientapi.Client `json:"clients"`
	Policy  *klientapi.Policy   `json:"policy,omitempty"`
	// Environment är Wi-Fi, utdelningar och tjänster för Mac och Linux.
	Environment klientapi.Environment `json:"environment"`
	// Secrets är administratörslösenord och BitLocker-nycklar per dator.
	Secrets map[string][]klientapi.Escrow `json:"secrets,omitempty"`
}

// OpenStore läser path, eller börjar med initial som policy.
func OpenStore(path string, initial klientapi.Policy) (*Store, error) {
	s := &Store{path: path, clients: map[string]*klientapi.Client{}, policy: initial, secrets: map[string][]klientapi.Escrow{}}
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

// Add registrerar en ny dator och ger dess id.
func (s *Store) Add(hostname string) (string, error) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[id] = &klientapi.Client{ID: id, Hostname: hostname, Enrolled: time.Now().UTC()}
	return id, s.saveLocked()
}

// Get ger en dator.
func (s *Store) Get(id string) (klientapi.Client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return klientapi.Client{}, false
	}
	return *c, true
}

// Checkin sparar en rapport.
func (s *Store) Checkin(id string, r klientapi.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return errors.New("okänd dator")
	}
	c.LastSeen = time.Now().UTC()
	c.Report = &r
	if r.Hostname != "" {
		c.Hostname = r.Hostname
	}
	return s.saveLocked()
}

// Escrow sparar en hemlighet från en dator. En hemlighet av samma typ och
// med samma namn ersätts; den förra behålls som föregående, så att den finns
// kvar om datorn inte hann byta till den nya.
func (s *Store) Escrow(id string, e klientapi.Escrow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[id]; !ok {
		return errors.New("okänd dator")
	}
	e.Updated = time.Now().UTC()
	var keep []klientapi.Escrow
	for _, old := range s.secrets[id] {
		switch {
		case old.Kind == e.Kind && old.Name == e.Name:
			old.Name = e.Name + " (föregående)"
			keep = append(keep, old)
		case old.Kind == e.Kind && old.Name == e.Name+" (föregående)":
			// den äldsta tas bort
		default:
			keep = append(keep, old)
		}
	}
	s.secrets[id] = append([]klientapi.Escrow{e}, keep...)
	return s.saveLocked()
}

// Secrets ger hemligheterna för en dator, nyaste först.
func (s *Store) Secrets(id string) ([]klientapi.Escrow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[id]; !ok {
		return nil, false
	}
	return append([]klientapi.Escrow{}, s.secrets[id]...), true
}

// Revoke spärrar en dator.
func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return errors.New("okänd dator")
	}
	c.Revoked = true
	return s.saveLocked()
}

// Clients ger alla datorer, sorterade på namn.
func (s *Store) Clients() []klientapi.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]klientapi.Client, 0, len(s.clients))
	for _, c := range s.clients {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// Policy ger policyn.
func (s *Store) Policy() klientapi.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// SetPolicy ersätter policyn.
func (s *Store) SetPolicy(p klientapi.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = p
	return s.saveLocked()
}

// Environment ger det dirigenten berättat om nätet.
func (s *Store) Environment() klientapi.Environment {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.env
}

// SetEnvironment ersätter det.
func (s *Store) SetEnvironment(e klientapi.Environment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.env = e
	return s.saveLocked()
}

// SetVPN sparar datorns VPN-inställning.
func (s *Store) SetVPN(id string, v *klientapi.ClientVPN) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return errors.New("okänd dator")
	}
	c.VPN = v
	return s.saveLocked()
}
