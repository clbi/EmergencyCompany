// Package hosts håller reda på dirigentens parade värdar och ger klienter till
// dem.
package hosts

import (
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

// Host är en parad värd.
type Host struct {
	Name        string    `json:"name"`
	APIAddr     string    `json:"apiAddr"` // host:port
	Fingerprint string    `json:"fingerprint"`
	Paired      time.Time `json:"paired"`
}

// Registry är dirigentens lista över parade värdar, sparad i en fil.
type Registry struct {
	path string
	ca   *pki.CA
	cert tls.Certificate

	mu    sync.Mutex
	hosts map[string]Host
}

// Open läser registret från dir och skapar vid behov dirigentens CA och
// klientcertifikat där.
func Open(dir string) (*Registry, error) {
	ca, err := pki.LoadOrCreateCA(filepath.Join(dir, "pki"), "EmergencyCompany dirigent")
	if err != nil {
		return nil, err
	}
	cert, err := clientCert(filepath.Join(dir, "pki"), ca)
	if err != nil {
		return nil, err
	}
	r := &Registry{path: filepath.Join(dir, "hosts.json"), ca: ca, cert: cert, hosts: map[string]Host{}}
	b, err := os.ReadFile(r.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		var list []Host
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, err
		}
		for _, h := range list {
			r.hosts[h.Name] = h
		}
	}
	return r, nil
}

func clientCert(dir string, ca *pki.CA) (tls.Certificate, error) {
	crt, key := filepath.Join(dir, "dirigent.crt"), filepath.Join(dir, "dirigent.key")
	if c, err := tls.LoadX509KeyPair(crt, key); err == nil {
		return c, nil
	}
	c, err := ca.IssueKeyPair("dirigent", pki.Client, nil, 10*365*24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := pki.SaveKeyPair(dir, "dirigent", c.Leaf, c.PrivateKey.(*ecdsa.PrivateKey)); err != nil {
		return tls.Certificate{}, err
	}
	return c, nil
}

// CA returnerar dirigentens CA.
func (r *Registry) CA() *pki.CA { return r.ca }

// Add sparar en nyparad värd. En värd som paras om behåller sin plats i
// ordningen.
func (r *Registry) Add(name, host string, port int, fingerprint string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	paired := time.Now()
	if old, ok := r.hosts[name]; ok && !old.Paired.IsZero() {
		paired = old.Paired
	}
	r.hosts[name] = Host{Name: name, APIAddr: net.JoinHostPort(host, strconv.Itoa(port)), Fingerprint: fingerprint, Paired: paired}
	return r.saveLocked()
}

// List returnerar alla parade värdar i den ordning de parades. Den första
// är routervärden, där planens tjänster kör.
func (r *Registry) List() []Host {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Host, 0, len(r.hosts))
	for _, h := range r.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Paired.Equal(out[j].Paired) {
			return out[i].Paired.Before(out[j].Paired)
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Primary är den först parade värden, som är router och kör planens
// tjänster. ok är falskt om ingen värd är parad.
func (r *Registry) Primary() (Host, bool) {
	l := r.List()
	if len(l) == 0 {
		return Host{}, false
	}
	return l[0], true
}

// Get ger en parad värd.
func (r *Registry) Get(name string) (Host, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.hosts[name]
	return h, ok
}

// Client ger en API-klient till en parad värd.
func (r *Registry) Client(name string) (*agentapi.Client, error) {
	r.mu.Lock()
	h, ok := r.hosts[name]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("the host %q is not paired", name)
	}
	return agentapi.NewClient("https://"+h.APIAddr, r.ClientTLS()), nil
}

// ClientTLS är TLS-konfigurationen dirigenten använder mot tjänster vars
// certifikat dess CA har utfärdat: CA:n som rot och dirigentens klientcertifikat.
func (r *Registry) ClientTLS() *tls.Config {
	return &tls.Config{
		RootCAs:      r.ca.Pool(),
		Certificates: []tls.Certificate{r.cert},
		MinVersion:   tls.VersionTLS13,
	}
}

func (r *Registry) saveLocked() error {
	list := make([]Host, 0, len(r.hosts))
	for _, h := range r.hosts {
		list = append(list, h)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}
