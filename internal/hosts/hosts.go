// Package hosts keeps track of the conductor's paired hosts and gives clients to
// them.
package hosts

import (
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

// Host is a paired host.
type Host struct {
	Name        string    `json:"name"`
	APIAddr     string    `json:"apiAddr"` // host:port
	Fingerprint string    `json:"fingerprint"`
	Paired      time.Time `json:"paired"`
}

// Registry is the conductor's list of paired hosts, saved in a file.
type Registry struct {
	path string
	ca   *pki.CA
	cert tls.Certificate

	mu    sync.Mutex
	hosts map[string]Host
	// inProcess are hosts whose host agent runs in this process (tests).
	inProcess map[string]http.Handler
}

// Open reads the registry from dir and creates the conductor's CA and
// client certificate there if needed.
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
	c, err := ca.IssueKeyPair(pki.ConductorName, pki.Client, nil, 10*365*24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := pki.SaveKeyPair(dir, "dirigent", c.Leaf, c.PrivateKey.(*ecdsa.PrivateKey)); err != nil {
		return tls.Certificate{}, err
	}
	return c, nil
}

// CA returns the conductor's CA.
func (r *Registry) CA() *pki.CA { return r.ca }

// Add saves a newly paired host. A host that is paired again keeps its place in
// the order.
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

// SetAddr saves a paired host's new address, when its network settings have changed.
func (r *Registry) SetAddr(name, host string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.hosts[name]
	if !ok {
		return fmt.Errorf("the host %q is not paired", name)
	}
	_, port, err := net.SplitHostPort(h.APIAddr)
	if err != nil {
		return err
	}
	h.APIAddr = net.JoinHostPort(host, port)
	r.hosts[name] = h
	return r.saveLocked()
}

// AddInProcess pairs a host whose host agent handler runs in this process.
// Its client calls the handler directly, without a network or TLS. Tests use
// it to put a host agent with a fake runtime behind the registry.
func (r *Registry) AddInProcess(name string, h http.Handler) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inProcess == nil {
		r.inProcess = map[string]http.Handler{}
	}
	r.inProcess[name] = h
	paired := time.Now()
	if old, ok := r.hosts[name]; ok && !old.Paired.IsZero() {
		paired = old.Paired
	}
	r.hosts[name] = Host{Name: name, APIAddr: "127.0.0.1:7443", Fingerprint: "in-process-" + name, Paired: paired}
	return r.saveLocked()
}

// List returns all paired hosts in the order they were paired. The first
// is the router host, where the plan's services run.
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

// Primary is the first paired host, which is the router and runs the plan's
// services. ok is false if no host is paired.
func (r *Registry) Primary() (Host, bool) {
	l := r.List()
	if len(l) == 0 {
		return Host{}, false
	}
	return l[0], true
}

// Get returns a paired host.
func (r *Registry) Get(name string) (Host, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.hosts[name]
	return h, ok
}

// Client returns an API client for a paired host.
func (r *Registry) Client(name string) (*agentapi.Client, error) { return r.ClientAt(name, "") }

// ClientAt is Client at another address than the saved one, for a host whose
// network settings are changing. Empty means the saved one.
//
// The host's certificate is checked against the host's name and not its
// address, since the address can change after the pairing (ADR 0036). Only the
// conductor's own CA, which issued it to that name, is trusted.
func (r *Registry) ClientAt(name, host string) (*agentapi.Client, error) {
	r.mu.Lock()
	h, ok := r.hosts[name]
	local := r.inProcess[name]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("the host %q is not paired", name)
	}
	if local != nil {
		return agentapi.NewInProcessClient(local), nil
	}
	addr := h.APIAddr
	if host != "" {
		_, port, err := net.SplitHostPort(h.APIAddr)
		if err != nil {
			return nil, err
		}
		addr = net.JoinHostPort(host, port)
	}
	conf := r.ClientTLS()
	conf.ServerName = name
	return agentapi.NewClient("https://"+addr, conf), nil
}

// ClientTLS is the TLS configuration the conductor uses towards services whose
// certificate its CA issued: the CA as root and the conductor's client certificate.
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
