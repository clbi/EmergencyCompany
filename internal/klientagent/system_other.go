//go:build !windows

package klientagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sync"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Simulated är en låtsad Windows-dator för demo och tester på Linux:
// registret och installerade program sparas som JSON i agentens katalog.
type Simulated struct {
	Dir string
	mu  sync.Mutex
}

// NewSystem ger en simulerad dator utanför Windows.
func NewSystem(dir string) System { return &Simulated{Dir: dir} }

// DefaultDir är agentens katalog.
func DefaultDir() string { return "/var/lib/ec-klient" }

type simState struct {
	Registry  map[string]string `json:"registry"` // nyckel\namn -> värde
	Installed []string          `json:"installed"`
	Socd      *klientapi.Socd   `json:"socd,omitempty"`
}

func (s *Simulated) state() simState {
	st := simState{Registry: map[string]string{}}
	b, _ := os.ReadFile(filepath.Join(s.Dir, "simulerad.json"))
	_ = json.Unmarshal(b, &st)
	if st.Registry == nil {
		st.Registry = map[string]string{}
	}
	return st
}

func (s *Simulated) save(st simState) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(s.Dir, "simulerad.json"), b, 0o600)
}

// Report implementerar System.
func (s *Simulated) Report() klientapi.Report {
	h, _ := os.Hostname()
	return klientapi.Report{Hostname: h, OS: "Simulerad Windows (" + goruntime.GOOS + ")", OSVersion: "0"}
}

// SetRegistry implementerar System.
func (s *Simulated) SetRegistry(v klientapi.RegistryValue) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.Registry[v.Key+`\`+v.Name] = v.Value
	return s.save(st)
}

// KeyExists implementerar System.
func (s *Simulated) KeyExists(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.state().Installed {
		if k == key {
			return true
		}
	}
	return false
}

// Install implementerar System. Paketets första argument används som
// nyckeln som "installeras".
func (s *Simulated) Install(_ context.Context, _ string, args []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	if len(args) > 0 {
		st.Installed = append(st.Installed, args[0])
	}
	return s.save(st)
}

// SocdInstalled implementerar System.
func (s *Simulated) SocdInstalled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state().Socd != nil
}

// InstallSocd implementerar System.
func (s *Simulated) InstallSocd(_ context.Context, _, dir string, sd klientapi.Socd) error {
	for _, f := range []string{"ca.crt", "client.crt", "client.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.Socd = &sd
	return s.save(st)
}
