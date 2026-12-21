package klientagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sync"

	"github.com/clbi/emergencycompany/internal/klientapi"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Simulated är en låtsad dator för demo och tester: registret, installerade
// program och inställningarna för Mac och Linux sparas som JSON i agentens
// katalog.
type Simulated struct {
	Dir string
	// Platform är den plattform datorn låtsas vara; tom betyder Windows.
	Platform string
	mu       sync.Mutex
}

type simState struct {
	Registry  map[string]string `json:"registry"` // nyckel\namn -> värde
	Installed []string          `json:"installed"`
	Socd      *klientapi.Socd   `json:"socd,omitempty"`
	// Configured är de senaste instruktionerna för Mac och Linux.
	Configured *klientapi.Instructions `json:"configured,omitempty"`
	// Hardened är det härdningsskript som senast skulle ha körts.
	Hardened string `json:"hardened,omitempty"`
	// LocalAdmin är namn:lösenord för administratörskontot.
	LocalAdmin      string `json:"localAdmin,omitempty"`
	BuiltinDisabled bool   `json:"builtinDisabled,omitempty"`
	// Tunnel är VPN-tunneln om den skulle ha varit uppe (ADR 0018).
	Tunnel *klientapi.VPN `json:"tunnel,omitempty"`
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
	p := s.Platform
	if p == "" {
		p = klientapi.Windows
	}
	return klientapi.Report{Hostname: h, Platform: p, Arch: goruntime.GOARCH, OS: "Simulerad " + p + " (" + goruntime.GOOS + ")", OSVersion: "0"}
}

// Configure implementerar Configurer för en simulerad Mac eller Linux.
func (s *Simulated) Configure(_ context.Context, in klientapi.Instructions) []error {
	if s.Platform == "" || s.Platform == klientapi.Windows {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	in.Registry, in.Packages, in.Socd = nil, nil, nil
	st.Configured = &in
	if err := s.save(st); err != nil {
		return []error{err}
	}
	return nil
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

// SimulatedTunnel är VPN-tunneln på en simulerad dator. Den sparar
// inställningen i simulerad.json när den är uppe.
type SimulatedTunnel struct{ Sim *Simulated }

// Interface implementerar Tunnel.
func (t SimulatedTunnel) Interface() string { return TunnelName }

// Up implementerar Tunnel.
func (t SimulatedTunnel) Up(_ context.Context, _ wgtypes.Key, v klientapi.VPN) error {
	t.Sim.mu.Lock()
	defer t.Sim.mu.Unlock()
	st := t.Sim.state()
	st.Tunnel = &v
	return t.Sim.save(st)
}

// Down implementerar Tunnel.
func (t SimulatedTunnel) Down(context.Context) error {
	t.Sim.mu.Lock()
	defer t.Sim.mu.Unlock()
	st := t.Sim.state()
	st.Tunnel = nil
	return t.Sim.save(st)
}
