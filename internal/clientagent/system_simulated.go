package clientagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"sync"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Simulated is a pretend computer for demos and tests: the registry, installed
// programs and the settings for Mac and Linux are saved as JSON in the agent's
// directory.
type Simulated struct {
	Dir string
	// Platform is the platform the computer pretends to be; empty means Windows.
	Platform string
	mu       sync.Mutex
}

type simState struct {
	Registry  map[string]string `json:"registry"` // key\name -> value
	Installed []string          `json:"installed"`
	Socd      *clientapi.Socd   `json:"socd,omitempty"`
	// Configured is the latest instructions for Mac and Linux.
	Configured *clientapi.Instructions `json:"configured,omitempty"`
	// Hardened is the hardening script that would most recently have run.
	Hardened string `json:"hardened,omitempty"`
	// LocalAdmin is name:password for the administrator account.
	LocalAdmin      string `json:"localAdmin,omitempty"`
	BuiltinDisabled bool   `json:"builtinDisabled,omitempty"`
	// Apps are the programs winget would have installed.
	Apps []string `json:"apps,omitempty"`
	// Shortcuts are the icons for web services on a simulated Windows.
	Shortcuts []clientapi.Link `json:"shortcuts,omitempty"`
	// Tunnel is the VPN tunnel if it would have been up (ADR 0018).
	Tunnel *clientapi.VPN `json:"tunnel,omitempty"`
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
func (s *Simulated) Report() clientapi.Report {
	h, _ := os.Hostname()
	p := s.Platform
	if p == "" {
		p = clientapi.Windows
	}
	return clientapi.Report{Hostname: h, Platform: p, Arch: goruntime.GOARCH, OS: "Simulerad " + p + " (" + goruntime.GOOS + ")", OSVersion: "0"}
}

// Configure implements Configurer.
func (s *Simulated) Configure(_ context.Context, in clientapi.Instructions) []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	if s.Platform == "" || s.Platform == clientapi.Windows {
		if slices.Equal(st.Shortcuts, in.Shortcuts) {
			return nil
		}
		st.Shortcuts = in.Shortcuts
	} else {
		in.Registry, in.Packages, in.Socd = nil, nil, nil
		st.Configured = &in
	}
	if err := s.save(st); err != nil {
		return []error{err}
	}
	return nil
}

// SetRegistry implementerar System.
func (s *Simulated) SetRegistry(v clientapi.RegistryValue) error {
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

// Install implements System. The package's first argument is used as
// the key that is "installed".
func (s *Simulated) Install(_ context.Context, _ string, args []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	if len(args) > 0 {
		st.Installed = append(st.Installed, args[0])
	}
	return s.save(st)
}

// Remove implements Remover: the name for the platform is taken off the list of
// what is "installed".
func (s *Simulated) Remove(_ context.Context, r clientapi.Removal) (bool, error) {
	name := r.MSI
	switch s.Platform {
	case clientapi.Darwin:
		name = r.MacApp
	case clientapi.Linux:
		name = r.LinuxPackage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	n := len(st.Installed)
	st.Installed = slices.DeleteFunc(st.Installed, func(k string) bool { return k == name })
	if len(st.Installed) == n {
		return false, nil
	}
	return true, s.save(st)
}

// SocdInstalled implementerar System.
func (s *Simulated) SocdInstalled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state().Socd != nil
}

// InstallSocd implementerar System.
func (s *Simulated) InstallSocd(_ context.Context, _, dir string, sd clientapi.Socd) error {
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

// SimulatedTunnel is the VPN tunnel on a simulated computer. It saves
// the setting in simulerad.json when it is up.
type SimulatedTunnel struct{ Sim *Simulated }

// Interface implementerar Tunnel.
func (t SimulatedTunnel) Interface() string { return TunnelName }

// Up implementerar Tunnel.
func (t SimulatedTunnel) Up(_ context.Context, _ wgtypes.Key, v clientapi.VPN) error {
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
