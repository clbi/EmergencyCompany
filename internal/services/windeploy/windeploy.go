// Package windeploy installs Windows on physical computers via network boot
// (see ADR 0008): TFTP with iPXE, HTTP with iPXE scripts, wimboot, Windows PE
// and answer files, and a read-only SMB share with the installation files.
// The service runs in the Samba image, because the share needs smbd.
package windeploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/clbi/emergencycompany/internal/winunattend"
)

// Config is the service's configuration. The passwords are in /etc/ec:
// share-password (the SMB account installera), admin-password and
// join-password (for Samba AD).
type Config struct {
	// IP is the address for TFTP, HTTP and SMB.
	IP string `json:"ip"`
	// MediaDir is the unpacked Windows media, by default /media.
	MediaDir string `json:"mediaDir,omitempty"`
	// IPXEDir has snponly.efi and undionly.kpxe, by default /ipxe.
	IPXEDir string `json:"ipxeDir,omitempty"`
	// Wimboot is wimboot, by default /wimboot.
	Wimboot string `json:"wimboot,omitempty"`
	// NamePrefix gives the computer names, by default PC- (PC-0001, PC-0002 …).
	NamePrefix string `json:"namePrefix,omitempty"`
	// Unattend is the answer file's settings. Computer name and passwords are
	// filled in by the service.
	Unattend winunattend.Options `json:"unattend"`
}

func (c *Config) defaults() error {
	if net.ParseIP(c.IP) == nil {
		return errors.New("ip missing")
	}
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	def(&c.MediaDir, "/media")
	def(&c.IPXEDir, "/ipxe")
	def(&c.Wimboot, "/wimboot")
	def(&c.NamePrefix, "PC-")
	return nil
}

// Machine is a computer that booted via the network.
type Machine struct {
	MAC   string    `json:"mac"`
	Name  string    `json:"name"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Machines gives computer names per MAC address and remembers them.
type Machines struct {
	path   string
	prefix string
	mu     sync.Mutex
	byMAC  map[string]*Machine
}

// OpenMachines reads path.
func OpenMachines(path, prefix string) (*Machines, error) {
	m := &Machines{path: path, prefix: prefix, byMAC: map[string]*Machine{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Machine
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, x := range list {
		m.byMAC[x.MAC] = x
	}
	return m, nil
}

// Name returns the computer's name and hands out the next free one if the computer is new.
func (m *Machines) Name(mac string) (string, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return "", fmt.Errorf("invalid MAC address %q", mac)
	}
	key := hw.String()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if x, ok := m.byMAC[key]; ok {
		x.Last = now
		return x.Name, m.saveLocked()
	}
	used := map[string]bool{}
	for _, x := range m.byMAC {
		used[x.Name] = true
	}
	n := 1
	for used[fmt.Sprintf("%s%04d", m.prefix, n)] {
		n++
	}
	x := &Machine{MAC: key, Name: fmt.Sprintf("%s%04d", m.prefix, n), First: now, Last: now}
	m.byMAC[key] = x
	return x.Name, m.saveLocked()
}

// List returns all computers.
func (m *Machines) List() []Machine {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Machine, 0, len(m.byMAC))
	for _, x := range m.byMAC {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (m *Machines) saveLocked() error {
	list := make([]*Machine, 0, len(m.byMAC))
	for _, x := range m.byMAC {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// ShareUser is the SMB account Windows PE connects with.
const ShareUser = "installera"

// NetBIOSName is the SMB server's name.
const NetBIOSName = "DEPLOY"

// Server is the HTTP part.
type Server struct {
	Cfg           Config
	Machines      *Machines
	SharePassword string
	Log           *slog.Logger
}

func (s *Server) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

func (s *Server) base() string { return "http://" + s.Cfg.IP }

var ipxeTmpl = template.Must(template.New("ipxe").Parse(`#!ipxe
echo EmergencyCompany: installing Windows on ${net0/mac}
kernel {{.Base}}/wimboot gui
initrd -n winpeshl.ini {{.Base}}/winpe/winpeshl.ini winpeshl.ini
initrd -n installera.cmd {{.Base}}/winpe/installera.cmd installera.cmd
initrd -n autounattend.xml {{.Base}}/svar/${net0/mac} autounattend.xml
initrd {{.Base}}/media/boot/bcd BCD
initrd {{.Base}}/media/boot/boot.sdi boot.sdi
initrd {{.Base}}/media/sources/boot.wim boot.wim
boot
`))

// winpeshl.ini starts the network and the installation script instead of
// Setup's usual window.
const winpeshl = "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\wpeinit.exe\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\installera.cmd\r\n"

var installTmpl = template.Must(template.New("cmd").Parse(`@echo off
echo EmergencyCompany: connecting to the installation files on {{.IP}}
:igen
net use Z: \\{{.IP}}\windows "{{.Password}}" /user:{{.NetBIOS}}\{{.User}}
if errorlevel 1 (
  ping -n 6 127.0.0.1 >nul
  goto igen
)
Z:\setup.exe /unattend:X:\Windows\System32\autounattend.xml
`))

var macPath = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)

// Handler is the HTTP API that iPXE and Windows PE fetch from.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /boot.ipxe", func(w http.ResponseWriter, r *http.Request) {
		s.log().Info("computer booting via the network", "from", r.RemoteAddr)
		w.Header().Set("Content-Type", "text/plain")
		_ = ipxeTmpl.Execute(w, map[string]string{"Base": s.base()})
	})
	mux.HandleFunc("GET /wimboot", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, s.Cfg.Wimboot)
	})
	mux.HandleFunc("GET /winpe/winpeshl.ini", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, winpeshl)
	})
	mux.HandleFunc("GET /winpe/installera.cmd", func(w http.ResponseWriter, _ *http.Request) {
		var b strings.Builder
		_ = installTmpl.Execute(&b, map[string]string{"IP": s.Cfg.IP, "Password": s.SharePassword, "NetBIOS": NetBIOSName, "User": ShareUser})
		_, _ = io.WriteString(w, strings.ReplaceAll(b.String(), "\n", "\r\n"))
	})
	mux.HandleFunc("GET /svar/{mac}", func(w http.ResponseWriter, r *http.Request) {
		mac := r.PathValue("mac")
		if !macPath.MatchString(mac) {
			http.Error(w, "invalid MAC address", http.StatusBadRequest)
			return
		}
		name, err := s.Machines.Name(mac)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		o := s.Cfg.Unattend
		o.ComputerName = name
		b, err := winunattend.Generate(o)
		if err != nil {
			s.log().Error("the answer file could not be created", "error", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.log().Info("answer file handed out", "mac", mac, "name", name, "from", r.RemoteAddr)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write(b)
	})
	// Only what Windows PE needs; the rest is reached via SMB.
	mux.HandleFunc("GET /media/{p...}", func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.PathValue("p"))
		f := s.mediaFile(p)
		if f == "" {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, f)
	})
	mux.HandleFunc("GET /datorer", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Machines.List())
	})
	return mux
}

// mediaFile finds a file in the media regardless of case (Windows
// media mix Boot and boot), but only under boot/ and sources/boot.wim.
func (s *Server) mediaFile(p string) string {
	lp := strings.ToLower(p)
	if !strings.HasPrefix(lp, "/boot/") && lp != "/sources/boot.wim" {
		return ""
	}
	dir := s.Cfg.MediaDir
	for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return ""
		}
		found := ""
		for _, e := range entries {
			if strings.EqualFold(e.Name(), part) {
				found = e.Name()
				break
			}
		}
		if found == "" {
			return ""
		}
		dir = filepath.Join(dir, found)
	}
	return dir
}
