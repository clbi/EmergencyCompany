// Package windeploy installerar Windows på fysiska datorer via nätverksboot
// (se ADR 0008): TFTP med iPXE, HTTP med iPXE-skript, wimboot, Windows PE
// och svarsfiler, och en skrivskyddad SMB-utdelning med installationsfilerna.
// Tjänsten körs i Samba-avbilden, eftersom utdelningen kräver smbd.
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

// Config är tjänstens konfiguration. Lösenorden ligger i /etc/ec:
// share-password (SMB-kontot installera), admin-password och
// join-password (för Samba AD).
type Config struct {
	// IP är adressen för TFTP, HTTP och SMB.
	IP string `json:"ip"`
	// MediaDir är det uppackade Windows-mediet, standard /media.
	MediaDir string `json:"mediaDir,omitempty"`
	// IPXEDir har snponly.efi och undionly.kpxe, standard /ipxe.
	IPXEDir string `json:"ipxeDir,omitempty"`
	// Wimboot är wimboot, standard /wimboot.
	Wimboot string `json:"wimboot,omitempty"`
	// NamePrefix ger datornamnen, standard PC- (PC-0001, PC-0002 …).
	NamePrefix string `json:"namePrefix,omitempty"`
	// Unattend är svarsfilens inställningar. Datornamn och lösenord fylls
	// i av tjänsten.
	Unattend winunattend.Options `json:"unattend"`
}

func (c *Config) defaults() error {
	if net.ParseIP(c.IP) == nil {
		return errors.New("ip saknas")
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

// Machine är en dator som startat via nätverket.
type Machine struct {
	MAC   string    `json:"mac"`
	Name  string    `json:"name"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Machines ger datornamn per MAC-adress och minns dem.
type Machines struct {
	path   string
	prefix string
	mu     sync.Mutex
	byMAC  map[string]*Machine
}

// OpenMachines läser path.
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

// Name ger datorns namn och delar ut nästa lediga om datorn är ny.
func (m *Machines) Name(mac string) (string, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return "", fmt.Errorf("ogiltig MAC-adress %q", mac)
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

// List ger alla datorer.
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

// ShareUser är SMB-kontot som Windows PE ansluter med.
const ShareUser = "installera"

// NetBIOSName är SMB-serverns namn.
const NetBIOSName = "DEPLOY"

// Server är HTTP-delen.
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
echo EmergencyCompany: installerar Windows på ${net0/mac}
kernel {{.Base}}/wimboot gui
initrd -n winpeshl.ini {{.Base}}/winpe/winpeshl.ini winpeshl.ini
initrd -n installera.cmd {{.Base}}/winpe/installera.cmd installera.cmd
initrd -n autounattend.xml {{.Base}}/svar/${net0/mac} autounattend.xml
initrd {{.Base}}/media/boot/bcd BCD
initrd {{.Base}}/media/boot/boot.sdi boot.sdi
initrd {{.Base}}/media/sources/boot.wim boot.wim
boot
`))

// winpeshl.ini startar nätverket och installationsskriptet i stället för
// Setups vanliga fönster.
const winpeshl = "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\wpeinit.exe\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\installera.cmd\r\n"

var installTmpl = template.Must(template.New("cmd").Parse(`@echo off
echo EmergencyCompany: ansluter till installationsfilerna på {{.IP}}
:igen
net use Z: \\{{.IP}}\windows "{{.Password}}" /user:{{.NetBIOS}}\{{.User}}
if errorlevel 1 (
  ping -n 6 127.0.0.1 >nul
  goto igen
)
Z:\setup.exe /unattend:X:\Windows\System32\autounattend.xml
`))

var macPath = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)

// Handler är HTTP-API:t som iPXE och Windows PE hämtar från.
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
			http.Error(w, "ogiltig MAC-adress", http.StatusBadRequest)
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
	// Bara det Windows PE behöver; resten nås via SMB.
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

// mediaFile hittar en fil i mediet utan hänsyn till skiftläge (Windows-
// medier blandar Boot och boot), men bara under boot/ och sources/boot.wim.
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
