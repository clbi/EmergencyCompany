// Package vpn är företagets VPN med WireGuard. Tjänsten körs på routern,
// sätter upp gränssnittet (med kärnans WireGuard eller wireguard-go) och har
// en sida där användarna, inloggade via identitetstjänsten, lägger till sina
// datorer och telefoner och får en konfiguration med QR-kod.
package vpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/svc"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Config är tjänstens config.json.
type Config struct {
	// Interface är gränssnittets namn, standard "wg0".
	Interface string `json:"interface,omitempty"`
	// ListenPort är UDP-porten, standard 51820. Brandväggen måste öppna den.
	ListenPort int `json:"listenPort,omitempty"`
	// Address är serverns adress och nätet i tunneln, t.ex. 10.99.0.1/24.
	Address string `json:"address"`
	// Endpoint är adressen klienterna ansluter till utifrån, t.ex.
	// vpn.exempel.se:51820.
	Endpoint string `json:"endpoint"`
	// DNS är namnservrar för klienterna (routerns LAN-adress).
	DNS []string `json:"dns,omitempty"`
	// Routes är näten klienterna når genom tunneln, t.ex. 10.20.0.0/24.
	Routes []string `json:"routes"`
	// Web är adressen för sidan, standard ":9443".
	Web string `json:"web,omitempty"`
	// OIDC är inloggningen till sidan.
	OIDC *oidcclient.Config `json:"oidc,omitempty"`
	// Groups begränsar, om angivet, vilka som får använda VPN:et.
	Groups []string `json:"groups,omitempty"`
	// MaxDevices är högsta antal enheter per användare, standard 5.
	MaxDevices int `json:"maxDevices,omitempty"`
	// Userspace tvingar wireguard-go även om kärnan har WireGuard.
	Userspace bool `json:"userspace,omitempty"`
	// Computers är adressen för API:t där klienthanteringen lägger till
	// företagets datorer (ADR 0018), till exempel 10.20.0.13:7444. Det kräver
	// ett klientcertifikat från dirigentens CA (admin-ca.crt). Tomt betyder
	// inget API.
	Computers string `json:"computers,omitempty"`
}

func (c *Config) defaults() {
	if c.Interface == "" {
		c.Interface = "wg0"
	}
	if c.ListenPort == 0 {
		c.ListenPort = 51820
	}
	if c.Web == "" {
		c.Web = ":9443"
	}
	if c.MaxDevices == 0 {
		c.MaxDevices = 5
	}
}

// Settings tolkar konfigurationen.
func (c Config) Settings() (netip.Prefix, ClientSettings, error) {
	addr, err := netip.ParsePrefix(c.Address)
	if err != nil || !addr.Addr().Is4() || addr.Bits() > 30 {
		return addr, ClientSettings{}, fmt.Errorf("ogiltig address %q, ange t.ex. 10.99.0.1/24", c.Address)
	}
	if c.Endpoint == "" || !strings.Contains(c.Endpoint, ":") {
		return addr, ClientSettings{}, fmt.Errorf("endpoint måste vara värd:port, fick %q", c.Endpoint)
	}
	s := ClientSettings{Endpoint: c.Endpoint, DNS: c.DNS, Routes: []netip.Prefix{addr.Masked()}}
	for _, r := range c.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return addr, s, fmt.Errorf("ogiltig route %q", r)
		}
		s.Routes = append(s.Routes, p.Masked())
		s.LAN = append(s.LAN, p.Masked())
	}
	return addr, s, nil
}

// LoadOrCreateKey läser serverns privata nyckel, eller skapar en.
func LoadOrCreateKey(path string) (wgtypes.Key, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return wgtypes.ParseKey(strings.TrimSpace(string(b)))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return wgtypes.Key{}, err
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return k, err
	}
	return k, os.WriteFile(path, []byte(k.String()+"\n"), 0o600)
}

// Tunnel är gränssnittet med enheterna från lagret.
type Tunnel struct {
	Store *Store
	Key   wgtypes.Key
	dev   Device
	port  int
	mu    sync.Mutex
}

// OpenTunnel skapar gränssnittet och lägger in alla enheter.
func OpenTunnel(cfg Config, dataDir string, log *slog.Logger) (*Tunnel, ClientSettings, error) {
	cfg.defaults()
	addr, settings, err := cfg.Settings()
	if err != nil {
		return nil, settings, err
	}
	key, err := LoadOrCreateKey(filepath.Join(dataDir, "server.key"))
	if err != nil {
		return nil, settings, err
	}
	settings.ServerPublic = key.PublicKey()
	store, err := OpenStore(filepath.Join(dataDir, "enheter.json"), addr)
	if err != nil {
		return nil, settings, err
	}
	dev, err := OpenDevice(cfg.Interface, cfg.Userspace, log)
	if err != nil {
		return nil, settings, err
	}
	t := &Tunnel{Store: store, Key: key, dev: dev, port: cfg.ListenPort}
	if err := t.Apply(); err != nil {
		_ = dev.Close()
		return nil, settings, err
	}
	if err := SetAddress(cfg.Interface, addr); err != nil {
		_ = dev.Close()
		return nil, settings, err
	}
	log.Info("VPN-gränssnittet är uppe", "gränssnitt", cfg.Interface, "typ", dev.Kind(), "adress", addr.String(),
		"port", cfg.ListenPort, "enheter", len(store.List("")), "publik_nyckel", key.PublicKey().String())
	return t, settings, nil
}

// Apply lägger in lagrets enheter i gränssnittet.
func (t *Tunnel) Apply() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dev.Configure(t.Key, t.port, t.Store.PeerConfigs())
}

// Close tar bort gränssnittet.
func (t *Tunnel) Close() error { return t.dev.Close() }

// Service är VPN-tjänsten. Den behöver värdens nätverk och NET_ADMIN, och
// läser config.json, tls.crt och tls.key (sidans certifikat) och ca.crt
// (företagets CA, för identitetstjänsten) från konfigurationskatalogen.
var Service = svc.Service{
	Name:        "vpn",
	Description: "VPN med WireGuard och en sida där användarna lägger till enheter",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		cfg.defaults()
		tun, settings, err := OpenTunnel(cfg, env.DataDir, env.Log)
		if err != nil {
			return err
		}
		defer func() { _ = tun.Close() }()

		var oc *oidcclient.Client
		if cfg.OIDC != nil {
			hc := &http.Client{Timeout: 15 * time.Second}
			if b, err := env.File("ca.crt"); err == nil {
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(b) {
					return errors.New("ca.crt innehåller inget certifikat")
				}
				hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
			}
			oc = oidcclient.New(*cfg.OIDC, hc)
		}
		h, _ := Handler(tun.Store, settings, tun.Apply, cfg.MaxDevices, oc, cfg.Groups, env.Log)
		cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
		if err != nil {
			return err
		}
		hs := &http.Server{Addr: cfg.Web, Handler: h, ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
		servers := []*http.Server{hs}
		if cfg.Computers != "" {
			pool := x509.NewCertPool()
			if b, err := env.File("admin-ca.crt"); err != nil || !pool.AppendCertsFromPEM(b) {
				return errors.New("computers kräver admin-ca.crt")
			}
			servers = append(servers, &http.Server{Addr: cfg.Computers, Handler: ComputerHandler(tun.Store, settings, tun.Apply, env.Log),
				ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert},
					ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}})
		}
		errc := make(chan error, len(servers))
		for _, s := range servers {
			go func() { errc <- s.ListenAndServeTLS("", "") }()
		}
		env.Log.Info("sidan lyssnar", "adress", cfg.Web, "datorer", cfg.Computers)
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for _, s := range servers {
				_ = s.Shutdown(sctx)
			}
			return nil
		case err := <-errc:
			for _, s := range servers {
				_ = s.Close()
			}
			return err
		}
	},
}
