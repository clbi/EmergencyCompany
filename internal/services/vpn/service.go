// Package vpn is the company's VPN with WireGuard. The service runs on the router,
// sets up the interface (with the kernel's WireGuard or wireguard-go) and has
// a page where the users, signed in via the identity service, add their
// computers and phones and get a configuration with a QR code.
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

// Config is the service's config.json.
type Config struct {
	// Interface is the interface's name, default "wg0".
	Interface string `json:"interface,omitempty"`
	// ListenPort is the UDP port, default 51820. The firewall must open it.
	ListenPort int `json:"listenPort,omitempty"`
	// Address is the server's address and the network in the tunnel, e.g. 10.99.0.1/24.
	Address string `json:"address"`
	// Endpoint is the address the clients connect to from outside, e.g.
	// vpn.exempel.se:51820.
	Endpoint string `json:"endpoint"`
	// DNS is the name servers for the clients (the router's LAN address).
	DNS []string `json:"dns,omitempty"`
	// Routes are the networks the clients reach through the tunnel, e.g. 10.20.0.0/24.
	Routes []string `json:"routes"`
	// Web is the address for the page, default ":9443".
	Web string `json:"web,omitempty"`
	// OIDC is the sign-in to the page.
	OIDC *oidcclient.Config `json:"oidc,omitempty"`
	// Groups, if set, limits who may use the VPN.
	Groups []string `json:"groups,omitempty"`
	// MaxDevices is the most devices per user, default 5.
	MaxDevices int `json:"maxDevices,omitempty"`
	// Userspace forces wireguard-go even if the kernel has WireGuard.
	Userspace bool `json:"userspace,omitempty"`
	// Computers is the address for the API where client management adds the
	// company's computers (ADR 0018), for example 10.20.0.13:7444. It requires a
	// client certificate from the conductor's CA (admin-ca.crt). Empty means no
	// API.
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
		return addr, ClientSettings{}, fmt.Errorf("invalid address %q, give e.g. 10.99.0.1/24", c.Address)
	}
	if c.Endpoint == "" || !strings.Contains(c.Endpoint, ":") {
		return addr, ClientSettings{}, fmt.Errorf("endpoint must be host:port, got %q", c.Endpoint)
	}
	s := ClientSettings{Endpoint: c.Endpoint, DNS: c.DNS, Routes: []netip.Prefix{addr.Masked()}}
	for _, r := range c.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return addr, s, fmt.Errorf("invalid route %q", r)
		}
		s.Routes = append(s.Routes, p.Masked())
		s.LAN = append(s.LAN, p.Masked())
	}
	return addr, s, nil
}

// LoadOrCreateKey reads the server's private key, or creates one.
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

// Tunnel is the interface with the devices from the store.
type Tunnel struct {
	Store *Store
	Key   wgtypes.Key
	dev   Device
	port  int
	mu    sync.Mutex
}

// OpenTunnel creates the interface and adds all devices.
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
	log.Info("the VPN interface is up", "interface", cfg.Interface, "type", dev.Kind(), "address", addr.String(),
		"port", cfg.ListenPort, "devices", len(store.List("")), "public_key", key.PublicKey().String())
	return t, settings, nil
}

// Apply puts the store's devices into the interface.
func (t *Tunnel) Apply() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dev.Configure(t.Key, t.port, t.Store.PeerConfigs())
}

// Close removes the interface.
func (t *Tunnel) Close() error { return t.dev.Close() }

// Service is the VPN service. It needs the host's network and NET_ADMIN, and
// reads config.json, tls.crt and tls.key (the page's certificate) and ca.crt
// (the company CA, for the identity service) from the configuration directory.
var Service = svc.Service{
	Name:        "vpn",
	Description: "VPN with WireGuard and a page where the users add devices",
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
					return errors.New("ca.crt contains no certificate")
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
				return errors.New("computers requires admin-ca.crt")
			}
			servers = append(servers, &http.Server{Addr: cfg.Computers, Handler: ComputerHandler(tun.Store, settings, tun.Apply, cfg.MaxDevices, env.Log),
				ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert},
					ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}})
		}
		errc := make(chan error, len(servers))
		for _, s := range servers {
			go func() { errc <- s.ListenAndServeTLS("", "") }()
		}
		env.Log.Info("the page is listening", "address", cfg.Web, "computers", cfg.Computers)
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
