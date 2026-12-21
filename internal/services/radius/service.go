package radius

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"

	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's config.json.
type Config struct {
	// Listen is the address, default ":1812".
	Listen string `json:"listen,omitempty"`
	// LDAP is the directory's address, e.g. ldaps://10.20.0.1:636.
	LDAP   string `json:"ldap"`
	BaseDN string `json:"baseDN"`
	// Groups restricts, if given, sign-in to these groups.
	Groups []string `json:"groups,omitempty"`
	// Clients are the access points.
	Clients []Client `json:"clients"`
}

// Service is the RADIUS service. It reads config.json, tls.crt and tls.key
// (server certificate from the company PKI) and ca.crt (for LDAPS) from
// the configuration directory.
var Service = svc.Service{
	Name:        "radius",
	Description: "RADIUS server for Wi-Fi sign-in (WPA2/WPA3-Enterprise, EAP-TTLS/PAP)",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":1812"
		}
		dir := &idp.LDAPDirectory{URL: cfg.LDAP, BaseDN: cfg.BaseDN}
		if caPEM, err := env.File("ca.crt"); err == nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return errors.New("ca.crt contains no certificate")
			}
			dir.TLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
		if err != nil {
			return err
		}
		srv, err := NewServer(cfg.Clients, cert, dir, cfg.Groups, env.Log)
		if err != nil {
			return err
		}
		pc, err := net.ListenPacket("udp", cfg.Listen)
		if err != nil {
			return err
		}
		env.Log.Info("listening", "address", pc.LocalAddr().String(), "access_points", len(cfg.Clients))
		go func() {
			<-ctx.Done()
			_ = pc.Close()
		}()
		return srv.Serve(pc)
	},
}
