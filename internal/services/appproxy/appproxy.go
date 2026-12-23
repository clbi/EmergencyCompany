// Package appproxy puts HTTPS in front of the company's own apps (ADR 0026).
// One proxy runs on each host that has apps, on the same podman network as
// they do. It answers for each app's name with the app's own certificate from
// the company's CA and passes the requests on to the app's container over
// http. WebSocket and streamed answers pass through.
package appproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/services/waf"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Port is the proxy's HTTPS port in the container.
const Port = 8443

// StateHeader is set on the proxy's own answers, so that the conductor can
// tell an app that does not answer from an app that answers with an error.
const StateHeader = "X-EC-App-Proxy"

// Config is the service's configuration. /etc/ec also holds <name>.crt and
// <name>.key for each app.
type Config struct {
	Apps []App `json:"apps"`
}

// App is an app behind the proxy.
type App struct {
	// Name is the app's name, for example myapp.
	Name string `json:"name"`
	// Host is the name the users browse to, for example myapp.example.com.
	Host string `json:"host"`
	// Upstream is the app's address on the podman network, for example myapp:8080.
	Upstream string `json:"upstream"`
	// Secret is what the web application firewall in front of the proxy sends in
	// waf.Header (ADR 0035). When it is set, only requests with it are let in,
	// and what they say about where the visitor is is believed.
	Secret string `json:"secret,omitempty"`
}

// Service is the proxy as a built-in service.
var Service = svc.Service{
	Name:        "appproxy",
	Description: "HTTPS in front of the company's own apps",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	certs := map[string]*tls.Certificate{}
	for _, a := range cfg.Apps {
		crt, err := env.File(a.Name + ".crt")
		if err != nil {
			return err
		}
		key, err := env.File(a.Name + ".key")
		if err != nil {
			return err
		}
		c, err := tls.X509KeyPair(crt, key)
		if err != nil {
			return fmt.Errorf("the certificate for %s: %w", a.Name, err)
		}
		certs[strings.ToLower(a.Host)] = &c
	}
	h, err := Handler(cfg, func(host string, err error) {
		env.Log.Warn("the app does not answer", "host", host, "error", err)
	})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: fmt.Sprintf(":%d", Port), Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(discard{}, "", 0), // broken TLS handshakes are noise
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(i *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := certs[strings.ToLower(i.ServerName)]; c != nil {
				return c, nil
			}
			return nil, fmt.Errorf("no app is called %q", i.ServerName)
		}}}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	env.Log.Info("the app proxy is running", "apps", len(cfg.Apps))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return nil
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// Handler passes requests on to the app whose name they are for. failed is
// called when an app does not answer.
func Handler(cfg Config, failed func(host string, err error)) (http.Handler, error) {
	apps := map[string]http.Handler{}
	for _, a := range cfg.Apps {
		if a.Host == "" || a.Upstream == "" {
			return nil, errors.New("host and upstream are required for each app")
		}
		host := strings.ToLower(a.Host)
		if apps[host] != nil {
			return nil, fmt.Errorf("the name %s is used twice", a.Host)
		}
		target := &url.URL{Scheme: "http", Host: a.Upstream}
		proxy := &httputil.ReverseProxy{
			FlushInterval: -1, // streamed answers go out at once
			ErrorLog:      log.New(discard{}, "", 0),
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(target)
				// The app sees the name the user browsed to and where they came
				// from; what the client claims about itself is dropped.
				r.Out.Host = r.In.Host
				r.SetXForwarded()
				if a.Secret != "" {
					r.Out.Header["X-Forwarded-For"] = r.In.Header["X-Forwarded-For"]
				}
				r.Out.Header.Del(waf.Header) // the app has no use for it
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				// A browser that went away is not the app's fault.
				if r.Context().Err() == nil && failed != nil {
					failed(a.Host, err)
				}
				w.Header().Set(StateHeader, "down")
				http.Error(w, a.Name+" does not answer right now.", http.StatusBadGateway)
			},
		}
		apps[host] = proxy
		if a.Secret != "" {
			apps[host] = onlyWAF(a, proxy)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		h := apps[strings.ToLower(host)]
		if h == nil {
			w.Header().Set(StateHeader, "unknown")
			http.Error(w, "There is no app with this name.", http.StatusMisdirectedRequest)
			return
		}
		h.ServeHTTP(w, r)
	}), nil
}

// onlyWAF refuses requests that have not passed the web application firewall.
func onlyWAF(a App, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(waf.Header)), []byte(a.Secret)) != 1 {
			w.Header().Set(StateHeader, "refused")
			http.Error(w, "Go through https://"+a.Host+". If that is what you did, your computer remembers an old address; try again in five minutes.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
