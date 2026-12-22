package phoneprofile

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"rsc.io/qr"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

// passwordSecret is the mail server's password among the conductor's secrets.
const passwordSecret = "smtp.password"

// Deps is what the capability needs from the conductor.
type Deps interface {
	// Company is the company and its Wi-Fi. It fails until the VPN is running.
	Company() (Company, error)
	CompanyCA() ([]byte, error)
	SecretValue(name string) string
	SetSecret(name, value string) (string, error)
	// LocalMail is the company's own mail server (ADR 0032), or nil. It is used
	// when no other mail server is set.
	LocalMail() (*LocalMail, error)
	User(ctx context.Context, uid string) (ldap.User, error)
	// The users' own devices in the VPN.
	Devices(ctx context.Context) ([]vpn.UserDevice, error)
	AddDevice(ctx context.Context, d vpn.UserDevice) (vpn.UserDeviceResponse, error)
	RemoveDevice(ctx context.Context, id string) error
}

// Company is what the profiles say about the company.
type Company struct {
	Name, Domain string
	SSID         string // empty if there is no Wi-Fi
}

// Capability makes and sends the phone profiles.
type Capability struct {
	Deps Deps
	// Path is the file with the mail settings.
	Path string
	Log  *slog.Logger
	// TLS replaces the TLS settings towards the mail server in tests.
	TLS *tls.Config

	mu sync.Mutex
}

// New gives the capability with its settings in stateDir.
func New(stateDir string, d Deps, log *slog.Logger) *Capability {
	return &Capability{Deps: d, Path: filepath.Join(stateDir, "mail.json"), Log: log}
}

func (c *Capability) settings() (MailSettings, error) {
	var s MailSettings
	b, err := os.ReadFile(c.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// saveSettings saves the mail server. Without a new password the old one is
// kept, but only for the same account on the same server.
func (c *Capability) saveSettings(s MailSettings, password string) error {
	if err := s.validate(); err != nil {
		return badRequest(err.Error())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old, err := c.settings()
	if err != nil {
		return err
	}
	same := old.Host == s.Host && old.Username == s.Username
	switch {
	case s.Username == "":
		password = ""
	case password == "" && same:
		password = c.Deps.SecretValue(passwordSecret)
	}
	if s.Username != "" && password == "" {
		return badRequest("enter the password for the mail server")
	}
	if _, err := c.Deps.SetSecret(passwordSecret, password); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(c.Path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(c.Path+".tmp", c.Path)
}

// mailReady says whether there is a mail server to send through, and whether
// it is the company's own.
func (c *Capability) mailReady() (ready, local bool, err error) {
	s, err := c.settings()
	if err != nil || s.Host != "" {
		return err == nil, false, err
	}
	l, err := c.Deps.LocalMail()
	return l != nil, l != nil, err
}

func (c *Capability) mail(ctx context.Context, m message) error {
	s, err := c.settings()
	if err != nil {
		return err
	}
	if s.Host == "" {
		return c.localMail(ctx, m)
	}
	if err := send(ctx, s, "", c.Deps.SecretValue(passwordSecret), c.TLS, m); err != nil {
		return fmt.Errorf("the email could not be sent: %w", err)
	}
	return nil
}

func (c *Capability) localMail(ctx context.Context, m message) error {
	l, err := c.Deps.LocalMail()
	if err != nil {
		return err
	}
	if l == nil {
		return badRequest("set up the mail server first, under Email for phone profiles")
	}
	if err := send(ctx, l.Settings, l.Address, l.Password, l.TLS, m); err != nil {
		return fmt.Errorf("the email could not be sent: %w", err)
	}
	return nil
}

// TestLocal sends a test email through the company's own mail server.
func (c *Capability) TestLocal(ctx context.Context, to string) error {
	if _, err := bareAddress(to); err != nil {
		return err
	}
	return c.localMail(ctx, message{To: to, Subject: "Test from the company's email server",
		Text: "The company's email server can send email. This message was sent from the conductor.\n"})
}

// Request asks for a profile for a user's phone.
type Request struct {
	UID      string   `json:"uid"`
	Platform Platform `json:"platform"`
	// To is the address the profile is emailed to. Empty means that it is
	// handed over from the GUI.
	To string `json:"to,omitempty"`
}

// Result is a finished profile. The files are only included when they were
// not emailed; the private key is not saved anywhere.
type Result struct {
	UID          string `json:"uid"`
	SentTo       string `json:"sentTo,omitempty"`
	Files        []File `json:"files,omitempty"`
	QR           string `json:"qr,omitempty"` // the VPN for Android, as a data URL
	Instructions string `json:"instructions,omitempty"`
}

// Create adds the phone to the VPN, makes the profile and emails it or gives
// it back. If anything fails the phone is removed from the VPN again.
func (c *Capability) Create(ctx context.Context, r Request) (res Result, err error) {
	if r.Platform != IPhone && r.Platform != Android {
		return res, badRequest("choose iPhone or Android")
	}
	r.To = strings.TrimSpace(r.To)
	if r.To != "" {
		if _, err := bareAddress(r.To); err != nil {
			return res, badRequest(err.Error())
		}
		// Checked before the phone is added to the VPN.
		if ready, _, err := c.mailReady(); err != nil {
			return res, err
		} else if !ready {
			return res, badRequest("set up the mail server first, under Email for phone profiles")
		}
	}
	co, err := c.Deps.Company()
	if err != nil {
		return res, &httpError{http.StatusConflict, err.Error()}
	}
	ca, err := c.Deps.CompanyCA()
	if err != nil {
		return res, err
	}
	u, err := c.Deps.User(ctx, r.UID)
	if err != nil {
		return res, err
	}
	if u.Disabled {
		return res, badRequest("the user " + u.UID + " is disabled")
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return res, err
	}
	dev, err := c.Deps.AddDevice(ctx, vpn.UserDevice{User: u.UID, Name: r.Platform.deviceName(), PublicKey: key.PublicKey().String()})
	if err != nil {
		return res, err
	}
	defer func() {
		if err == nil {
			return
		}
		if rerr := c.Deps.RemoveDevice(context.WithoutCancel(ctx), dev.ID); rerr != nil {
			err = fmt.Errorf("%w (and the phone could not be removed from the VPN: %w)", err, rerr)
		}
	}()
	conf, err := wireGuard(key, dev.ComputerResponse)
	if err != nil {
		return res, err
	}
	p := profile{Company: co.Name, Domain: co.Domain, CA: ca, UID: u.UID, Name: u.GivenName, SSID: co.SSID,
		RadiusName: string(conductor.SvcRadius) + "." + co.Domain, WireGuard: conf, Endpoint: dev.Endpoint,
		VPNPage: "https://" + string(conductor.SvcVPN) + "." + co.Domain, SignIn: "https://" + string(conductor.SvcID) + "." + co.Domain}
	files, err := p.files(r.Platform)
	if err != nil {
		return res, err
	}
	text, err := p.instructions(r.Platform)
	if err != nil {
		return res, err
	}
	res.UID = u.UID
	if r.To != "" {
		if err := c.mail(ctx, message{FromName: co.Name, To: r.To, Subject: "Set up your phone for " + co.Name, Text: text, Files: files}); err != nil {
			return res, err
		}
		res.SentTo = r.To
		c.log().Info("phone profile emailed", "user", u.UID, "platform", string(r.Platform), "to", r.To, "device", dev.ID)
		return res, nil
	}
	res.Files, res.Instructions = files, text
	if r.Platform == Android {
		code, err := qr.Encode(conf, qr.M)
		if err != nil {
			return res, err
		}
		code.Scale = 6
		res.QR = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	}
	c.log().Info("phone profile created", "user", u.UID, "platform", string(r.Platform), "device", dev.ID)
	return res, nil
}

func wireGuard(key wgtypes.Key, d vpn.ComputerResponse) (string, error) {
	addr, err := netip.ParseAddr(d.Address)
	if err != nil {
		return "", err
	}
	s := vpn.ClientSettings{Endpoint: d.Endpoint, DNS: d.DNS}
	if s.ServerPublic, err = wgtypes.ParseKey(d.ServerPublicKey); err != nil {
		return "", err
	}
	for _, r := range d.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return "", err
		}
		s.Routes = append(s.Routes, p)
	}
	return vpn.ClientConfig(key, addr, s), nil
}

func (c *Capability) log() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}

// API is the phone profiles' part of the Users page.
//
//	GET    /api/phones                    -> whether profiles can be made, and the mail settings
//	PUT    /api/phones/mail               MailSettings and password
//	POST   /api/phones/mail/test          {to}
//	POST   /api/phones/profiles           Request -> Result
//	GET    /api/phones/devices/{uid}      -> the user's own VPN devices
//	DELETE /api/phones/devices/{id}
func (c *Capability) API() http.Handler {
	mux := http.NewServeMux()
	h := func(pattern string, fn func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			out, err := fn(r)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if err != nil {
				code := http.StatusBadGateway
				var he *httpError
				if errors.As(err, &he) {
					code = he.code
				}
				w.WriteHeader(code)
				out = map[string]string{"error": err.Error()}
			}
			if out == nil {
				out = struct{}{}
			}
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	h("GET /api/phones", func(*http.Request) (any, error) {
		s, err := c.settings()
		if err != nil {
			return nil, err
		}
		ready, local, err := c.mailReady()
		if err != nil {
			return nil, err
		}
		out := map[string]any{"ready": true, "mail": s, "mailReady": ready, "localMail": local}
		if _, err := c.Deps.Company(); err != nil {
			out["ready"], out["reason"] = false, err.Error()
		}
		return out, nil
	})
	h("PUT /api/phones/mail", func(r *http.Request) (any, error) {
		var body struct {
			MailSettings
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, badRequest("invalid request")
		}
		return nil, c.saveSettings(body.MailSettings, body.Password)
	})
	h("POST /api/phones/mail/test", func(r *http.Request) (any, error) {
		var body struct {
			To string `json:"to"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, badRequest("invalid request")
		}
		if _, err := bareAddress(body.To); err != nil {
			return nil, badRequest(err.Error())
		}
		return nil, c.mail(r.Context(), message{To: body.To, Subject: "Test from the conductor",
			Text: "The conductor can send email. Phone profiles are sent from this address.\n"})
	})
	h("POST /api/phones/profiles", func(r *http.Request) (any, error) {
		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, badRequest("invalid request")
		}
		// A closed browser tab must not leave a half-made phone behind.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
		defer cancel()
		return c.Create(ctx, req)
	})
	h("GET /api/phones/devices/{uid}", func(r *http.Request) (any, error) {
		return c.devices(r.Context(), r.PathValue("uid"))
	})
	h("DELETE /api/phones/devices/{id}", func(r *http.Request) (any, error) {
		return nil, c.Deps.RemoveDevice(r.Context(), r.PathValue("id"))
	})
	return mux
}

func (c *Capability) devices(ctx context.Context, uid string) ([]vpn.UserDevice, error) {
	all, err := c.Deps.Devices(ctx)
	if err != nil {
		return nil, err
	}
	out := []vpn.UserDevice{}
	for _, d := range all {
		if d.User == uid {
			out = append(out, d)
		}
	}
	return out, nil
}

// RemoveUser takes a deleted user's own devices out of the VPN.
func (c *Capability) RemoveUser(ctx context.Context, uid string) error {
	if _, err := c.Deps.Company(); err != nil {
		return nil // no VPN yet
	}
	ds, err := c.devices(ctx, uid)
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range ds {
		errs = append(errs, c.Deps.RemoveDevice(ctx, d.ID))
	}
	return errors.Join(errs...)
}

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

func badRequest(msg string) error { return &httpError{http.StatusBadRequest, msg} }
