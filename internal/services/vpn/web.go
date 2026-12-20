package vpn

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"rsc.io/qr"
)

//go:embed static
var static embed.FS

// web är sidan där användarna skapar och tar bort sina enheter.
type web struct {
	store    *Store
	settings ClientSettings
	apply    func() error
	max      int
	auth     *weblogin.Auth
	log      *slog.Logger
}

// Handler bygger VPN-sidan. apply anropas efter varje ändring för att
// uppdatera gränssnittet.
func Handler(store *Store, settings ClientSettings, apply func() error, maxPerUser int, oidc *oidcclient.Client, groups []string, log *slog.Logger) (http.Handler, *weblogin.Auth) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	w := &web{store: store, settings: settings, apply: apply, max: maxPerUser, auth: weblogin.New(oidc, groups, "ec_vpn", log), log: log}
	mux := http.NewServeMux()
	w.auth.Register(mux)
	mux.HandleFunc("GET /{$}", w.auth.Page(asset("static/vpn.html", "text/html; charset=utf-8")))
	mux.HandleFunc("GET /vpn.js", asset("static/vpn.js", "text/javascript"))
	mux.HandleFunc("GET /style.css", asset("static/style.css", "text/css"))
	mux.HandleFunc("GET /api/enheter", w.auth.API(w.list))
	mux.HandleFunc("POST /api/enheter", w.auth.API(w.create))
	mux.HandleFunc("DELETE /api/enheter/{id}", w.auth.API(w.remove))
	return mux, w.auth
}

func asset(name, ctype string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		b, _ := static.ReadFile(name)
		weblogin.SecurityHeaders(rw.Header())
		rw.Header().Set("Content-Type", ctype)
		_, _ = rw.Write(b)
	}
}

func (w *web) list(rw http.ResponseWriter, _ *http.Request, user string) {
	weblogin.WriteJSON(rw, http.StatusOK, w.store.List(user))
}

// created är svaret när en enhet skapats. Den privata nyckeln finns bara
// i det här svaret och sparas inte.
type created struct {
	Peer
	Config   string `json:"config"`
	QR       string `json:"qr"`
	Filename string `json:"filename"`
}

func (w *web) create(rw http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		weblogin.WriteJSON(rw, http.StatusBadRequest, map[string]string{"error": "ogiltig JSON"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 40 {
		weblogin.WriteJSON(rw, http.StatusBadRequest, map[string]string{"error": "ge enheten ett namn på högst 40 tecken"})
		return
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		weblogin.WriteJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	p, err := w.store.Add(user, name, key.PublicKey(), w.max)
	if err != nil {
		weblogin.WriteJSON(rw, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	if err := w.apply(); err != nil {
		w.log.Error("kunde inte uppdatera VPN-gränssnittet", "fel", err)
		_ = w.store.Remove(p.ID, "")
		weblogin.WriteJSON(rw, http.StatusInternalServerError, map[string]string{"error": "kunde inte uppdatera VPN:et"})
		return
	}
	cfg := ClientConfig(key, p.Address, w.settings)
	code, err := qr.Encode(cfg, qr.M)
	if err != nil {
		weblogin.WriteJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	code.Scale = 6
	w.log.Info("VPN-enhet skapad", "användare", user, "enhet", name, "adress", p.Address.String())
	weblogin.WriteJSON(rw, http.StatusOK, created{Peer: p, Config: cfg,
		QR:       "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()),
		Filename: fileName(name) + ".conf"})
}

// fileName gör ett filnamn som WireGuard-apparna godtar som tunnelnamn.
func fileName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == 'å' || r == 'ä':
			b.WriteRune('a')
		case r == 'ö':
			b.WriteRune('o')
		default:
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 15 {
		s = s[:15]
	}
	if s == "" {
		s = "vpn"
	}
	return s
}

func (w *web) remove(rw http.ResponseWriter, r *http.Request, user string) {
	if err := w.store.Remove(r.PathValue("id"), user); err != nil {
		weblogin.WriteJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := w.apply(); err != nil {
		w.log.Error("kunde inte uppdatera VPN-gränssnittet", "fel", err)
	}
	w.log.Info("VPN-enhet borttagen", "användare", user, "id", r.PathValue("id"))
	rw.WriteHeader(http.StatusNoContent)
}
