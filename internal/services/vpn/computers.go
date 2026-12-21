package vpn

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/clbi/emergencycompany/internal/weblogin"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ComputerRequest adds or updates one of the company's computers.
type ComputerRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
}

// ComputerResponse is what the computer needs for its tunnel.
type ComputerResponse struct {
	Address         string   `json:"address"`
	ServerPublicKey string   `json:"serverPublicKey"`
	Endpoint        string   `json:"endpoint"`
	Routes          []string `json:"routes"`
	LAN             []string `json:"lan"`
	DNS             []string `json:"dns,omitempty"`
}

var validComputerID = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

// UserDevice is a user's own device, as the conductor sees it in
// foretaget.yaml (ADR 0022). The conductor also adds devices for phone
// profiles (ADR 0025), then without ID.
type UserDevice struct {
	ID        string `json:"id"`
	User      string `json:"user"`
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
}

// UserDeviceResponse is the new device's ID and what it needs for its tunnel.
type UserDeviceResponse struct {
	ID string `json:"id"`
	ComputerResponse
}

func computerResponse(p Peer, s ClientSettings) ComputerResponse {
	resp := ComputerResponse{Address: p.Address.String(), ServerPublicKey: s.ServerPublic.String(),
		Endpoint: s.Endpoint, DNS: s.DNS, Routes: []string{}, LAN: []string{}}
	for _, r := range s.Routes {
		resp.Routes = append(resp.Routes, r.String())
	}
	for _, r := range s.LAN {
		resp.LAN = append(resp.LAN, r.String())
	}
	return resp
}

// ComputerHandler is the API where client management adds and removes the
// company's computers (ADR 0018). The computer's private key is created on
// the computer; only the public one comes here. The conductor also lists
// and removes the users' own devices here, so that they follow foretaget.yaml,
// and adds phones for phone profiles. maxPerUser is the most devices per user.
//
//	PUT    /v1/datorer/{id}  ComputerRequest -> ComputerResponse
//	DELETE /v1/datorer/{id}
//	GET    /v1/enheter       -> []UserDevice
//	POST   /v1/enheter       UserDevice -> UserDeviceResponse
//	DELETE /v1/enheter/{id}
func ComputerHandler(store *Store, settings ClientSettings, apply func() error, maxPerUser int, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/datorer/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req ComputerRequest
		if !validComputerID.MatchString(id) || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		pub, err := wgtypes.ParseKey(req.PublicKey)
		name := strings.TrimSpace(req.Name)
		if err != nil || name == "" || utf8.RuneCountInString(name) > 64 {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "name and public key required"})
			return
		}
		p, changed, err := store.PutComputer(id, name, pub)
		if err != nil {
			weblogin.WriteJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if changed {
			if err := apply(); err != nil {
				log.Error("could not update the VPN interface", "error", err)
				weblogin.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update the VPN"})
				return
			}
			log.Info("computer in the VPN", "computer", name, "address", p.Address.String())
		}
		weblogin.WriteJSON(w, http.StatusOK, computerResponse(p, settings))
	})
	mux.HandleFunc("DELETE /v1/datorer/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validComputerID.MatchString(id) {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		if err := store.Remove("dator-"+id, ""); err != nil {
			w.WriteHeader(http.StatusNoContent) // already gone
			return
		}
		if err := apply(); err != nil {
			log.Error("could not update the VPN interface", "error", err)
		}
		log.Info("computer removed from the VPN", "id", id)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/enheter", func(w http.ResponseWriter, _ *http.Request) {
		out := []UserDevice{}
		for _, p := range store.List("") {
			if !p.Computer {
				out = append(out, UserDevice{ID: p.ID, User: p.User, Name: p.Name, PublicKey: p.PublicKey})
			}
		}
		weblogin.WriteJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /v1/enheter", func(w http.ResponseWriter, r *http.Request) {
		var req UserDevice
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		pub, err := wgtypes.ParseKey(req.PublicKey)
		name := strings.TrimSpace(req.Name)
		if err != nil || req.User == "" || name == "" || utf8.RuneCountInString(name) > 40 {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "user, name and public key required"})
			return
		}
		p, err := store.Add(req.User, name, pub, maxPerUser)
		if err != nil {
			weblogin.WriteJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if err := apply(); err != nil {
			log.Error("could not update the VPN interface", "error", err)
			_ = store.Remove(p.ID, "")
			weblogin.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update the VPN"})
			return
		}
		log.Info("VPN device created by the conductor", "user", req.User, "device", name, "address", p.Address.String())
		weblogin.WriteJSON(w, http.StatusOK, UserDeviceResponse{ID: p.ID, ComputerResponse: computerResponse(p, settings)})
	})
	mux.HandleFunc("DELETE /v1/enheter/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		for _, p := range store.List("") {
			if p.ID != id || p.Computer {
				continue
			}
			if err := store.Remove(id, ""); err != nil {
				weblogin.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if err := apply(); err != nil {
				log.Error("could not update the VPN interface", "error", err)
			}
			log.Info("device removed from the VPN by the conductor", "user", p.User, "device", p.Name)
			break
		}
		w.WriteHeader(http.StatusNoContent) // also when it was already gone
	})
	return mux
}
