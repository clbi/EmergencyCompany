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

// ComputerRequest lägger till eller uppdaterar en av företagets datorer.
type ComputerRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
}

// ComputerResponse är det datorn behöver för sin tunnel.
type ComputerResponse struct {
	Address         string   `json:"address"`
	ServerPublicKey string   `json:"serverPublicKey"`
	Endpoint        string   `json:"endpoint"`
	Routes          []string `json:"routes"`
	LAN             []string `json:"lan"`
	DNS             []string `json:"dns,omitempty"`
}

var validComputerID = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

// ComputerHandler är API:t där klienthanteringen lägger till och tar bort
// företagets datorer (ADR 0018). Datorns privata nyckel skapas på datorn;
// hit kommer bara den publika.
//
//	PUT    /v1/datorer/{id}  ComputerRequest -> ComputerResponse
//	DELETE /v1/datorer/{id}
func ComputerHandler(store *Store, settings ClientSettings, apply func() error, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/datorer/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req ComputerRequest
		if !validComputerID.MatchString(id) || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltig begäran"})
			return
		}
		pub, err := wgtypes.ParseKey(req.PublicKey)
		name := strings.TrimSpace(req.Name)
		if err != nil || name == "" || utf8.RuneCountInString(name) > 64 {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "namn och publik nyckel krävs"})
			return
		}
		p, changed, err := store.PutComputer(id, name, pub)
		if err != nil {
			weblogin.WriteJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if changed {
			if err := apply(); err != nil {
				log.Error("kunde inte uppdatera VPN-gränssnittet", "fel", err)
				weblogin.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "kunde inte uppdatera VPN:et"})
				return
			}
			log.Info("dator i VPN:et", "dator", name, "adress", p.Address.String())
		}
		resp := ComputerResponse{Address: p.Address.String(), ServerPublicKey: settings.ServerPublic.String(),
			Endpoint: settings.Endpoint, DNS: settings.DNS, Routes: []string{}, LAN: []string{}}
		for _, r := range settings.Routes {
			resp.Routes = append(resp.Routes, r.String())
		}
		for _, r := range settings.LAN {
			resp.LAN = append(resp.LAN, r.String())
		}
		weblogin.WriteJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("DELETE /v1/datorer/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validComputerID.MatchString(id) {
			weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltigt id"})
			return
		}
		if err := store.Remove("dator-"+id, ""); err != nil {
			w.WriteHeader(http.StatusNoContent) // redan borta
			return
		}
		if err := apply(); err != nil {
			log.Error("kunde inte uppdatera VPN-gränssnittet", "fel", err)
		}
		log.Info("dator borttagen ur VPN:et", "id", id)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
