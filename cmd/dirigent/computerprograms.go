package main

// The programs for the Windows computers and the USB stick that installs
// Windows (ADR 0030), and the programs for the Ubuntu computers (ADR 0050), on
// the Computers page.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/ubuntuapps"
	"github.com/clbi/emergencycompany/internal/unattended"
	"github.com/clbi/emergencycompany/internal/winunattend"
)

// usbConfigFile is the file name the page's instructions refer to.
const usbConfigFile = "emergencycompany.json"

// usbDefaultLanguage is the language of the ISO when the host has none: the
// one the conductor recommends downloading.
const usbDefaultLanguage = "en-GB"

// programsView is the programs to choose from and those chosen.
type programsView struct {
	Catalog []unattended.App `json:"catalog"`
	Apps    []string         `json:"apps"`
	// The same for the Ubuntu computers.
	UbuntuCatalog []ubuntuapps.App `json:"ubuntuCatalog"`
	UbuntuApps    []string         `json:"ubuntuApps"`
	// Note says why they cannot be changed yet.
	Note string `json:"note,omitempty"`
	// USB says that the config for a USB stick can be downloaded.
	USB bool `json:"usb"`
}

func (env *Env) programsView(ctx context.Context) programsView {
	v := programsView{Catalog: unattended.Catalog(), Apps: []string{}, UbuntuCatalog: ubuntuapps.Catalog(), UbuntuApps: []string{},
		USB: env.usbReady() == nil}
	f := env.desired(ctx)
	if f == nil {
		v.Note = "The programs can be chosen once the company's details are answered in the plan."
	} else if f.Clients != nil {
		v.Apps = append(v.Apps, f.Clients.Apps...)
		v.UbuntuApps = append(v.UbuntuApps, f.Clients.UbuntuApps...)
	}
	return v
}

// setPrograms replaces the programs for the Windows and the Ubuntu computers in
// the file. nil leaves them as they are.
func setPrograms(f *company.Description, windows, ubuntu []string) {
	if f.Clients == nil {
		if len(windows)+len(ubuntu) == 0 {
			return
		}
		// A policy in the file replaces the default, so the default comes along.
		u := defaultClientPolicy.Updates
		f.Clients = &company.ClientPolicy{Updates: company.ClientUpdates{Automatic: u.Automatic, Hour: u.Hour}}
	}
	set := func(dst *[]string, apps []string) {
		if apps != nil {
			apps = slices.Clone(apps)
			slices.Sort(apps)
			*dst = slices.Compact(apps)
		}
	}
	set(&f.Clients.Apps, windows)
	set(&f.Clients.UbuntuApps, ubuntu)
}

// usbReady says what is missing before a USB stick can be made.
func (env *Env) usbReady() error {
	if !env.stepDone("klienthantering") || !env.stepDone("sambaad") {
		return errors.New("the steps Windows: client management and Windows: Samba AD have to be done first")
	}
	return nil
}

// usbConfig is the config that unattended-installer makes the stick from.
func (env *Env) usbConfig(ctx context.Context, wipe bool) ([]byte, error) {
	if err := env.usbReady(); err != nil {
		return nil, err
	}
	s, err := env.savedSite(ctx, true)
	if err != nil {
		return nil, err
	}
	media, err := s.Client.Media(ctx, "windows")
	if err != nil || media.State != agentapi.MediaReady {
		media = agentapi.MediaStatus{Language: usbDefaultLanguage}
	}
	sum, err := env.setupScriptSHA256(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("client management is not responding: %w", err)
	}
	o, err := env.unattendBase(ctx, s, env.savedAnswer(conductor.QWindowsJoin), media, sum)
	if err != nil {
		return nil, err
	}
	return winunattend.USBConfig(o, wipe)
}

func (env *Env) computerProgramsAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("GET /api/datorer/program", func(w http.ResponseWriter, r *http.Request) {
		httpjson.Write(w, http.StatusOK, env.programsView(r.Context()))
	})
	mux.HandleFunc("PUT /api/datorer/program", func(w http.ResponseWriter, r *http.Request) {
		// The page has a form for each system and sends only that one's programs.
		var body struct {
			Apps       []string `json:"apps"`
			UbuntuApps []string `json:"ubuntuApps"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		for _, id := range body.Apps {
			if !unattended.ValidAppID(id) {
				httpjson.Write(w, http.StatusUnprocessableEntity, map[string]string{"error": fmt.Sprintf("%q is not a winget id", id)})
				return
			}
		}
		for _, id := range body.UbuntuApps {
			if !ubuntuapps.ValidID(id) {
				httpjson.Write(w, http.StatusUnprocessableEntity, map[string]string{"error": fmt.Sprintf("%q is not a program for Ubuntu: write apt:<package> or snap:<name>", id)})
				return
			}
		}
		env.editFile(w, r, user(r), func(f *company.Description) error {
			setPrograms(f, body.Apps, body.UbuntuApps)
			return nil
		})
	})
	// The config has the administrator's password and the join account's, so it
	// is a POST: it is not fetched by a link or kept in a cache.
	mux.HandleFunc("POST /api/datorer/usb", func(w http.ResponseWriter, r *http.Request) {
		b, err := env.usbConfig(r.Context(), r.URL.Query().Get("wipe") == "1")
		if err != nil {
			httpjson.Write(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if env.Log != nil {
			env.Log.Info("config for a Windows USB stick downloaded", "user", strings.TrimSpace(user(r)))
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+usbConfigFile+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
	})
}
