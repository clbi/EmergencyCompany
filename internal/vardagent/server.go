// Package vardagent är värdagentens API-server. Den tar emot uppdrag från
// dirigenten över ömsesidig TLS och kör dem med en runtime.
package vardagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupdisk"
	"github.com/clbi/emergencycompany/internal/media"
	"github.com/clbi/emergencycompany/internal/programuppdatering"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/vardbackup"
)

// Option ändrar API:t.
type Option func(*http.ServeMux, *slog.Logger)

// WithLogging tar emot PUT /v1/logging, var värden ska skicka sina loggar.
func WithLogging(set func(agentapi.Logging) error) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("PUT /v1/logging", func(w http.ResponseWriter, r *http.Request) {
			var l agentapi.Logging
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&l); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid log configuration: " + err.Error()})
				return
			}
			if err := set(l); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("skickar loggar till socd", "adress", l.Address, "namn", l.ServerName)
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithReboot tar emot POST /v1/reboot, som dirigenten använder i
// underhållsfönstret när en uppdatering kräver omstart (ADR 0021).
func WithReboot(reboot func(context.Context) error) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("POST /v1/reboot", func(w http.ResponseWriter, r *http.Request) {
			log.Warn("startar om på begäran av dirigenten")
			if err := reboot(r.Context()); err != nil {
				writeJSON(w, http.StatusInternalServerError, agentapi.Error{Message: "cannot restart: " + err.Error()})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithProgram tar emot PUT /v1/program: våra program från en signerad
// release (ADR 0021). Värden kontrollerar signaturen och versionen själv,
// installerar programmen och anropar restart, så att värdagenten startar om
// med den nya versionen.
//
// Den tar också emot PUT /v1/karna: kärnan från samma release (issue #146).
// Värden kontrollerar signaturen själv och lägger kärnan på plats med boot
// counting; den startas med kärnan när dirigenten startar om den i
// underhållsfönstret.
func WithProgram(inst *programuppdatering.Installer, dir string, restart func()) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		var mu sync.Mutex
		// receive tar emot den signerade filen till dir/name.
		receive := func(w http.ResponseWriter, r *http.Request, name string) (man, sig []byte, p string, ok bool) {
			man, err1 := base64.StdEncoding.DecodeString(r.Header.Get(agentapi.HeaderManifest))
			sig, err2 := base64.StdEncoding.DecodeString(r.Header.Get(agentapi.HeaderSignature))
			if err1 != nil || err2 != nil || len(man) == 0 || len(sig) == 0 {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "the version file or the signature is missing"})
				return nil, nil, "", false
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				writeErr(w, err)
				return nil, nil, "", false
			}
			p = filepath.Join(dir, name)
			f, err := os.Create(p)
			if err != nil {
				writeErr(w, err)
				return nil, nil, "", false
			}
			_, err = io.Copy(f, http.MaxBytesReader(w, r.Body, 4<<30))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				_ = os.Remove(p)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "ta emot " + name + ": " + err.Error()})
				return nil, nil, "", false
			}
			return man, sig, p, true
		}
		mux.HandleFunc("PUT /v1/program", func(w http.ResponseWriter, r *http.Request) {
			if !mu.TryLock() {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: "an update is already running"})
				return
			}
			defer mu.Unlock()
			man, sig, p, ok := receive(w, r, programuppdatering.Artifact)
			if !ok {
				return
			}
			defer func() { _ = os.Remove(p) }()
			m, err := inst.Install(r.Context(), programuppdatering.Bundle{Manifest: man, Signature: sig, Programs: p})
			if errors.Is(err, programuppdatering.ErrNotNewer) {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
				return
			}
			if err != nil {
				log.Error("uppdatering misslyckades", "arbetslast", "vardagent", "fel", err)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Warn("nya program installerade, värdagenten startar om", "version", m.Version)
			writeJSON(w, http.StatusOK, agentapi.ProgramResult{Version: m.Version})
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			go func() {
				time.Sleep(time.Second)
				restart()
			}()
		})
		mux.HandleFunc("PUT /v1/karna", func(w http.ResponseWriter, r *http.Request) {
			if !mu.TryLock() {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: "an update is already running"})
				return
			}
			defer mu.Unlock()
			man, sig, p, ok := receive(w, r, programuppdatering.KernelArtifact)
			if !ok {
				return
			}
			defer func() { _ = os.Remove(p) }()
			kver, err := inst.InstallKernel(r.Context(), man, sig, p)
			if errors.Is(err, programuppdatering.ErrOlder) {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
				return
			}
			if err != nil {
				log.Error("uppdatering misslyckades", "arbetslast", "kärna", "fel", err)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Warn("ny kärna installerad, startas i underhållsfönstret", "kärna", kver)
			writeJSON(w, http.StatusOK, agentapi.KernelResult{Kernel: kver})
		})
	}
}

// WithCCCP tar emot PUT /v1/cccp, var värden ska skicka sina CCCP-rapporter.
func WithCCCP(set func(agentapi.CCCP) error) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("PUT /v1/cccp", func(w http.ResponseWriter, r *http.Request) {
			var c agentapi.CCCP
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&c); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid CCCP configuration: " + err.Error()})
				return
			}
			if err := set(c); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("skickar CCCP-rapporter", "server", c.Server)
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithMedia tar emot PUT och GET /v1/media/{namn}: installationsmedier som
// hämtas och packas upp på värden.
func WithMedia(m *media.Store) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("PUT /v1/media/{name}", func(w http.ResponseWriter, r *http.Request) {
			var req agentapi.MediaRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid request: " + err.Error()})
				return
			}
			st, err := m.Prepare(r.Context(), r.PathValue("name"), req)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("förbereder medium", "namn", st.Name, "källa", st.Source)
			writeJSON(w, http.StatusAccepted, st)
		})
		mux.HandleFunc("GET /v1/media/{name}", func(w http.ResponseWriter, r *http.Request) {
			st, ok := m.Get(r.PathValue("name"))
			if !ok {
				writeJSON(w, http.StatusNotFound, agentapi.Error{Message: "the media does not exist"})
				return
			}
			writeJSON(w, http.StatusOK, st)
		})
	}
}

// WithDisks tar emot GET /v1/disks och POST /v1/disks/prepare: värdens
// USB-diskar och förberedelse av backupdiskar (ADR 0014).
func WithDisks(run backupdisk.Runner) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("GET /v1/disks", func(w http.ResponseWriter, r *http.Request) {
			d, err := backupdisk.List(r.Context(), run)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, agentapi.Error{Message: err.Error()})
				return
			}
			out := make([]agentapi.Disk, 0, len(d))
			for _, x := range d {
				out = append(out, agentapi.Disk(x))
			}
			writeJSON(w, http.StatusOK, out)
		})
		mux.HandleFunc("POST /v1/disks/prepare", func(w http.ResponseWriter, r *http.Request) {
			var p agentapi.PrepareDisk
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&p); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid request: " + err.Error()})
				return
			}
			log.Warn("förbereder backupdisk, disken raderas", "enhet", p.Device, "etikett", p.Label)
			if err := backupdisk.Prepare(r.Context(), run, p.Device, p.Label); err != nil {
				log.Warn("backupdisken kunde inte förberedas", "enhet", p.Device, "fel", err)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("backupdisk förberedd", "enhet", p.Device, "disk", p.Label)
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// Backuper tar backup av värdens arbetslaster (se vardbackup).
type Backuper interface {
	Start(ctx context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error)
	Status() agentapi.BackupStatus
}

// WithBackup tar emot POST /v1/backup, som startar en backup av värdens
// arbetslaster till backuplagret, och GET /v1/backup med den senaste
// backupens tillstånd (se ADR 0014).
func WithBackup(b Backuper) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("POST /v1/backup", func(w http.ResponseWriter, r *http.Request) {
			var req agentapi.BackupRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid request: " + err.Error()})
				return
			}
			st, err := b.Start(r.Context(), req)
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, vardbackup.ErrBusy) {
					code = http.StatusConflict
				}
				writeJSON(w, code, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("backup startar", "förråd", req.Repository, "planversion", req.PlanVersion, "arbetslaster", len(req.Workloads))
			writeJSON(w, http.StatusAccepted, st)
		})
		mux.HandleFunc("GET /v1/backup", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, b.Status())
		})
		rs, ok := b.(Restorer)
		if !ok {
			return
		}
		mux.HandleFunc("POST /v1/restore", func(w http.ResponseWriter, r *http.Request) {
			var req agentapi.RestoreRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid request: " + err.Error()})
				return
			}
			log.Info("återställning startar", "arbetslast", req.Workload, "ogonblicksbild", req.Snapshot, "mapp", req.Path)
			res, err := rs.Restore(r.Context(), req)
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, vardbackup.ErrBusy) {
					code = http.StatusConflict
				}
				writeJSON(w, code, agentapi.Error{Message: err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, res)
		})
	}
}

// Restorer återställer en arbetslasts data från backup (se vardbackup).
type Restorer interface {
	Restore(ctx context.Context, req agentapi.RestoreRequest) (agentapi.RestoreResult, error)
}

// Handler returnerar API:t. info anropas för varje /v1/info.
func Handler(rt runtime.Runtime, info func() agentapi.HostInfo, log *slog.Logger, opts ...Option) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, info())
	})
	mux.HandleFunc("GET /v1/workloads", func(w http.ResponseWriter, r *http.Request) {
		list, err := rt.List(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		if list == nil {
			list = []agentapi.WorkloadStatus{}
		}
		writeJSON(w, http.StatusOK, list)
	})
	mux.HandleFunc("GET /v1/workloads/{name}", func(w http.ResponseWriter, r *http.Request) {
		s, err := rt.Get(r.Context(), r.PathValue("name"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
	mux.HandleFunc("POST /v1/workloads/{name}/restart", func(w http.ResponseWriter, r *http.Request) {
		rs, ok := rt.(runtime.Restarter)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, agentapi.Error{Message: "the host cannot recreate workloads"})
			return
		}
		st, err := rs.Restart(r.Context(), r.PathValue("name"))
		if err != nil {
			log.Error("uppdatering misslyckades", "arbetslast", r.PathValue("name"), "fel", err)
			writeErr(w, err)
			return
		}
		log.Info("arbetslasten omstartad med ny version", "arbetslast", r.PathValue("name"), "avbild", st.Image)
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("GET /v1/workloads/{name}/logs", func(w http.ResponseWriter, r *http.Request) {
		lr, ok := rt.(runtime.LogReader)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, agentapi.Error{Message: runtime.ErrNoLogs.Error()})
			return
		}
		lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		if lines <= 0 {
			lines = 50
		}
		out, err := lr.Logs(r.Context(), r.PathValue("name"), lines)
		if errors.Is(err, runtime.ErrNoLogs) {
			writeJSON(w, http.StatusNotImplemented, agentapi.Error{Message: err.Error()})
			return
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, agentapi.Logs{Name: r.PathValue("name"), Text: out})
	})
	mux.HandleFunc("PUT /v1/workloads/{name}", func(w http.ResponseWriter, r *http.Request) {
		var wl agentapi.Workload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&wl); err != nil {
			writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid workload: " + err.Error()})
			return
		}
		if wl.Name != r.PathValue("name") {
			writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "the name in the path and in the workload differ"})
			return
		}
		if err := runtime.ValidateName(wl.Name); err != nil {
			writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
			return
		}
		if err := wl.Inbound.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
			return
		}
		// Slutför även om dirigenten tappar anslutningen, så att värden inte
		// lämnas halvvägs.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Minute)
		defer cancel()
		log.Info("tillämpar arbetslast", "namn", wl.Name, "typ", wl.Kind, "image", wl.Image)
		s, err := rt.Apply(ctx, wl)
		if err != nil {
			log.Error("arbetslast misslyckades", "namn", wl.Name, "fel", err)
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
	mux.HandleFunc("DELETE /v1/workloads/{name}", func(w http.ResponseWriter, r *http.Request) {
		log.Info("tar bort arbetslast", "namn", r.PathValue("name"))
		if err := rt.Remove(r.Context(), r.PathValue("name")); err != nil {
			writeErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for _, o := range opts {
		o(mux, log)
	}
	return mux
}

func writeErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	if errors.Is(err, runtime.ErrNotFound) {
		code = http.StatusNotFound
	}
	writeJSON(w, code, agentapi.Error{Message: err.Error()})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// WithFirewall tar emot GET /v1/brandvagg: värdens tabeller i nftables, så
// att dirigenten kan se om någon ändrat brandväggen förbi den (ADR 0022).
func WithFirewall(list func(ctx context.Context) (agentapi.Firewall, error)) Option {
	return func(mux *http.ServeMux, _ *slog.Logger) {
		mux.HandleFunc("GET /v1/brandvagg", func(w http.ResponseWriter, r *http.Request) {
			f, err := list(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, agentapi.Error{Message: err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, f)
		})
	}
}
