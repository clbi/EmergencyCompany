// Package vardagent is the host agent's API server. It takes jobs from
// the conductor over mutual TLS and runs them with a runtime.
package hostagent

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
	"github.com/clbi/emergencycompany/internal/hostbackup"
	"github.com/clbi/emergencycompany/internal/media"
	"github.com/clbi/emergencycompany/internal/netconfig"
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/runtime"
)

// Option changes the API.
type Option func(*http.ServeMux, *slog.Logger)

// WithLogging accepts PUT /v1/logging, where the host should send its logs.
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
			log.Info("sending logs to socd", "address", l.Address, "name", l.ServerName)
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithReboot accepts POST /v1/reboot, which the conductor uses in the
// maintenance window when an update needs a restart (ADR 0021).
func WithReboot(reboot func(context.Context) error) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("POST /v1/reboot", func(w http.ResponseWriter, r *http.Request) {
			log.Warn("restarting at the conductor's request")
			if err := reboot(r.Context()); err != nil {
				writeJSON(w, http.StatusInternalServerError, agentapi.Error{Message: "cannot restart: " + err.Error()})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithImages accepts POST /v1/images/pull: the host looks for new versions of
// its container images now instead of waiting for the night (ADR 0033). Nothing
// is restarted.
func WithImages(u *ImageUpdater) Option {
	return func(mux *http.ServeMux, _ *slog.Logger) {
		if u == nil {
			return
		}
		mux.HandleFunc("POST /v1/images/pull", func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Minute)
			defer cancel()
			images, pending, err := u.PullAsked(ctx)
			res := agentapi.PullResult{Pending: pending, Images: images}
			if err != nil {
				res.Error = err.Error()
			}
			writeJSON(w, http.StatusOK, res)
		})
	}
}

// WithSecurityUpdates accepts POST /v1/security-updates: the host installs its
// security updates now, in the background, besides the nightly ones (ADR 0039).
func WithSecurityUpdates(start func()) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("POST /v1/security-updates", func(w http.ResponseWriter, _ *http.Request) {
			log.Info("installing security updates at the conductor's request")
			start()
			w.WriteHeader(http.StatusAccepted)
		})
	}
}

// WithProgram accepts PUT /v1/program: our programs from a signed
// release (ADR 0021). The host checks the signature and the version itself,
// installs the programs and calls restart, so that the host agent restarts
// with the new version.
//
// It also accepts PUT /v1/karna: the kernel from the same release (issue #146).
// The host checks the signature itself and puts the kernel in place with boot
// counting; it boots the kernel when the conductor restarts it in the
// maintenance window.
func WithProgram(inst *programupdate.Installer, dir string, restart func()) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		var mu sync.Mutex
		// receive receives the signed file into dir/name.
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
			man, sig, p, ok := receive(w, r, programupdate.Artifact)
			if !ok {
				return
			}
			defer func() { _ = os.Remove(p) }()
			m, err := inst.Install(r.Context(), programupdate.Bundle{Manifest: man, Signature: sig, Programs: p})
			if errors.Is(err, programupdate.ErrNotNewer) {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
				return
			}
			if err != nil {
				log.Error("update failed", "workload", "vardagent", "error", err)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Warn("new programs installed, the host agent restarts", "version", m.Version)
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
			man, sig, p, ok := receive(w, r, programupdate.KernelArtifact)
			if !ok {
				return
			}
			defer func() { _ = os.Remove(p) }()
			kver, err := inst.InstallKernel(r.Context(), man, sig, p)
			if errors.Is(err, programupdate.ErrOlder) {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
				return
			}
			if err != nil {
				log.Error("update failed", "workload", "kernel", "error", err)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Warn("new kernel installed, started in the maintenance window", "kernel", kver)
			writeJSON(w, http.StatusOK, agentapi.KernelResult{Kernel: kver})
		})
	}
}

// WithCCCP accepts PUT /v1/cccp, where the host should send its CCCP reports.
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
			log.Info("sending CCCP reports", "server", c.Server)
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithMedia accepts PUT and GET /v1/media/{name}: installation media that
// are downloaded and unpacked on the host.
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
			log.Info("preparing media", "name", st.Name, "source", st.Source)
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

// WithDisks accepts GET /v1/disks and POST /v1/disks/prepare: the host's
// USB disks and preparation of backup disks (ADR 0014).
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
			log.Warn("preparing backup disk, the disk is erased", "device", p.Device, "label", p.Label)
			if err := backupdisk.Prepare(r.Context(), run, p.Device, p.Label); err != nil {
				log.Warn("the backup disk could not be prepared", "device", p.Device, "error", err)
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("backup disk prepared", "device", p.Device, "disk", p.Label)
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// Backuper backs up the host's workloads (see vardbackup).
type Backuper interface {
	Start(ctx context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error)
	Status() agentapi.BackupStatus
}

// WithBackup accepts POST /v1/backup, which starts a backup of the host's
// workloads to the backup store, and GET /v1/backup with the latest
// backup's state (see ADR 0014).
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
				if errors.Is(err, hostbackup.ErrBusy) {
					code = http.StatusConflict
				}
				writeJSON(w, code, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("backup starting", "repository", req.Repository, "plan_version", req.PlanVersion, "workloads", len(req.Workloads))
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
			log.Info("restore starting", "workload", req.Workload, "snapshot", req.Snapshot, "folder", req.Path)
			res, err := rs.Restore(r.Context(), req)
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, hostbackup.ErrBusy) {
					code = http.StatusConflict
				}
				writeJSON(w, code, agentapi.Error{Message: err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, res)
		})
	}
}

// Restorer restores a workload's data from backup (see vardbackup).
type Restorer interface {
	Restore(ctx context.Context, req agentapi.RestoreRequest) (agentapi.RestoreResult, error)
}

// Handler returns the API. info is called for every /v1/info.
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
		restart := rs.Restart
		if r.URL.Query().Get("pull") != "" {
			up, ok := rt.(runtime.Updater)
			if !ok {
				writeJSON(w, http.StatusNotImplemented, agentapi.Error{Message: "the host cannot pull images"})
				return
			}
			restart = up.Update
		}
		// Finish even if the conductor drops the connection.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Minute)
		defer cancel()
		st, err := restart(ctx, r.PathValue("name"))
		if err != nil {
			log.Error("update failed", "workload", r.PathValue("name"), "error", err)
			writeErr(w, err)
			return
		}
		log.Info("the workload restarted with a new version", "workload", r.PathValue("name"), "image", st.Image)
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
		// Finish even if the conductor drops the connection, so that the host is not
		// left halfway.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Minute)
		defer cancel()
		log.Info("applying workload", "name", wl.Name, "kind", wl.Kind, "image", wl.Image)
		s, err := rt.Apply(ctx, wl)
		if err != nil {
			log.Error("workload failed", "name", wl.Name, "error", err)
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s)
	})
	mux.HandleFunc("DELETE /v1/workloads/{name}", func(w http.ResponseWriter, r *http.Request) {
		log.Info("removing workload", "name", r.PathValue("name"))
		if err := rt.Remove(r.Context(), r.PathValue("name")); err != nil {
			writeErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// The data a removed workload left behind, for a service that has moved to
	// another host (ADR 0024).
	mux.HandleFunc("DELETE /v1/workloads/{name}/data", func(w http.ResponseWriter, r *http.Request) {
		p, ok := rt.(runtime.DataPurger)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, agentapi.Error{Message: "the host cannot delete workload data"})
			return
		}
		log.Info("deleting the data of a removed workload", "name", r.PathValue("name"))
		if err := p.PurgeData(r.Context(), r.PathValue("name")); err != nil {
			writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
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

// WithFirewall accepts GET /v1/brandvagg: the host's tables in nftables, so
// that the conductor can see whether someone changed the firewall behind its back (ADR 0022).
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

// WithGuard accepts PUT /v1/guard: who may connect straight to the web
// services, past the web application firewall (ADR 0035).
func WithGuard(set func(ctx context.Context, g agentapi.Guard) error) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("PUT /v1/guard", func(w http.ResponseWriter, r *http.Request) {
			var g agentapi.Guard
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&g); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid guard: " + err.Error()})
				return
			}
			if err := set(context.WithoutCancel(r.Context()), g); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: err.Error()})
				return
			}
			log.Info("the guard for the web services is set", "addresses", len(g.Addresses))
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// WithInternetTest accepts POST /v1/internet-test: the host tests its way out
// to the internet through a card (ADR 0031).
func WithInternetTest(test func(ctx context.Context, wan string) agentapi.InternetTest) Option {
	return func(mux *http.ServeMux, _ *slog.Logger) {
		mux.HandleFunc("POST /v1/internet-test", func(w http.ResponseWriter, r *http.Request) {
			var req agentapi.InternetTestRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.WAN == "" {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid request: the network card to test is missing"})
				return
			}
			writeJSON(w, http.StatusOK, test(r.Context(), req.WAN))
		})
	}
}

// NetworkManager changes the host's network settings (netconfig.Manager).
type NetworkManager interface {
	Current() (netconfig.Network, error)
	NICs() ([]netconfig.NIC, error)
	Check(n netconfig.Network) error
	Apply(ctx context.Context, n netconfig.Network, keep time.Duration) error
	Confirm() error
	Revert(ctx context.Context) error
	Pending() *netconfig.Pending
}

// networkDelay lets the answer to the conductor out before the address changes.
var networkDelay = time.Second

// WithNetwork accepts /v1/network: the conductor reads and changes the host's
// network settings. A change that the conductor does not confirm on the new
// address is undone by the host itself (ADR 0036).
func WithNetwork(m NetworkManager) Option {
	return func(mux *http.ServeMux, log *slog.Logger) {
		mux.HandleFunc("GET /v1/network", func(w http.ResponseWriter, _ *http.Request) {
			n, err := m.Current()
			if err != nil {
				writeErr(w, err)
				return
			}
			cards, err := m.NICs()
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, agentapi.NetworkStatus{Network: n, Cards: cards, Pending: m.Pending()})
		})
		mux.HandleFunc("PUT /v1/network", func(w http.ResponseWriter, r *http.Request) {
			var req agentapi.NetworkRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, agentapi.Error{Message: "invalid request: " + err.Error()})
				return
			}
			if err := m.Check(req.Network); err != nil {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
				return
			}
			keep := min(max(time.Duration(req.KeepSeconds)*time.Second, 30*time.Second), 15*time.Minute)
			w.WriteHeader(http.StatusAccepted)
			ctx := context.WithoutCancel(r.Context())
			time.AfterFunc(networkDelay, func() {
				if err := m.Apply(ctx, req.Network, keep); err != nil {
					log.Error("the network settings could not be changed", "error", err)
				}
			})
		})
		mux.HandleFunc("POST /v1/network/confirm", func(w http.ResponseWriter, _ *http.Request) {
			if err := m.Confirm(); err != nil {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: err.Error()})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		mux.HandleFunc("POST /v1/network/revert", func(w http.ResponseWriter, r *http.Request) {
			if m.Pending() == nil {
				writeJSON(w, http.StatusConflict, agentapi.Error{Message: netconfig.ErrNotPending.Error()})
				return
			}
			w.WriteHeader(http.StatusAccepted)
			ctx := context.WithoutCancel(r.Context())
			time.AfterFunc(networkDelay, func() {
				if err := m.Revert(ctx); err != nil && !errors.Is(err, netconfig.ErrNotPending) {
					log.Error("the old network settings could not be put back", "error", err)
				}
			})
		})
	}
}
