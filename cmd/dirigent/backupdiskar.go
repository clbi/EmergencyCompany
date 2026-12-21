package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// backupDisksFile minns den senaste backupdiskens nummer, så att en ny disk
// aldrig får samma etikett som en som ligger utanför huset.
const backupDisksFile = "backupdiskar.json"

type backupDisksState struct {
	Last int `json:"last"`
}

// backupDisks förbereder nya backupdiskar i backupvärden (ADR 0014).
type backupDisks struct {
	env *Env
	mu  sync.Mutex // en förberedelse i taget
	// resticInit skapar förrådet på den nya disken; byts ut i testerna.
	resticInit func(ctx context.Context) error
	// wait är hur länge dirigenten väntar på att backuplagret ser disken.
	wait time.Duration
}

func (env *Env) backupDisksAPI() http.Handler {
	b := &backupDisks{env: env, wait: time.Minute}
	b.resticInit = b.initRepo
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/backup/diskar", b.list)
	mux.HandleFunc("POST /api/backup/diskar", b.prepare)
	return mux
}

// backupHost är backupvärden: routervärden, där backuplagret körs.
func (env *Env) backupHost() (string, *agentapi.Client, error) {
	hs := env.Hosts.List()
	if len(hs) == 0 {
		return "", nil, errors.New("no host is paired")
	}
	c, err := env.Hosts.Client(hs[0].Name)
	return hs[0].Name, c, err
}

func (b *backupDisks) nextLabel() (string, int, error) {
	var st backupDisksState
	if raw, err := os.ReadFile(filepath.Join(b.env.StateDir, backupDisksFile)); err == nil {
		if err := json.Unmarshal(raw, &st); err != nil {
			return "", 0, err
		}
	}
	return fmt.Sprintf("EC-BACKUP-%d", st.Last+1), st.Last + 1, nil
}

func (b *backupDisks) list(w http.ResponseWriter, r *http.Request) {
	host, c, err := b.env.backupHost()
	if err != nil {
		writeJSONResponse(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	disks, err := c.Disks(r.Context())
	if err != nil {
		writeJSONResponse(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	next, _, err := b.nextLabel()
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, lagerErr := os.Stat(filepath.Join(b.env.StateDir, backuplagerFile))
	writeJSONResponse(w, http.StatusOK, map[string]any{"host": host, "disks": disks, "next": next, "lager": lagerErr == nil})
}

type prepareRequest struct {
	Device string `json:"device"`
	// Confirm måste vara samma som Device: teknikern har bekräftat att allt
	// på disken raderas.
	Confirm string `json:"confirm"`
}

func (b *backupDisks) prepare(w http.ResponseWriter, r *http.Request) {
	var req prepareRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.Device == "" {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "say which disk to prepare"})
		return
	}
	if req.Confirm != req.Device {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "confirm that everything on " + req.Device + " is erased"})
		return
	}
	if !b.mu.TryLock() {
		writeJSONResponse(w, http.StatusConflict, map[string]string{"error": "a disk is already being prepared"})
		return
	}
	defer b.mu.Unlock()
	label, err := b.run(r.Context(), req.Device)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]string{"label": label})
}

// run formaterar disken på backupvärden, väntar tills backuplagret ser den
// och skapar förrådet med återställningsnyckeln.
func (b *backupDisks) run(ctx context.Context, device string) (string, error) {
	if _, err := os.Stat(filepath.Join(b.env.StateDir, backuplagerFile)); err != nil {
		return "", errors.New("the backup store is not deployed yet; finish the plan first")
	}
	_, c, err := b.env.backupHost()
	if err != nil {
		return "", err
	}
	label, n, err := b.nextLabel()
	if err != nil {
		return "", err
	}
	if err := c.PrepareDisk(ctx, agentapi.PrepareDisk{Device: device, Label: label}); err != nil {
		return "", err
	}
	if err := writeJSONFile(filepath.Join(b.env.StateDir, backupDisksFile), backupDisksState{Last: n}); err != nil {
		return "", err
	}
	var conn backuplagerConn
	raw, err := os.ReadFile(filepath.Join(b.env.StateDir, backuplagerFile))
	if err == nil {
		err = json.Unmarshal(raw, &conn)
	}
	if err != nil {
		return "", err
	}
	if err := waitFor(ctx, b.wait, func() error {
		st, err := b.env.lagerStatus(conn)
		if err != nil {
			return err
		}
		if st.Disk != label {
			return fmt.Errorf("the backup store sees %q, not %s", st.Disk, label)
		}
		if b.env.Backup != nil {
			applyLagerStatus(b.env.Backup, st)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("the disk %s is prepared but the backup store does not see it: %w", label, err)
	}
	if err := b.resticInit(ctx); err != nil {
		return "", fmt.Errorf("the disk %s is prepared but the repository could not be created: %w", label, err)
	}
	return label, nil
}

// initRepo skapar förrådet på backupdisken genom backuplagret, med
// dirigentens klientcertifikat och återställningsnyckeln.
func (b *backupDisks) initRepo(ctx context.Context) error {
	return b.env.withRestic(ctx, func(repo string, environ, flags []string) error {
		cmd := exec.CommandContext(ctx, "restic", append(append([]string{"-r", repo}, flags...), "init")...)
		cmd.Env = append(os.Environ(), environ...)
		out, err := cmd.CombinedOutput()
		if err != nil && !strings.Contains(string(out), "already") {
			return fmt.Errorf("restic init: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}
