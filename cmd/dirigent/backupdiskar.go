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
	"github.com/clbi/emergencycompany/internal/services/backuplager"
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
		return "", nil, errors.New("ingen värd är parad")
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
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "ange vilken disk som ska förberedas"})
		return
	}
	if req.Confirm != req.Device {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "bekräfta att allt på " + req.Device + " raderas"})
		return
	}
	if !b.mu.TryLock() {
		writeJSONResponse(w, http.StatusConflict, map[string]string{"error": "en disk förbereds redan"})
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
		return "", errors.New("backuplagret är inte driftsatt än; kör planen klart först")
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
			return fmt.Errorf("backuplagret ser %q, inte %s", st.Disk, label)
		}
		if b.env.Backup != nil {
			applyLagerStatus(b.env.Backup, st)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("disken %s är förberedd men backuplagret ser den inte: %w", label, err)
	}
	if err := b.resticInit(ctx); err != nil {
		return "", fmt.Errorf("disken %s är förberedd men förrådet kunde inte skapas: %w", label, err)
	}
	return label, nil
}

// initRepo skapar förrådet på backupdisken genom backuplagret, med
// dirigentens klientcertifikat och återställningsnyckeln.
func (b *backupDisks) initRepo(ctx context.Context) error {
	env := b.env
	var conn backuplagerConn
	raw, err := os.ReadFile(filepath.Join(env.StateDir, backuplagerFile))
	if err == nil {
		err = json.Unmarshal(raw, &conn)
	}
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	pw, err := env.backupPassword()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ec-restic-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	files := map[string]string{
		"ca.crt":     string(caPEM),
		"klient.pem": env.Secrets.value("socd.klient.dirigent.crt") + "\n" + env.Secrets.value("socd.klient.dirigent.key"),
		"losenord":   pw + "\n",
	}
	for n, v := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600); err != nil {
			return err
		}
	}
	// Backuplagrets certifikat gäller även dess IP-adress, så dirigenten
	// behöver inte företagets DNS.
	repo := "rest:" + conn.URL + "/" + backuplager.RepoName + "/"
	cmd := exec.CommandContext(ctx, "restic", "-r", repo, "--cacert", filepath.Join(dir, "ca.crt"),
		"--tls-client-cert", filepath.Join(dir, "klient.pem"), "--no-cache", "init")
	cmd.Env = append(os.Environ(), "RESTIC_PASSWORD_FILE="+filepath.Join(dir, "losenord"))
	out, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(out), "already") {
		return fmt.Errorf("restic init: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
