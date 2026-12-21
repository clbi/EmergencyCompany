package main

// Building the environment from a company.yaml (#154, ADR 0022): the file
// can be on the USB stick, come with the export package or be read in in the
// GUI. The environment repo in a backup is restored as it is and needs none
// of this. The plan then only asks about what is not in the file.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/httpjson"
)

// startFileNames are the files read from the USB stick's EFI partition, the
// one visible when the stick is inserted in an ordinary computer. The first
// that exists is used; foretaget.yaml is the name from before the format got
// English keys.
var startFileNames = []string{company.FileName, company.OldFileName}

// startFileReceipt remembers which start file has already been read in, so it
// is not read in again at the next start (the file stays on the disk).
const startFileReceipt = "startfil.json"

// importFile makes the file the desired environment: a commit on main and answers
// to the plan's questions. What only the conductor knows (the hosts and the
// secrets' names) is taken from the environment and not from the file, and
// answers the file lacks but the plan already has are kept. Fixed fields
// already set to something else require a new installation and stop the read-in.
func (m *envStore) importFile(ctx context.Context, data []byte, kalla string, who company.Author) (string, error) {
	f, err := company.Parse(data)
	if err != nil {
		return "", fmt.Errorf("company.yaml from %s: %w", kalla, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, head, err := m.current(ctx)
	if err != nil {
		return "", err
	}
	answers := m.env.answers()
	for _, fl := range company.Answers {
		v := fl.Get(f)
		if fl.Fixed && v != "" && answers[fl.Question] != "" && answers[fl.Question] != v {
			return "", fmt.Errorf("%s is already %q in this environment and cannot become %q without a new installation", fl.Path, answers[fl.Question], v)
		}
	}
	next := f.Copy()
	for _, fl := range company.Answers {
		if fl.Get(next) == "" && answers[fl.Question] != "" {
			next.SetAnswers(map[string]string{fl.Question: answers[fl.Question]})
		}
	}
	next.Hosts, next.Secrets = cur.Hosts, cur.Secrets
	b, err := next.Marshal()
	if err != nil {
		return "", err
	}
	if _, err := company.Parse(b); err != nil {
		return "", err
	}
	if head != "" && company.Equal(cur, next) {
		return head, nil
	}
	msg := "Load company.yaml from " + kalla
	if changes := company.Diff(cur, next); len(changes) > 0 {
		msg += "\n\n" + strings.TrimSpace(company.CommitMessage(changes))
	}
	c, err := m.repo.CommitOnto(ctx, company.Branch, head, b, who, msg, m.now())
	if err != nil {
		return "", err
	}
	// The plan's questions not asked yet get the answer directly. The rest is
	// handled by the reconciliation, as usual when main changes.
	if p, ok := m.eng.(interface{ Preset(map[string]string) }); ok {
		p.Preset(next.AnswersInFile())
	}
	m.log.Info("company.yaml read in", "source", kalla, "commit", c[:12], "author", who.Name)
	m.Kick()
	m.KickRemote()
	return c, nil
}

// importStartFile reads in company.yaml from the USB stick once, when the
// conductor starts after the installation.
func (m *envStore) importStartFile(ctx context.Context) {
	read := m.usbFile
	if read == nil {
		read = readESPFile
	}
	data, err := read(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		m.log.Warn("company.yaml on the USB stick could not be read", "error", err)
		return
	}
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:])
	kvitto := filepath.Join(m.env.StateDir, startFileReceipt)
	var k struct {
		SHA256 string `json:"sha256"`
	}
	if b, err := os.ReadFile(kvitto); err == nil && json.Unmarshal(b, &k) == nil && k.SHA256 == id {
		return
	}
	if _, err := m.importFile(ctx, data, "the USB stick", conductorAuthor); err != nil {
		// The error raises an alert in socd; the file is not read in again until it has changed.
		m.log.Error("company.yaml on the USB stick could not be read in", "error", err)
	}
	k.SHA256 = id
	b, _ := json.Marshal(k)
	if err := os.WriteFile(kvitto, b, 0o600); err != nil {
		m.log.Warn("the start file's receipt could not be saved", "error", err)
	}
}

// espType is the EFI system partition's GPT type.
const espType = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

// readESPFile reads company.yaml from the EFI partition.
func readESPFile(ctx context.Context) ([]byte, error) {
	var data []byte
	found := false
	err := withESP(ctx, func(dir string) (bool, error) {
		b, err := readFirst(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		data, found = b, true
		return true, err
	})
	if err == nil && !found {
		err = fs.ErrNotExist
	}
	return data, err
}

// withESP calls f with each EFI partition's directory until f is done. The
// installation copies the whole USB stick to the disk, so a file put on the
// stick is also on the installed machine's EFI partition.
func withESP(ctx context.Context, f func(dir string) (done bool, err error)) error {
	out, err := exec.CommandContext(ctx, "lsblk", "-nlo", "PATH,PARTTYPE,MOUNTPOINT").Output()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[1], espType) {
			continue
		}
		if len(fields) >= 3 {
			if done, err := f(fields[2]); done || err != nil {
				return err
			}
			continue
		}
		mnt, err := os.MkdirTemp("", "ec-esp-*")
		if err != nil {
			return err
		}
		if err := exec.CommandContext(ctx, "mount", "-o", "ro", fields[0], mnt).Run(); err != nil {
			_ = os.Remove(mnt)
			continue
		}
		done, err := f(mnt)
		_ = exec.CommandContext(context.WithoutCancel(ctx), "umount", mnt).Run()
		_ = os.Remove(mnt)
		if done || err != nil {
			return err
		}
	}
	return nil
}

// readFirst reads the first of startFileNames that exists in dir.
func readFirst(dir string) ([]byte, error) {
	for _, n := range startFileNames {
		if b, err := readSmall(filepath.Join(dir, n)); !errors.Is(err, fs.ErrNotExist) {
			return b, err
		}
	}
	return nil, fs.ErrNotExist
}

// maxFile is the largest company.yaml read in.
const maxFile = 4 << 20

func readSmall(path string) ([]byte, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = errors.New("the file is too large")
	}
	return b, err
}

// importFileAPI: POST /api/miljo/fil reads in a company.yaml from the GUI.
func (m *envStore) importFileAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("POST /api/miljo/fil", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFile))
		if err != nil {
			httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "the file is too large"})
			return
		}
		c, err := m.importFile(r.Context(), data, "the GUI", m.author(user(r)))
		if err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, map[string]string{"commit": c})
	})
}
