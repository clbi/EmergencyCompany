package main

// Att bygga upp miljön från en foretaget.yaml (#154, ADR 0022): filen kan
// ligga på USB-minnet, följa med i exportpaketet eller läsas in i GUI:t.
// Miljörepot i en backup återställs som det är och behöver inget av det här.
// Planen frågar sedan bara om det som inte står i filen.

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

	"github.com/clbi/emergencycompany/internal/miljo"
)

// startfilNamn är filen som läses från USB-minnets EFI-partition, den som
// syns när minnet sätts in i en vanlig dator.
const startfilNamn = "foretaget.yaml"

// startfilKvitto minns vilken startfil som redan lästs in, så att den inte
// läses in igen vid nästa start (filen ligger kvar på disken).
const startfilKvitto = "startfil.json"

// lasIn gör filen till den önskade miljön: en commit på main och svar till
// planens frågor. Det som bara dirigenten vet (värdarna och hemligheternas
// namn) tas från miljön och inte från filen, och svar som filen saknar men
// planen redan har behålls. Fasta fält som redan är satta till något annat
// kräver en ny installation och stoppar inläsningen.
func (m *miljoStore) lasIn(ctx context.Context, data []byte, kalla string, who miljo.Forfattare) (string, error) {
	f, err := miljo.Parse(data)
	if err != nil {
		return "", fmt.Errorf("foretaget.yaml from %s: %w", kalla, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, head, err := m.current(ctx)
	if err != nil {
		return "", err
	}
	var answers map[string]string
	if m.env.Answers != nil {
		answers = m.env.Answers()
	}
	for _, fl := range miljo.Svar {
		v := fl.Get(f)
		if fl.Fast && v != "" && answers[fl.Fraga] != "" && answers[fl.Fraga] != v {
			return "", fmt.Errorf("%s is already %q in this environment and cannot become %q without a new installation", fl.Sokvag, answers[fl.Fraga], v)
		}
	}
	next := f.Kopia()
	for _, fl := range miljo.Svar {
		if fl.Get(next) == "" && answers[fl.Fraga] != "" {
			next.SattSvar(map[string]string{fl.Fraga: answers[fl.Fraga]})
		}
	}
	next.Varder, next.Hemligheter = cur.Varder, cur.Hemligheter
	b, err := next.Marshal()
	if err != nil {
		return "", err
	}
	if _, err := miljo.Parse(b); err != nil {
		return "", err
	}
	if head != "" && miljo.Lika(cur, next) {
		return head, nil
	}
	msg := "Load foretaget.yaml from " + kalla
	if changes := miljo.Diff(cur, next); len(changes) > 0 {
		msg += "\n\n" + strings.TrimSpace(miljo.Meddelande(changes))
	}
	c, err := m.repo.CommitOnto(ctx, miljo.Gren, head, b, who, msg, m.now())
	if err != nil {
		return "", err
	}
	// Planens frågor som inte ställts än får svaret direkt. Resten sköter
	// avstämningen, som vanligt när main ändras.
	if p, ok := m.eng.(interface{ Preset(map[string]string) }); ok {
		p.Preset(next.SvarIFilen())
	}
	m.log.Info("foretaget.yaml read in", "source", kalla, "commit", c[:12], "author", who.Namn)
	m.Kick()
	m.KickRemote()
	return c, nil
}

// importStartfil läser in foretaget.yaml från USB-minnet en gång, när
// dirigenten startar efter installationen.
func (m *miljoStore) importStartfil(ctx context.Context) {
	read := m.usbFil
	if read == nil {
		read = readESPFile
	}
	data, err := read(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		m.log.Warn("foretaget.yaml on the USB stick could not be read", "error", err)
		return
	}
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:])
	kvitto := filepath.Join(m.env.StateDir, startfilKvitto)
	var k struct {
		SHA256 string `json:"sha256"`
	}
	if b, err := os.ReadFile(kvitto); err == nil && json.Unmarshal(b, &k) == nil && k.SHA256 == id {
		return
	}
	if _, err := m.lasIn(ctx, data, "the USB stick", dirigentenForfattare); err != nil {
		// Felet larmas i socd; filen läses inte in igen förrän den ändrats.
		m.log.Error("foretaget.yaml on the USB stick could not be read in", "error", err)
	}
	k.SHA256 = id
	b, _ := json.Marshal(k)
	if err := os.WriteFile(kvitto, b, 0o600); err != nil {
		m.log.Warn("the start file's receipt could not be saved", "error", err)
	}
}

// espType är EFI-systempartitionens GPT-typ.
const espType = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

// readESPFile läser foretaget.yaml från EFI-partitionen. Installationen
// kopierar hela USB-minnet till disken, så filen som lades på minnet finns
// också på den installerade maskinens EFI-partition.
func readESPFile(ctx context.Context) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "lsblk", "-nlo", "PATH,PARTTYPE,MOUNTPOINT").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.EqualFold(f[1], espType) {
			continue
		}
		if len(f) >= 3 {
			if b, err := readSmall(filepath.Join(f[2], startfilNamn)); !errors.Is(err, fs.ErrNotExist) {
				return b, err
			}
			continue
		}
		mnt, err := os.MkdirTemp("", "ec-esp-*")
		if err != nil {
			return nil, err
		}
		if err := exec.CommandContext(ctx, "mount", "-o", "ro", f[0], mnt).Run(); err != nil {
			_ = os.Remove(mnt)
			continue
		}
		b, rerr := readSmall(filepath.Join(mnt, startfilNamn))
		_ = exec.CommandContext(context.WithoutCancel(ctx), "umount", mnt).Run()
		_ = os.Remove(mnt)
		if !errors.Is(rerr, fs.ErrNotExist) {
			return b, rerr
		}
	}
	return nil, fs.ErrNotExist
}

// maxFil är den största foretaget.yaml som läses in.
const maxFil = 4 << 20

func readSmall(path string) ([]byte, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, maxFil+1))
	if err == nil && len(b) > maxFil {
		err = errors.New("the file is too large")
	}
	return b, err
}

// lasInAPI: POST /api/miljo/fil läser in en foretaget.yaml från GUI:t.
func (m *miljoStore) lasInAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("POST /api/miljo/fil", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFil))
		if err != nil {
			writeJSONResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "the file is too large"})
			return
		}
		c, err := m.lasIn(r.Context(), data, "the GUI", m.author(user(r)))
		if err != nil {
			writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]string{"commit": c})
	})
}
