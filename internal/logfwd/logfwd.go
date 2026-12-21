// Package logfwd läser loggarna från värdens containrar och från systemets
// journal och lägger dem i en logging.Exporter, som skickar dem till socd.
// Så hamnar även loggar från program vi inte byggt själva (Mattermost,
// Postgres, sshd, kärnan) i socd (ADR 0004).
package logfwd

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/logging"
)

// Forwarder följer loggar och skriver dem till Exporter.
type Forwarder struct {
	Exporter *logging.Exporter
	// Podman är containerprogrammet; tomt stänger av containerloggarna.
	Podman string
	// Prefix väljer vilka containrar som följs (standard "ec-").
	Prefix string
	// Journal slår på systemjournalen (journalctl).
	Journal bool
	// StateDir håller var läsningen kom till, så att inget skickas två gånger
	// efter omstart.
	StateDir string
	Log      *slog.Logger
	// Interval är hur ofta containerlistan läses (standard 5 s).
	Interval time.Duration

	mu        sync.Mutex
	following map[string]bool
	since     map[string]time.Time
	dirty     bool
}

const stateFile = "loggpositioner.json"

// Run följer loggarna tills ctx avbryts.
func (f *Forwarder) Run(ctx context.Context) {
	if f.Log == nil {
		f.Log = slog.New(slog.DiscardHandler)
	}
	if f.Prefix == "" {
		f.Prefix = "ec-"
	}
	if f.Interval == 0 {
		f.Interval = 5 * time.Second
	}
	f.following = map[string]bool{}
	f.since = map[string]time.Time{}
	if b, err := os.ReadFile(filepath.Join(f.StateDir, stateFile)); err == nil {
		_ = json.Unmarshal(b, &f.since)
	}
	if f.Journal {
		go f.journal(ctx)
	}
	t := time.NewTicker(f.Interval)
	defer t.Stop()
	for {
		if f.Podman != "" {
			f.scan(ctx)
		}
		f.save()
		select {
		case <-ctx.Done():
			f.save()
			return
		case <-t.C:
		}
	}
}

func (f *Forwarder) save() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.dirty || f.StateDir == "" {
		return
	}
	b, _ := json.Marshal(f.since)
	tmp := filepath.Join(f.StateDir, stateFile+".tmp")
	if os.WriteFile(tmp, b, 0o600) == nil && os.Rename(tmp, filepath.Join(f.StateDir, stateFile)) == nil {
		f.dirty = false
	}
}

// scan startar en läsare för varje körande container som inte redan följs.
func (f *Forwarder) scan(ctx context.Context) {
	out, err := exec.CommandContext(ctx, f.Podman, "ps", "--format", "{{.Names}}").Output()
	if err != nil {
		f.Log.Warn("cannot list containers for logging", "error", err)
		return
	}
	for _, name := range strings.Fields(string(out)) {
		if !strings.HasPrefix(name, f.Prefix) {
			continue
		}
		f.mu.Lock()
		busy := f.following[name]
		f.following[name] = true
		since := f.since[name]
		f.mu.Unlock()
		if !busy {
			go f.follow(ctx, name, since)
		}
	}
}

// follow läser en containers logg tills containern stannar.
func (f *Forwarder) follow(ctx context.Context, name string, since time.Time) {
	defer func() {
		f.mu.Lock()
		delete(f.following, name)
		f.mu.Unlock()
	}()
	args := []string{"logs", "-f", "-t"}
	if !since.IsZero() {
		args = append(args, "--since", since.Format(time.RFC3339Nano))
	}
	cmd := exec.CommandContext(ctx, f.Podman, append(args, name)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	cmd.Stderr = cmd.Stdout // podman skriver containerns stderr till stderr
	if err := cmd.Start(); err != nil {
		f.Log.Warn("cannot read the container's log", "container", name, "error", err)
		return
	}
	f.read(name, since, stdout)
	_ = cmd.Wait()
}

func (f *Forwarder) read(name string, since time.Time, r io.Reader) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64*1024), 1024*1024)
	for s.Scan() {
		rec, ok := ParseContainerLine(s.Text())
		if !ok || !rec.Time.After(since) {
			continue
		}
		since = rec.Time
		rec.App = name
		if err := f.Exporter.Write(rec); err != nil {
			f.Log.Warn("cannot buffer log", "error", err)
		}
		f.mu.Lock()
		f.since[name] = since
		f.dirty = true
		f.mu.Unlock()
	}
}

// ParseContainerLine tolkar en rad från `podman logs -t`: tidsstämpel och
// sedan raden. JSON-rader (våra tjänster, Mattermost) ger nivå, meddelande
// och fält; annan text blir meddelandet, med nivå gissad ur texten.
func ParseContainerLine(line string) (logging.Record, bool) {
	ts, rest, ok := strings.Cut(line, " ")
	if !ok {
		return logging.Record{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return logging.Record{}, false
	}
	rec := logging.Record{Time: t, Level: "INFO", Msg: rest}
	var m map[string]any
	if strings.HasPrefix(rest, "{") && json.Unmarshal([]byte(rest), &m) == nil {
		rec.Attrs = map[string]any{}
		for k, v := range m {
			switch strings.ToLower(k) {
			case "level", "lvl", "severity":
				rec.Level = normLevel(strings.ToUpper(strings.TrimSpace(toString(v))))
			case "msg", "message":
				rec.Msg = toString(v)
			case "time", "timestamp", "ts":
			default:
				rec.Attrs[k] = v
			}
		}
		return rec, true
	}
	rec.Level = guessLevel(rest)
	return rec, true
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func normLevel(l string) string {
	switch l {
	case "FATAL", "PANIC", "CRITICAL":
		return "CRIT"
	case "WARNING":
		return "WARN"
	case "ERR":
		return "ERROR"
	case "TRACE":
		return "DEBUG"
	case "":
		return "INFO"
	}
	return l
}

// guessLevel känner igen vanliga nivåord i början av rader, till exempel
// Postgres "ERROR:" och "FATAL:".
func guessLevel(s string) string {
	head := s
	if len(head) > 80 {
		head = head[:80]
	}
	// logfmt, till exempel Go:s slog-textformat (socd).
	if i := strings.Index(head, "level="); i >= 0 {
		l, _, _ := strings.Cut(head[i+len("level="):], " ")
		return normLevel(strings.ToUpper(strings.Trim(l, `"`)))
	}
	for _, w := range []struct{ word, level string }{
		{"PANIC", "CRIT"}, {"FATAL", "CRIT"}, {"ERROR", "ERROR"}, {"WARNING", "WARN"}, {"WARN", "WARN"},
	} {
		if strings.Contains(head, w.word+":") || strings.Contains(head, "["+w.word+"]") || strings.Contains(head, " "+w.word+" ") {
			return w.level
		}
	}
	return "INFO"
}

// journal följer systemjournalen. journalctl sparar själv var den kom till.
func (f *Forwarder) journal(ctx context.Context) {
	for {
		args := []string{"-f", "-o", "json", "--no-tail"}
		if f.StateDir != "" {
			args = append(args, "--cursor-file", filepath.Join(f.StateDir, "journal.cursor"))
		}
		cmd := exec.CommandContext(ctx, "journalctl", args...)
		stdout, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			f.Log.Warn("cannot read the journal", "error", err)
		} else {
			s := bufio.NewScanner(stdout)
			s.Buffer(make([]byte, 64*1024), 4*1024*1024)
			for s.Scan() {
				if rec, ok := ParseJournal(s.Bytes(), os.Getpid()); ok {
					_ = f.Exporter.Write(rec)
				}
			}
			_ = cmd.Wait()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// ParseJournal tolkar en post från `journalctl -o json`. Poster från
// containrar (som följs via podman) och från det egna programmet (som
// skickar sina loggar själv) hoppas över.
func ParseJournal(b []byte, ownPID int) (logging.Record, bool) {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return logging.Record{}, false
	}
	str := func(k string) string {
		switch v := m[k].(type) {
		case string:
			return v
		case []any: // binära fält kommer som en lista med byte
			bs := make([]byte, 0, len(v))
			for _, x := range v {
				if n, ok := x.(float64); ok {
					bs = append(bs, byte(n))
				}
			}
			return string(bs)
		}
		return ""
	}
	if str("CONTAINER_NAME") != "" || str("_PID") == strconv.Itoa(ownPID) {
		return logging.Record{}, false
	}
	msg := str("MESSAGE")
	if msg == "" {
		return logging.Record{}, false
	}
	rec := logging.Record{Msg: msg, Level: "INFO", App: str("SYSLOG_IDENTIFIER")}
	if rec.App == "" {
		rec.App = str("_COMM")
	}
	if p, err := strconv.Atoi(str("PRIORITY")); err == nil {
		rec.Level = logging.LevelFor(p)
	}
	if us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		rec.Time = time.UnixMicro(us)
	} else {
		rec.Time = time.Now()
	}
	if u := str("_SYSTEMD_UNIT"); u != "" {
		rec.Attrs = map[string]any{"unit": u}
	}
	return rec, true
}
