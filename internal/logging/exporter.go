package logging

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Record is a log entry as it is buffered on disk.
type Record struct {
	Time  time.Time      `json:"time"`
	Level string         `json:"level"`
	Msg   string         `json:"msg"`
	Attrs map[string]any `json:"attrs,omitempty"`
	// App and Host override the exporter's service name and host name, for
	// entries forwarded from other programs (containers, the journal).
	App  string `json:"app,omitempty"`
	Host string `json:"host,omitempty"`
}

// Settings is where socd is and the certificates for sending there. They are saved
// in the buffer directory so that the export continues after a restart.
type Settings struct {
	// Address is socd's syslog receiver, for example 10.20.0.15:6514.
	Address string `json:"address"`
	// ServerName is the name in socd's server certificate, for example soc.exempel.se.
	ServerName string `json:"serverName"`
	// CA, Cert and Key are PEM: the CA that issued socd's certificate, and
	// the sender's client certificate and key.
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// TLSConfig gives the client's TLS settings.
func (s Settings) TLSConfig() (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(s.CA)) {
		return nil, errors.New("socd: no CA")
	}
	pair, err := tls.X509KeyPair([]byte(s.Cert), []byte(s.Key))
	if err != nil {
		return nil, fmt.Errorf("socd: klientcertifikatet: %w", err)
	}
	return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, ServerName: s.ServerName, MinVersion: tls.VersionTLS12}, nil
}

// Exporter buffers log entries on disk and sends them to socd as syslog
// (RFC 5424, octet counting) over TLS with a client certificate (RFC 5425), which
// socd receives on port 6514. See ADR 0004.
type Exporter struct {
	dir      string
	service  string
	hostname string

	mu       sync.Mutex // protects the spool file and the settings
	settings *Settings
	tls      *tls.Config

	// flushMu lets one flush at a time use the sending file: the timer in Run
	// and the steps that flush at once would otherwise remove it for each
	// other, and send entries twice or lose them.
	flushMu sync.Mutex

	// send keeps the connection to socd open between rounds, so that
	// socd does not log a new connection every ten seconds.
	sendMu sync.Mutex
	conn   *tls.Conn
	addr   string
}

const (
	spoolFile    = "spool.jsonl"
	sendingFile  = "sending.jsonl"
	settingsFile = "socd.json"
	// maxBatch limits how much is sent per connection.
	maxBatch = 5000
)

// NewExporter creates an exporter that buffers in dir. If socd has already
// been set up (Configure) the settings are read from there, otherwise everything is buffered
// until Configure is called.
func NewExporter(dir, service string) (*Exporter, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("skapa loggbuffert: %w", err)
	}
	host, _ := os.Hostname()
	e := &Exporter{dir: dir, service: service, hostname: host}
	b, err := os.ReadFile(filepath.Join(dir, settingsFile))
	if err == nil {
		var s Settings
		if json.Unmarshal(b, &s) == nil {
			if tc, err := s.TLSConfig(); err == nil {
				e.settings, e.tls = &s, tc
			}
		}
	}
	return e, nil
}

// SetHostname changes the name the entries are sent with (default: os.Hostname).
func (e *Exporter) SetHostname(h string) {
	e.mu.Lock()
	e.hostname = h
	e.mu.Unlock()
}

// Configure saves where socd is and starts sending there.
func (e *Exporter) Configure(s Settings) error {
	if _, _, err := net.SplitHostPort(s.Address); err != nil {
		return fmt.Errorf("socd: invalid address %q", s.Address)
	}
	tc, err := s.TLSConfig()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	tmp := filepath.Join(e.dir, settingsFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(e.dir, settingsFile)); err != nil {
		return err
	}
	e.mu.Lock()
	e.settings, e.tls = &s, tc
	e.mu.Unlock()
	e.sendMu.Lock()
	e.closeLocked()
	e.sendMu.Unlock()
	return nil
}

func (e *Exporter) closeLocked() {
	if e.conn != nil {
		_ = e.conn.Close()
		e.conn = nil
	}
}

// Close closes the connection to socd.
func (e *Exporter) Close() {
	e.sendMu.Lock()
	e.closeLocked()
	e.sendMu.Unlock()
}

// alive says whether socd still has the connection open. socd never
// sends anything, so a read that times out means that it is alive.
func alive(c *tls.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
	var b [1]byte
	_, err := c.Read(b[:])
	_ = c.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Configured says whether socd is set up.
func (e *Exporter) Configured() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settings != nil
}

// Write puts an entry in the disk buffer.
func (e *Exporter) Write(r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(e.dir, spoolFile), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(b, '\n'))
	cerr := f.Close()
	return errors.Join(werr, cerr)
}

// Flush sends everything that has been buffered. On error, what did not arrive remains
// until the next attempt. Without settings Flush does nothing.
func (e *Exporter) Flush(ctx context.Context) error {
	e.flushMu.Lock()
	defer e.flushMu.Unlock()
	for {
		more, err := e.flushOnce(ctx)
		if err != nil || !more {
			return err
		}
	}
}

func (e *Exporter) flushOnce(ctx context.Context) (bool, error) {
	e.mu.Lock()
	if e.settings == nil {
		e.mu.Unlock()
		return false, nil
	}
	addr, tc, host := e.settings.Address, e.tls, e.hostname
	sending := filepath.Join(e.dir, sendingFile)
	// An earlier failed attempt remains in sending; send it first.
	if _, err := os.Stat(sending); errors.Is(err, fs.ErrNotExist) {
		err := os.Rename(filepath.Join(e.dir, spoolFile), sending)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			e.mu.Unlock()
			return false, err
		}
	}
	e.mu.Unlock()

	recs, err := readRecords(sending)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(recs) == 0) {
		_ = os.Remove(sending)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	batch := recs
	if len(batch) > maxBatch {
		batch = batch[:maxBatch]
	}
	sent, err := e.send(ctx, addr, tc, host, batch)
	rest := recs[sent:]
	if len(rest) == 0 {
		// Everything arrived; new entries may have come in the meantime.
		return true, os.Remove(sending)
	}
	if werr := writeRecords(sending, rest); werr != nil {
		return false, errors.Join(err, werr)
	}
	return err == nil, err
}

// send sends the entries and gives how many were written.
func (e *Exporter) send(ctx context.Context, addr string, tc *tls.Config, host string, recs []Record) (int, error) {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	if e.conn != nil && (e.addr != addr || !alive(e.conn)) {
		e.closeLocked()
	}
	if e.conn == nil {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: tc}
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		c, err := d.DialContext(dctx, "tcp", addr)
		cancel()
		if err != nil {
			return 0, fmt.Errorf("connect to socd: %w", err)
		}
		e.conn, e.addr = c.(*tls.Conn), addr
	}
	w := bufio.NewWriter(e.conn)
	_ = e.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	for _, r := range recs {
		msg := Format(r, e.service, host)
		if _, err := fmt.Fprintf(w, "%d %s", len(msg), msg); err != nil {
			e.closeLocked()
			return 0, fmt.Errorf("send to socd: %w", err)
		}
	}
	if err := w.Flush(); err != nil {
		e.closeLocked()
		return 0, fmt.Errorf("send to socd: %w", err)
	}
	return len(recs), nil
}

// Run sends the buffer at regular intervals until ctx is cancelled.
func (e *Exporter) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = e.Flush(ctx)
		}
	}
}

func readRecords(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var recs []Record
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for s.Scan() {
		var r Record
		if json.Unmarshal(s.Bytes(), &r) == nil {
			recs = append(recs, r)
		}
	}
	return recs, s.Err()
}

func writeRecords(path string, recs []Record) error {
	var b strings.Builder
	for _, r := range recs {
		j, err := json.Marshal(r)
		if err != nil {
			return err
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Severity gives the syslog level (RFC 5424) for a slog level.
func Severity(level string) int {
	switch strings.ToUpper(level) {
	case "EMERG":
		return 0
	case "ALERT":
		return 1
	case "CRIT":
		return 2
	case "ERROR":
		return 3
	case "WARN", "WARNING":
		return 4
	case "NOTICE":
		return 5
	case "DEBUG":
		return 7
	default:
		return 6
	}
}

// LevelFor gives the level name for a syslog level (0–7).
func LevelFor(sev int) string {
	switch {
	case sev <= 0:
		return "EMERG"
	case sev == 1:
		return "ALERT"
	case sev == 2:
		return "CRIT"
	case sev == 3:
		return "ERROR"
	case sev == 4:
		return "WARN"
	case sev == 5:
		return "NOTICE"
	case sev == 7:
		return "DEBUG"
	default:
		return "INFO"
	}
}

// facility 16 is local0.
const facility = 16

// Format gives the entry as a syslog message according to RFC 5424:
//
//	<PRI>1 TIMESTAMP HOST APP - - - message key=value ...
func Format(r Record, app, host string) string {
	if r.App != "" {
		app = r.App
	}
	if r.Host != "" {
		host = r.Host
	}
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<%d>1 %s %s %s - - - ", facility*8+Severity(r.Level), t.UTC().Format(time.RFC3339Nano),
		header(host, 255), header(app, 48))
	b.WriteString(oneLine(r.Msg))
	keys := make([]string, 0, len(r.Attrs))
	for k := range r.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString(strings.ReplaceAll(oneLine(k), " ", "_"))
		b.WriteByte('=')
		b.WriteString(value(r.Attrs[k]))
	}
	return b.String()
}

// header makes a field in the syslog header valid: printable ASCII without
// spaces, at most max characters, "-" if it is empty.
func header(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('_')
		}
		if b.Len() >= max {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func oneLine(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(strings.TrimRight(s, "\r\n"))
}

func value(v any) string {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case nil:
		return `""`
	default:
		if j, err := json.Marshal(x); err == nil {
			s = string(j)
		} else {
			s = fmt.Sprint(x)
		}
	}
	if s == "" || strings.ContainsAny(s, " \t\r\n\"=") {
		return strconv.Quote(s)
	}
	return s
}
