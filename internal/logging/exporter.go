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

// Record är en loggpost som den buffras på disk.
type Record struct {
	Time  time.Time      `json:"time"`
	Level string         `json:"level"`
	Msg   string         `json:"msg"`
	Attrs map[string]any `json:"attrs,omitempty"`
	// App och Host skriver över exporterns tjänstenamn och värdnamn, för
	// poster som vidarebefordras från andra program (containrar, journalen).
	App  string `json:"app,omitempty"`
	Host string `json:"host,omitempty"`
}

// Settings är var socd finns och certifikaten för att skicka dit. De sparas
// i bufferkatalogen så att exporten fortsätter efter omstart.
type Settings struct {
	// Address är socd:s syslog-mottagning, till exempel 10.20.0.15:6514.
	Address string `json:"address"`
	// ServerName är namnet i socd:s servercertifikat, till exempel soc.exempel.se.
	ServerName string `json:"serverName"`
	// CA, Cert och Key är PEM: CA:n som utfärdat socd:s certifikat, och
	// avsändarens klientcertifikat och nyckel.
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// TLSConfig ger klientens TLS-inställningar.
func (s Settings) TLSConfig() (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(s.CA)) {
		return nil, errors.New("socd: ingen CA")
	}
	pair, err := tls.X509KeyPair([]byte(s.Cert), []byte(s.Key))
	if err != nil {
		return nil, fmt.Errorf("socd: klientcertifikatet: %w", err)
	}
	return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, ServerName: s.ServerName, MinVersion: tls.VersionTLS12}, nil
}

// Exporter buffrar loggposter på disk och skickar dem till socd som syslog
// (RFC 5424, octet counting) över TLS med klientcertifikat (RFC 5425), som
// socd tar emot på port 6514. Se ADR 0004.
type Exporter struct {
	dir      string
	service  string
	hostname string

	mu       sync.Mutex // skyddar spoolfilen och inställningarna
	settings *Settings
	tls      *tls.Config

	// send håller anslutningen till socd öppen mellan omgångarna, så att
	// socd inte loggar en ny anslutning var tionde sekund.
	sendMu sync.Mutex
	conn   *tls.Conn
	addr   string
}

const (
	spoolFile    = "spool.jsonl"
	sendingFile  = "sending.jsonl"
	settingsFile = "socd.json"
	// maxBatch begränsar hur mycket som skickas per anslutning.
	maxBatch = 5000
)

// NewExporter skapar en exporter som buffrar i dir. Om socd redan har
// ställts in (Configure) läses inställningarna därifrån, annars buffras allt
// tills Configure anropas.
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

// SetHostname byter namnet som posterna skickas med (standard: os.Hostname).
func (e *Exporter) SetHostname(h string) {
	e.mu.Lock()
	e.hostname = h
	e.mu.Unlock()
}

// Configure sparar var socd finns och börjar skicka dit.
func (e *Exporter) Configure(s Settings) error {
	if _, _, err := net.SplitHostPort(s.Address); err != nil {
		return fmt.Errorf("socd: ogiltig adress %q", s.Address)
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

// Close stänger anslutningen till socd.
func (e *Exporter) Close() {
	e.sendMu.Lock()
	e.closeLocked()
	e.sendMu.Unlock()
}

// alive säger om socd fortfarande har anslutningen öppen. socd skickar
// aldrig något, så en läsning som tar slut på tid betyder att den lever.
func alive(c *tls.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
	var b [1]byte
	_, err := c.Read(b[:])
	_ = c.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Configured säger om socd är inställt.
func (e *Exporter) Configured() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settings != nil
}

// Write lägger en post i diskbufferten.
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

// Flush skickar allt som buffrats. Vid fel ligger det som inte kom fram kvar
// till nästa försök. Utan inställningar gör Flush ingenting.
func (e *Exporter) Flush(ctx context.Context) error {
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
	// Ett tidigare misslyckat försök ligger kvar i sending; skicka det först.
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
		// Allt kom fram; det kan ha kommit nya poster under tiden.
		return true, os.Remove(sending)
	}
	if werr := writeRecords(sending, rest); werr != nil {
		return false, errors.Join(err, werr)
	}
	return err == nil, err
}

// send skickar posterna och ger hur många som skrevs.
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
			return 0, fmt.Errorf("ansluta till socd: %w", err)
		}
		e.conn, e.addr = c.(*tls.Conn), addr
	}
	w := bufio.NewWriter(e.conn)
	_ = e.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	for _, r := range recs {
		msg := Format(r, e.service, host)
		if _, err := fmt.Fprintf(w, "%d %s", len(msg), msg); err != nil {
			e.closeLocked()
			return 0, fmt.Errorf("skicka till socd: %w", err)
		}
	}
	if err := w.Flush(); err != nil {
		e.closeLocked()
		return 0, fmt.Errorf("skicka till socd: %w", err)
	}
	return len(recs), nil
}

// Run skickar bufferten med jämna mellanrum tills ctx avbryts.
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

// Severity ger syslog-nivån (RFC 5424) för en slog-nivå.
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

// LevelFor ger nivånamnet för en syslog-nivå (0–7).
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

// facility 16 är local0.
const facility = 16

// Format ger posten som ett syslog-meddelande enligt RFC 5424:
//
//	<PRI>1 TIDSSTÄMPEL VÄRD APP - - - meddelande nyckel=värde ...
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

// header gör ett fält i syslog-huvudet giltigt: skrivbar ASCII utan
// mellanslag, högst max tecken, "-" om det är tomt.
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
