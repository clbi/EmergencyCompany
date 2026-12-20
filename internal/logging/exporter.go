package logging

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Record är en loggpost som den buffras på disk.
type Record struct {
	Time  time.Time      `json:"time"`
	Level string         `json:"level"`
	Msg   string         `json:"msg"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

// Exporter buffrar loggposter på disk och skickar dem till socd som
// OTLP/HTTP med JSON-kodning (POST {Endpoint}/v1/logs).
//
// Antagande: socd tar emot OTLP-loggar. Se issue #3 och ADR 0004.
type Exporter struct {
	dir      string
	endpoint string
	service  string
	client   *http.Client

	mu sync.Mutex // skyddar spoolfilen
}

const (
	spoolFile   = "spool.jsonl"
	sendingFile = "sending.jsonl"
)

// NewExporter skapar en exporter som buffrar i dir. endpoint kan vara tom, då
// buffras allt tills SetEndpoint anropas.
func NewExporter(dir, endpoint, service string) (*Exporter, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("skapa loggbuffert: %w", err)
	}
	return &Exporter{
		dir:      dir,
		endpoint: endpoint,
		service:  service,
		client:   &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// SetEndpoint byter adress till socd, till exempel när socd just deployats.
func (e *Exporter) SetEndpoint(endpoint string) {
	e.mu.Lock()
	e.endpoint = endpoint
	e.mu.Unlock()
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

// Flush skickar allt som buffrats. Vid fel ligger posterna kvar till nästa
// försök. Utan endpoint gör Flush ingenting.
func (e *Exporter) Flush(ctx context.Context) error {
	e.mu.Lock()
	endpoint := e.endpoint
	if endpoint == "" {
		e.mu.Unlock()
		return nil
	}
	sending := filepath.Join(e.dir, sendingFile)
	// Ett tidigare misslyckat försök ligger kvar i sending; skicka det först.
	if _, err := os.Stat(sending); errors.Is(err, fs.ErrNotExist) {
		err := os.Rename(filepath.Join(e.dir, spoolFile), sending)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			e.mu.Unlock()
			return err
		}
	}
	e.mu.Unlock()

	recs, err := readRecords(sending)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(recs) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	body, err := json.Marshal(e.otlp(recs))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/logs", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("skicka loggar till socd: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("socd svarade %s", resp.Status)
	}
	return os.Remove(sending)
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

type kv struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func otlpValue(v any) map[string]any {
	switch x := v.(type) {
	case string:
		return map[string]any{"stringValue": x}
	case bool:
		return map[string]any{"boolValue": x}
	case float64:
		return map[string]any{"doubleValue": x}
	case int, int64:
		return map[string]any{"intValue": fmt.Sprint(x)}
	default:
		return map[string]any{"stringValue": fmt.Sprint(x)}
	}
}

func severity(level string) int {
	switch level {
	case "DEBUG":
		return 5
	case "WARN":
		return 13
	case "ERROR":
		return 17
	default:
		return 9
	}
}

func (e *Exporter) otlp(recs []Record) map[string]any {
	logs := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		attrs := make([]kv, 0, len(r.Attrs))
		for k, v := range r.Attrs {
			attrs = append(attrs, kv{Key: k, Value: otlpValue(v)})
		}
		logs = append(logs, map[string]any{
			"timeUnixNano":   strconv.FormatInt(r.Time.UnixNano(), 10),
			"severityNumber": severity(r.Level),
			"severityText":   r.Level,
			"body":           map[string]any{"stringValue": r.Msg},
			"attributes":     attrs,
		})
	}
	return map[string]any{
		"resourceLogs": []any{map[string]any{
			"resource": map[string]any{"attributes": []kv{
				{Key: "service.name", Value: otlpValue(e.service)},
			}},
			"scopeLogs": []any{map[string]any{
				"scope":      map[string]any{"name": "emergencycompany"},
				"logRecords": logs,
			}},
		}},
	}
}
