package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type sink struct {
	mu     sync.Mutex
	bodies []map[string]any
	fail   bool
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path != "/v1/logs" {
		http.NotFound(w, r)
		return
	}
	if s.fail {
		http.Error(w, "nere", http.StatusServiceUnavailable)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	s.bodies = append(s.bodies, m)
}

func logRecords(t *testing.T, body map[string]any) []any {
	t.Helper()
	rl := body["resourceLogs"].([]any)[0].(map[string]any)
	sl := rl["scopeLogs"].([]any)[0].(map[string]any)
	return sl["logRecords"].([]any)
}

func TestBuffersUntilEndpointThenExports(t *testing.T) {
	s := &sink{}
	srv := httptest.NewServer(s)
	defer srv.Close()

	exp, err := NewExporter(t.TempDir(), "", "dirigent")
	if err != nil {
		t.Fatal(err)
	}
	var local bytes.Buffer
	log := New(Options{Component: "dirigent", Output: &local, Exporter: exp})
	log.WithGroup("steg").Info("startar", "id", "dns", "försök", 1)

	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.bodies) != 0 {
		t.Fatal("skickade utan endpoint")
	}
	if !strings.Contains(local.String(), `"msg":"startar"`) {
		t.Fatalf("lokal logg saknas: %s", local.String())
	}

	exp.SetEndpoint(srv.URL)
	log.Warn("andra")
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.bodies) != 1 {
		t.Fatalf("väntade 1 anrop, fick %d", len(s.bodies))
	}
	recs := logRecords(t, s.bodies[0])
	if len(recs) != 2 {
		t.Fatalf("väntade 2 poster, fick %d", len(recs))
	}
	first := recs[0].(map[string]any)
	attrs := map[string]any{}
	for _, a := range first["attributes"].([]any) {
		m := a.(map[string]any)
		attrs[m["key"].(string)] = m["value"]
	}
	if attrs["steg.id"] == nil || attrs["component"] == nil {
		t.Fatalf("attribut saknas: %v", attrs)
	}
	if recs[1].(map[string]any)["severityText"] != "WARN" {
		t.Fatalf("fel nivå: %v", recs[1])
	}

	// Bufferten ska vara tom efter lyckad export.
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.bodies) != 1 {
		t.Fatal("skickade samma poster igen")
	}
}

func TestKeepsRecordsWhenSocdFails(t *testing.T) {
	s := &sink{fail: true}
	srv := httptest.NewServer(s)
	defer srv.Close()

	exp, _ := NewExporter(t.TempDir(), srv.URL, "vardagent")
	log := New(Options{Component: "vardagent", Exporter: exp})
	log.Error("ett")
	if err := exp.Flush(context.Background()); err == nil {
		t.Fatal("väntade fel")
	}
	log.Info("två")
	s.mu.Lock()
	s.fail = false
	s.mu.Unlock()
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, b := range s.bodies {
		total += len(logRecords(t, b))
	}
	if total != 2 {
		t.Fatalf("väntade 2 poster totalt, fick %d", total)
	}
}
