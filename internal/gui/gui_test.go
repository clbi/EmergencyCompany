package gui

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/plan"
)

func TestGUIFlow(t *testing.T) {
	e, err := plan.New([]plan.Step{{ID: "namn", Title: "Företagsnamn", Run: func(ctx context.Context, sc *plan.StepContext) error {
		_, err := sc.Ask(ctx, plan.Question{ID: "foretag", Prompt: "Vad heter företaget?"})
		return err
	}}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(e, nil))
	defer srv.Close()

	// Sidan serveras med säkerhetshuvuden.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("index: %s %v", resp.Status, resp.Header)
	}

	// Händelseströmmen börjar med en ögonblicksbild.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	stream, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Body.Close() }()
	lines := bufio.NewScanner(stream.Body)
	next := func() (string, string) {
		var name string
		for lines.Scan() {
			l := lines.Text()
			if v, ok := strings.CutPrefix(l, "event: "); ok {
				name = v
			}
			if v, ok := strings.CutPrefix(l, "data: "); ok {
				return name, v
			}
		}
		t.Fatal("strömmen tog slut")
		return "", ""
	}
	if name, _ := next(); name != "snapshot" {
		t.Fatalf("första händelsen var %q", name)
	}

	runErr := make(chan error, 1)
	go func() { runErr <- e.Run(context.Background()) }()

	// Vänta på frågan via strömmen.
	deadline := time.After(5 * time.Second)
	for asked := false; !asked; {
		select {
		case <-deadline:
			t.Fatal("ingen fråga")
		default:
		}
		_, data := next()
		var s plan.Status
		_ = json.Unmarshal([]byte(data), &s)
		asked = s.Question != nil
	}

	post := func(body string) int {
		r, err := http.Post(srv.URL+"/api/answers", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}
	if c := post(`{"questionId":"finns-inte","value":"x"}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("okänd fråga gav %d", c)
	}
	if c := post(`{"questionId":"foretag","value":"Exempel AB"}`); c != http.StatusNoContent {
		t.Fatalf("svar gav %d", c)
	}
	if err := <-runErr; err != nil {
		t.Fatal(err)
	}

	r, _ := http.Get(srv.URL + "/api/steps")
	var steps []plan.Status
	_ = json.NewDecoder(r.Body).Decode(&steps)
	_ = r.Body.Close()
	if len(steps) != 1 || steps[0].State != plan.Done {
		t.Fatalf("steg: %+v", steps)
	}

	// Besvarade frågor syns och kan ändras.
	r, _ = http.Get(srv.URL + "/api/answers")
	var answered []plan.Answered
	_ = json.NewDecoder(r.Body).Decode(&answered)
	_ = r.Body.Close()
	if len(answered) != 1 || answered[0].ID != "foretag" || answered[0].Value != "Exempel AB" || answered[0].Blocked != "" {
		t.Fatalf("besvarade: %+v", answered)
	}
	change := func(id string) int {
		r, err := http.Post(srv.URL+"/api/answers/"+id+"/change", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}
	if c := change("finns-inte"); c != http.StatusConflict {
		t.Fatalf("ändra okänd fråga gav %d", c)
	}
	if c := change("foretag"); c != http.StatusNoContent {
		t.Fatalf("ändra gav %d", c)
	}
	if s := e.Snapshot()[0]; s.State != plan.Pending {
		t.Fatalf("steget ska köras om: %+v", s)
	}
}

func TestDirectoryMounted(t *testing.T) {
	dir := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Method + " " + r.URL.Path))
	})
	e, err := plan.New(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(e, dir))
	defer srv.Close()
	for _, m := range []string{"GET", "PUT", "POST", "DELETE"} {
		req, _ := http.NewRequest(m, srv.URL+"/api/katalog/users", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(b) != m+" /api/katalog/users" {
			t.Fatalf("%s gav %q", m, b)
		}
	}
	resp, err := http.Get(srv.URL + "/users.html")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("users.html: %v %v", err, resp)
	}
	_ = resp.Body.Close()
}
