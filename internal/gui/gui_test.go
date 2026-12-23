package gui

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/plan"
)

func TestGUIFlow(t *testing.T) {
	e, err := plan.New([]plan.Step{{ID: "namn", Title: "Company name", Run: func(ctx context.Context, sc *plan.StepContext) error {
		_, err := sc.Ask(ctx, plan.Question{ID: "foretag", Prompt: "What is the company called?"})
		return err
	}}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(e, nil))
	defer srv.Close()

	// The page is served with security headers.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("index: %s %v", resp.Status, resp.Header)
	}

	// The event stream starts with a snapshot.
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
		t.Fatal("the stream ended")
		return "", ""
	}
	if name, _ := next(); name != "snapshot" {
		t.Fatalf("the first event was %q", name)
	}

	runErr := make(chan error, 1)
	go func() { runErr <- e.Run(context.Background()) }()

	// Wait for the question via the stream.
	deadline := time.After(5 * time.Second)
	for asked := false; !asked; {
		select {
		case <-deadline:
			t.Fatal("no question")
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
	if c := post(`{"questionId":"does-not-exist","value":"x"}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("unknown question gave %d", c)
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

	// Answered questions are shown and can be changed.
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
	if c := change("does-not-exist"); c != http.StatusConflict {
		t.Fatalf("changing an unknown question gave %d", c)
	}
	if c := change("foretag"); c != http.StatusNoContent {
		t.Fatalf("change gave %d", c)
	}
	if s := e.Snapshot()[0]; s.State != plan.Pending {
		t.Fatalf("the step should be rerun: %+v", s)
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

// Every page has the same menu, and every entry has an icon and a tooltip in nav.js.
func TestMenu(t *testing.T) {
	script, err := static.ReadFile("static/nav.js")
	if err != nil {
		t.Fatal(err)
	}
	pages, err := fs.Glob(static, "static/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("no pages: %v", err)
	}
	link := regexp.MustCompile(`<a href="([^"]+)"`)
	var first string
	for _, page := range pages {
		b, err := static.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(string(b), "<nav>")
		nav, _, ok := strings.Cut(rest, "</nav>")
		if !ok {
			t.Errorf("%s has no menu", page)
			continue
		}
		nav = strings.Replace(nav, ` aria-current="page"`, "", 1)
		if first == "" {
			first = nav
		} else if nav != first {
			t.Errorf("the menu in %s differs from the one in %s", page, pages[0])
		}
	}
	for _, m := range link.FindAllStringSubmatch(first, -1) {
		row := regexp.MustCompile(`(?m)^\s*"` + regexp.QuoteMeta(m[1]) + `": \["[^"]+", "[^"]+"\],$`)
		if !row.Match(script) {
			t.Errorf("the menu entry %s has no icon and tooltip in nav.js", m[1])
		}
	}
}
