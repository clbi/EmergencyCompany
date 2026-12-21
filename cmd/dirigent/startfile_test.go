package main

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/company"
)

const startYAML = `version: 1
foretag:
  namn: Fabrikam AB
  doman: fabrikam.se
natverk:
  subnat: 10.30.0.0/24
grupper:
  - namn: ekonomi
anvandare:
  - anvandarnamn: anna
    fornamn: Anna
    efternamn: Andersson
    grupper: [ekonomi]
dns:
  poster:
    - namn: intranat
      typ: A
      varde: 10.30.0.50
`

type presetEngine struct {
	fakeEngine
	preset map[string]string
}

func (p *presetEngine) Preset(a map[string]string) { p.preset = a }

func TestStartfilFranUSB(t *testing.T) {
	ctx := context.Background()
	env, ms, _, answers := miljoEnv(t)
	// A new installation: the plan has not asked anything yet.
	for k := range answers {
		delete(answers, k)
	}
	eng := &presetEngine{}
	ms.eng = eng
	data := startYAML
	ms.usbFile = func(context.Context) ([]byte, error) { return []byte(data), nil }

	ms.importStartFile(ctx)
	f, head, err := ms.current(ctx)
	if err != nil || head == "" {
		t.Fatalf("no commit: %v", err)
	}
	if f.Company.Domain != "fabrikam.se" || len(f.Users) != 1 || len(f.DNS.Records) != 1 {
		t.Fatalf("file = %+v", f)
	}
	if log, _ := ms.repo.Log(ctx, head, 1); len(log) != 1 || log[0].Subject != "Load company.yaml from the USB stick" {
		t.Errorf("logg = %+v", log)
	}
	if eng.preset["company.domain"] != "fabrikam.se" || eng.preset["network.subnet"] != "10.30.0.0/24" {
		t.Errorf("planen fick %v", eng.preset)
	}
	// Reconciliation takes the file as it is: nothing runs again.
	ms.reconcileOnce(ctx)
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != head || len(eng.changes) != 0 {
		t.Errorf("reconciled %s, changes %v", last, eng.changes)
	}

	// The same file is not read in again at the next start.
	ms.importStartFile(ctx)
	if h, _ := ms.repo.Head(ctx, company.Branch); h != head {
		t.Error("the same file was read in again")
	}
	// No file on the stick is no error.
	ms.usbFile = func(context.Context) ([]byte, error) { return nil, fs.ErrNotExist }
	ms.importStartFile(ctx)
	_ = env
}

func TestStartfilEfterPlanensStart(t *testing.T) {
	ctx := context.Background()
	_, ms, _, answers := miljoEnv(t)
	delete(answers, "company.domain")
	eng := &presetEngine{}
	ms.eng = eng
	// The repo already exists, created from the conductor's state.
	c1, err := ms.Sync(ctx, conductorAuthor)
	if err != nil {
		t.Fatal(err)
	}
	ms.reconcileOnce(ctx)

	rec := httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "tekniker" }).ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/api/miljo/fil", strings.NewReader(startYAML)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/miljo/fil: %d %s", rec.Code, rec.Body)
	}
	f, head, _ := ms.current(ctx)
	if head == c1 || f.Company.Name != "Fabrikam AB" || f.Company.Domain != "fabrikam.se" {
		t.Fatalf("file = %+v", f.Company)
	}
	// Answers the plan already has but the file lacks are kept.
	if _, ok := eng.preset["host.code"]; ok {
		t.Error("vard.kod should not be in the file")
	}
	// The domain was not set, so it may be set without a new installation.
	ms.reconcileOnce(ctx)
	if len(eng.changes) != 1 || eng.changes[0].Answers["company.domain"] != "fabrikam.se" {
		t.Fatalf("changes = %+v", eng.changes)
	}
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != head {
		t.Errorf("reconciled %s, main %s", last, head)
	}

	// A domain that is already set requires a new installation.
	answers["company.domain"] = "contoso.se"
	rec = httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "tekniker" }).ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/api/miljo/fil", strings.NewReader(startYAML)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "new installation") {
		t.Errorf("krock: %d %s", rec.Code, rec.Body)
	}
	// An invalid file is rejected.
	rec = httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "tekniker" }).ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/api/miljo/fil", strings.NewReader("version: 1\nokant: ja\n")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("invalid file: %d %s", rec.Code, rec.Body)
	}
}

func TestPlanCommits(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	tekniker := company.Author{Name: "Tekniker", Email: "tekniker@contoso.se"}
	f := company.New()
	f.Company.Name = "A"
	b, _ := f.Marshal()
	c1, err := ms.repo.Commit(ctx, company.Branch, "", b, tekniker, "a", ms.now())
	if err != nil {
		t.Fatal(err)
	}
	f.Company.Name = "B"
	b, _ = f.Marshal()
	c2, _ := ms.repo.Commit(ctx, company.Branch, c1, b, conductorAuthor, "b", ms.now())
	f.Company.Name = "C"
	b, _ = f.Marshal()
	c3, _ := ms.repo.Commit(ctx, company.Branch, c2, b, tekniker, "c", ms.now())
	if !ms.planCommits(ctx, c1, c2) {
		t.Error("the plan's commit should not abort reconciliation")
	}
	if ms.planCommits(ctx, c1, c3) || ms.planCommits(ctx, c2, c3) {
		t.Error("a technician's commit should abort reconciliation")
	}
}
