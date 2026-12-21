package main

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/miljo"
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
	// En ny installation: planen har inte frågat något än.
	for k := range answers {
		delete(answers, k)
	}
	eng := &presetEngine{}
	ms.eng = eng
	data := startYAML
	ms.usbFil = func(context.Context) ([]byte, error) { return []byte(data), nil }

	ms.importStartfil(ctx)
	f, head, err := ms.current(ctx)
	if err != nil || head == "" {
		t.Fatalf("ingen commit: %v", err)
	}
	if f.Foretag.Doman != "fabrikam.se" || len(f.Anvandare) != 1 || len(f.DNS.Poster) != 1 {
		t.Fatalf("filen = %+v", f)
	}
	if log, _ := ms.repo.Log(ctx, head, 1); len(log) != 1 || log[0].Rubrik != "Load foretaget.yaml from the USB stick" {
		t.Errorf("logg = %+v", log)
	}
	if eng.preset["foretag.doman"] != "fabrikam.se" || eng.preset["natverk.subnat"] != "10.30.0.0/24" {
		t.Errorf("planen fick %v", eng.preset)
	}
	// Avstämningen tar filen som den är: inget körs om.
	ms.reconcileOnce(ctx)
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != head || len(eng.changes) != 0 {
		t.Errorf("avstämd %s, ändringar %v", last, eng.changes)
	}

	// Samma fil läses inte in igen vid nästa start.
	ms.importStartfil(ctx)
	if h, _ := ms.repo.Head(ctx, miljo.Gren); h != head {
		t.Error("samma fil lästes in igen")
	}
	// Ingen fil på minnet är inget fel.
	ms.usbFil = func(context.Context) ([]byte, error) { return nil, fs.ErrNotExist }
	ms.importStartfil(ctx)
	_ = env
}

func TestStartfilEfterPlanensStart(t *testing.T) {
	ctx := context.Background()
	_, ms, _, answers := miljoEnv(t)
	delete(answers, "foretag.doman")
	eng := &presetEngine{}
	ms.eng = eng
	// Repot finns redan, skapat från dirigentens tillstånd.
	c1, err := ms.Sync(ctx, dirigentenForfattare)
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
	if head == c1 || f.Foretag.Namn != "Fabrikam AB" || f.Foretag.Doman != "fabrikam.se" {
		t.Fatalf("filen = %+v", f.Foretag)
	}
	// Svaren som planen redan har men filen saknar behålls.
	if _, ok := eng.preset["vard.kod"]; ok {
		t.Error("vard.kod ska inte stå i filen")
	}
	// Domänen var inte satt, så den får sättas utan ny installation.
	ms.reconcileOnce(ctx)
	if len(eng.changes) != 1 || eng.changes[0].Answers["foretag.doman"] != "fabrikam.se" {
		t.Fatalf("ändringar = %+v", eng.changes)
	}
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != head {
		t.Errorf("avstämd %s, main %s", last, head)
	}

	// En domän som redan är satt kräver en ny installation.
	answers["foretag.doman"] = "contoso.se"
	rec = httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "tekniker" }).ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/api/miljo/fil", strings.NewReader(startYAML)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "new installation") {
		t.Errorf("krock: %d %s", rec.Code, rec.Body)
	}
	// En ogiltig fil avvisas.
	rec = httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "tekniker" }).ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/api/miljo/fil", strings.NewReader("version: 1\nokant: ja\n")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("ogiltig fil: %d %s", rec.Code, rec.Body)
	}
}

func TestPlanCommits(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	tekniker := miljo.Forfattare{Namn: "Tekniker", Epost: "tekniker@contoso.se"}
	f := miljo.Ny()
	f.Foretag.Namn = "A"
	b, _ := f.Marshal()
	c1, err := ms.repo.Commit(ctx, miljo.Gren, "", b, tekniker, "a", ms.now())
	if err != nil {
		t.Fatal(err)
	}
	f.Foretag.Namn = "B"
	b, _ = f.Marshal()
	c2, _ := ms.repo.Commit(ctx, miljo.Gren, c1, b, dirigentenForfattare, "b", ms.now())
	f.Foretag.Namn = "C"
	b, _ = f.Marshal()
	c3, _ := ms.repo.Commit(ctx, miljo.Gren, c2, b, tekniker, "c", ms.now())
	if !ms.planCommits(ctx, c1, c2) {
		t.Error("planens commit ska inte avbryta avstämningen")
	}
	if ms.planCommits(ctx, c1, c3) || ms.planCommits(ctx, c2, c3) {
		t.Error("en teknikers commit ska avbryta avstämningen")
	}
}
