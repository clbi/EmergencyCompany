package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/programuppdatering"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/roll"
)

func TestInstalledPrefixes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "10-ec.network")
	_ = os.WriteFile(p, []byte("[Match]\nName=br0\n\n[Network]\nAddress=10.20.0.2/24\nDNS=10.20.0.1\n"), 0o644)
	sm := &sammaMaskin{NetworkFile: p, Bridge: "finnsinte0"}
	got := sm.Addrs()
	if len(got) != 1 || got[0].String() != "10.20.0.2/24" {
		t.Fatalf("adresser %v", got)
	}
	// Routerns och tjänsternas adresser, som värden lägger på bryggan,
	// ska inte räknas som dirigentens.
	if err := checkSubnet("10.20.0.0/24", []machineAddr{{Who: "dirigenten", Addr: got[0].Addr(), Prefix: got[0]}},
		[]machineAddr{{Who: "värden server", Addr: got[0].Addr()}}); err != nil {
		t.Fatalf("samma adress för dirigent och värd ska godtas: %v", err)
	}
}

// Dirigenten parar ihop sig med värdagenten på samma maskin utan att
// teknikern läser av någon kod (ADR 0023).
func TestPairLocal(t *testing.T) {
	dir := t.TempDir()
	codePath := filepath.Join(dir, "run", "parningskod")
	netFile := filepath.Join(dir, "10-ec.network")
	_ = os.WriteFile(netFile, []byte("[Network]\nAddress=10.20.0.2/24\n"), 0o644)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pairAddr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	hostDir := filepath.Join(dir, "vard-tls")
	h := &pairing.Host{Dir: hostDir, Hostname: "server", OnCode: func(code string) {
		if err := roll.WriteCode(codePath, code); err != nil {
			t.Error(err)
		}
	}}
	hostDone := make(chan error, 1)
	go func() { hostDone <- h.Run(ctx, pairAddr) }()

	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Hosts: reg, SammaMaskin: &sammaMaskin{CodePath: codePath, NetworkFile: netFile, PairAddr: pairAddr, Bridge: "br0"}}
	e, err := plan.New([]plan.Step{{ID: "vard", Title: "Värd", Run: env.pairHost}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, stop := e.Subscribe()
	defer stop()
	go func() {
		for ev := range events {
			if ev.Step.Question != nil {
				t.Errorf("teknikern ska inte behöva svara på %q", ev.Step.Question.ID)
			}
		}
	}()
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	go func() { _ = e.Run(runCtx) }()

	select {
	case err := <-hostDone:
		if err != nil {
			t.Fatalf("värden: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("värden blev aldrig parad")
	}
	if !pairing.Paired(hostDir) {
		t.Fatal("värden fick inga certifikat")
	}
	// Dirigenten når värdagentens API på LAN-adressen, så certifikatet
	// måste gälla den och inte bara 127.0.0.1.
	b, _ := os.ReadFile(filepath.Join(hostDir, "vard.crt"))
	cert, err := pki.DecodeCert(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("10.20.0.2"); err != nil {
		t.Fatalf("värdens certifikat gäller inte LAN-adressen: %v", err)
	}
	// Värden registreras med maskinens adress i företagets nät, inte
	// 127.0.0.1, så att planen kan föreslå LAN-kortet.
	for {
		if hs := reg.List(); len(hs) == 1 {
			if hs[0].Name != "server" || hs[0].APIAddr != "10.20.0.2:7443" {
				t.Fatalf("registrerad som %s på %s", hs[0].Name, hs[0].APIAddr)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("värden registrerades inte")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Värden på samma maskin startas inte om för sig: dirigenten startar om
// hela maskinen sist (ADR 0023).
func TestMaintenanceSammaMaskin(t *testing.T) {
	var order []string
	server := &rebootHostFake{name: "server", required: true, order: &order}
	v2 := &rebootHostFake{name: "vard2", required: true, order: &order}
	m, buf := testMaintenance([]namedHost{{"server", true, server}, {"vard2", false, v2}}, agentapi.UpdateStatus{Apt: true, RebootRequired: true}, &order)
	m.localHost = "server"
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, buf)
	}
	if got := strings.Join(order, ","); got != "vard2,dirigent" {
		t.Fatalf("ordning %s, vill ha vard2,dirigent", got)
	}

	// En pågående backup på värden håller tillbaka omstarten av maskinen.
	order = nil
	server = &rebootHostFake{name: "server", required: true, backup: []string{agentapi.BackupRunning}, order: &order}
	m, _ = testMaintenance([]namedHost{{"server", true, server}}, agentapi.UpdateStatus{Apt: true, RebootRequired: true}, &order)
	m.localHost = "server"
	m.backupWait = 20 * time.Millisecond
	if err := m.RunOnce(context.Background()); err == nil || len(order) != 0 {
		t.Fatalf("startade om under backup: %v %v", order, err)
	}

	// Programmen installeras en gång, av värdagenten; dirigenten startar
	// bara om med dem.
	local := &staleHost{version: "v2026.12.14", s: agentapi.UpdateStatus{Apt: true}}
	m, buf = testMaintenance([]namedHost{{"server", true, local}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.localHost = "server"
	rel := &release.Manifest{Version: "v2026.12.21"}
	m.program = func() (programuppdatering.Bundle, *release.Manifest, bool) {
		return programuppdatering.Bundle{}, rel, true
	}
	var self []string
	m.installSelf = func(context.Context, programuppdatering.Bundle) error { self = append(self, "installerad"); return nil }
	m.restartSelf = func() { self = append(self, "omstartad") }
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, buf)
	}
	if len(local.installed) != 1 || strings.Join(self, ",") != "omstartad" {
		t.Fatalf("värden %v, dirigenten %v: programmen ska installeras en gång", local.installed, self)
	}
}
