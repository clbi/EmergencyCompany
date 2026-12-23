package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/conductor"
)

func TestUseCompanyDNS(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	fake := func(name, script string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake("resolvectl", "")
	fake("systemctl", "echo failed; exit 1")
	t.Setenv("PATH", bin)
	old := resolvedFile
	resolvedFile = filepath.Join(t.TempDir(), "resolved.conf.d", "ec-company.conf")
	t.Cleanup(func() { resolvedFile = old })
	ctx := context.Background()

	// A failure is not remembered as done.
	if _, err := useCompanyDNS(ctx, "contoso.se"); err == nil {
		t.Fatal("no error")
	}
	fake("systemctl", "echo \"$@\" >> "+calls)
	if changed, err := useCompanyDNS(ctx, "contoso.se"); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if b, _ := os.ReadFile(resolvedFile); !strings.Contains(string(b), "[Resolve]\nDNS=127.0.0.55\nDomains=~contoso.se\n") {
		t.Fatalf("%q", b)
	}
	if changed, err := useCompanyDNS(ctx, "contoso.se"); err != nil || changed {
		t.Fatalf("second time: changed=%v err=%v", changed, err)
	}
	if b, _ := os.ReadFile(calls); string(b) != "restart systemd-resolved.service\n" {
		t.Fatalf("calls: %q", b)
	}
	t.Setenv("PATH", t.TempDir())
	if changed, err := useCompanyDNS(ctx, "other.se"); err != nil || changed {
		t.Fatalf("a development machine: changed=%v err=%v", changed, err)
	}
}

// Only the company's domain is answered, and the network is read each time.
func TestCompanyDNS(t *testing.T) {
	fp := &fakePlan{answers: map[string]string{}}
	env := &Env{Plan: fp}
	ask := func(name string) int {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // nothing is sent, so a forwarded question fails at once
		return env.companyDNS().Answer(ctx, new(mdns.Msg).SetQuestion(name, mdns.TypeA)).Rcode
	}
	if r := ask("chatt.contoso.se."); r != mdns.RcodeRefused {
		t.Fatalf("before the answers: %d", r)
	}
	fp.answers[conductor.QDomain], fp.answers[conductor.QSubnet] = "Contoso.se", "10.20.0.0/24"
	if r := ask("chatt.contoso.se."); r != mdns.RcodeServerFailure {
		t.Fatalf("the company's name is not forwarded: %d", r)
	}
	if r := ask("example.com."); r != mdns.RcodeRefused {
		t.Fatalf("another name: %d", r)
	}
}
