package clientmgmt

import (
	"path/filepath"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

func TestEscrowKeepsPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "klienter.json")
	s, err := OpenStore(path, clientapi.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := s.Add("pc-1")
	for _, pw := range []string{"forsta-123", "andra-1234", "tredje-123"} {
		if err := s.Escrow(id, clientapi.Escrow{Kind: clientapi.EscrowAdmin, Name: "ec-admin", Secret: pw}); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Escrow(id, clientapi.Escrow{Kind: clientapi.EscrowBitLocker, Name: "C:", Secret: "111111-222222"})
	s2, err := OpenStore(path, clientapi.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	sec, ok := s2.Secrets(id)
	if !ok || len(sec) != 3 {
		t.Fatalf("%+v", sec)
	}
	if sec[0].Kind != clientapi.EscrowBitLocker || sec[1].Secret != "tredje-123" || sec[2].Secret != "andra-1234" || sec[2].Name != "ec-admin (previous)" {
		t.Fatalf("%+v", sec)
	}
	if err := s.Escrow("unknown", clientapi.Escrow{Kind: clientapi.EscrowAdmin, Name: "x", Secret: "12345678"}); err == nil {
		t.Fatal("an unknown computer could hand over a secret")
	}
}
