package hosts

import "testing"

func TestRegistryPersists(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add("vard1", "10.20.0.5", 7443, "abc"); err != nil {
		t.Fatal(err)
	}
	r2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l := r2.List()
	if len(l) != 1 || l[0].APIAddr != "10.20.0.5:7443" {
		t.Fatalf("%+v", l)
	}
	if r2.CA().Cert.SerialNumber.Cmp(r.CA().Cert.SerialNumber) != 0 {
		t.Fatal("the CA was recreated")
	}
	if _, err := r2.Client("vard1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Client("unknown"); err == nil {
		t.Fatal("expected an error")
	}
}
