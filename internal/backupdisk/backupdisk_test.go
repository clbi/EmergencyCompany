package backupdisk

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const lsblkOut = `{"blockdevices":[
 {"name":"nvme0n1","path":"/dev/nvme0n1","size":512110190592,"model":"Samsung","label":null,"type":"disk","tran":"nvme","mountpoint":null,
  "children":[{"name":"nvme0n1p1","path":"/dev/nvme0n1p1","size":1,"model":null,"label":null,"type":"part","tran":null,"mountpoint":"/"}]},
 {"name":"sda","path":"/dev/sda","size":2000398934016,"model":"Elements ","label":null,"type":"disk","tran":"usb","mountpoint":null,
  "children":[{"name":"sda1","path":"/dev/sda1","size":1,"model":null,"label":"FOTON","type":"part","tran":null,"mountpoint":null}]},
 {"name":"sdb","path":"/dev/sdb","size":1000204886016,"model":"Passport","label":"EC-BACKUP-1","type":"disk","tran":"usb","mountpoint":"/run/emergencycompany/backupdisk"},
 {"name":"sdc","path":"/dev/sdc","size":32000000000,"model":"USB-minne","label":"EC-USB","type":"disk","tran":"usb","mountpoint":"/run/live"}
]}`

type fake struct{ calls []string }

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "lsblk":
		return []byte(lsblkOut), nil
	case "mount":
		return nil, errors.New("not in the test")
	}
	return nil, nil
}

func TestList(t *testing.T) {
	f := &fake{}
	d, err := List(context.Background(), f.run)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 3 || d[0].Device != "/dev/sda" || d[0].Label != "FOTON" || d[0].Mounted || d[0].Model != "Elements" {
		t.Fatalf("%+v", d)
	}
	if !d[1].Backup || !d[1].Mounted || d[2].Backup || !d[2].Mounted {
		t.Fatalf("%+v", d)
	}
}

func TestPrepareRefuses(t *testing.T) {
	ctx := context.Background()
	for dev, want := range map[string]string{
		"/dev/nvme0n1": "not a USB disk",
		"/dev/sdc":     "in use",
		"/dev/sdx":     "not a USB disk",
	} {
		f := &fake{}
		err := Prepare(ctx, f.run, dev, "EC-BACKUP-2")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", dev, err)
		}
		for _, c := range f.calls {
			if strings.HasPrefix(c, "wipefs") || strings.HasPrefix(c, "mkfs") {
				t.Fatalf("%s raderades: %v", dev, f.calls)
			}
		}
	}
	if err := Prepare(ctx, (&fake{}).run, "/dev/sda", "FOTON"); err == nil {
		t.Fatal("wrong label accepted")
	}
}

func TestPrepareFormats(t *testing.T) {
	f := &fake{}
	err := Prepare(context.Background(), f.run, "/dev/sda", "EC-BACKUP-2")
	if err == nil || !strings.Contains(err.Error(), "not in the test") {
		t.Fatalf("%v", err)
	}
	got := strings.Join(f.calls, "\n")
	for _, w := range []string{"wipefs -a /dev/sda", "mkfs.ext4 -F -q -m 0 -L EC-BACKUP-2 /dev/sda"} {
		if !strings.Contains(got, w) {
			t.Fatalf("missing %q:\n%s", w, got)
		}
	}
}
