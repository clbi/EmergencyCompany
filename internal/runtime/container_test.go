package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// fakePodman simulerar de podman-kommandon som Containers använder.
type fakePodman struct {
	mu    sync.Mutex
	calls []string
	ctr   map[string]map[string]string // namn -> spec, image, status
}

func (f *fakePodman) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args[0])
	switch args[0] {
	case "inspect":
		c, ok := f.ctr[args[len(args)-1]]
		if !ok {
			return nil, errors.New("no such container")
		}
		if strings.Contains(args[4], labelSpec) {
			return []byte(c["spec"] + " " + fmt.Sprint(c["status"] == "running")), nil
		}
		return []byte("true|" + c["image"] + "|" + c["status"]), nil
	case "run":
		var name, spec string
		for i, a := range args {
			if a == "--name" {
				name = args[i+1]
			}
			if a == "--label" && strings.HasPrefix(args[i+1], labelSpec) {
				spec = strings.SplitN(args[i+1], "=", 2)[1]
			}
		}
		f.ctr[name] = map[string]string{"spec": spec, "image": "img", "status": "running"}
	case "rm":
		delete(f.ctr, args[len(args)-1])
	case "start":
		f.ctr[args[1]]["status"] = "running"
	case "ps":
		var lines []string
		for n, c := range f.ctr {
			lines = append(lines, n+"|"+c["image"]+"|"+c["status"])
		}
		return []byte(strings.Join(lines, "\n")), nil
	}
	return nil, nil
}

func (f *fakePodman) count(cmd string) int {
	n := 0
	for _, c := range f.calls {
		if c == cmd {
			n++
		}
	}
	return n
}

func TestContainersApplyIsIdempotent(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{}}
	c := &Containers{Run: f.run}
	ctx := context.Background()
	w := agentapi.Workload{Name: "dns", Kind: agentapi.Container, Image: "ec/dns:1", Ports: []agentapi.Port{{Host: 53, Container: 53, Protocol: "udp"}}}

	for range 3 {
		s, err := c.Apply(ctx, w)
		if err != nil || s.State != agentapi.Running {
			t.Fatalf("%+v %v", s, err)
		}
	}
	if f.count("run") != 1 {
		t.Fatalf("containern skapades %d gånger", f.count("run"))
	}

	// Stoppad container startas igen utan att skapas om.
	f.ctr["ec-dns"]["status"] = "exited"
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	if f.count("start") != 1 || f.count("run") != 1 {
		t.Fatalf("anrop: %v", f.calls)
	}

	// Ändrad specifikation skapar om containern.
	w.Image = "ec/dns:2"
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	if f.count("run") != 2 || f.count("rm") != 1 {
		t.Fatalf("anrop: %v", f.calls)
	}

	list, _ := c.List(ctx)
	if len(list) != 1 || list[0].Name != "dns" {
		t.Fatalf("list: %+v", list)
	}
	if err := c.Remove(ctx, "dns"); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, "dns"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("väntade ErrNotFound, fick %v", err)
	}
}

func TestRunArgs(t *testing.T) {
	got := strings.Join(runArgs(agentapi.Workload{
		Name: "dhcp", Image: "ec/dhcp:1", HostNetwork: true,
		Env:          map[string]string{"B": "2", "A": "1"},
		Volumes:      []agentapi.Volume{{Host: "/var/lib/ec/dhcp", Container: "/data", ReadOnly: true}},
		Capabilities: []string{"NET_ADMIN"},
		Args:         []string{"-v"},
	}, "abc"), " ")
	want := "run -d --name ec-dhcp --restart always --label se.emergencycompany.managed=true --label se.emergencycompany.spec=abc --hostname dhcp --network host -e A=1 -e B=2 -v /var/lib/ec/dhcp:/data:ro --cap-add NET_ADMIN ec/dhcp:1 -v"
	if got != want {
		t.Fatalf("\nfick  %s\nville %s", got, want)
	}
}

func TestVMInstallArgs(t *testing.T) {
	got := strings.Join(installArgs(agentapi.Workload{Name: "win1", Image: "/var/lib/ec/win1.qcow2", MemoryMB: 8192, CPUs: 4}, "qemu:///system"), " ")
	for _, want := range []string{"--name ec-win1", "--memory 8192", "--vcpus 4", "path=/var/lib/ec/win1.qcow2,format=qcow2", "bridge=br0", "--import", "--noautoconsole"} {
		if !strings.Contains(got, want) {
			t.Errorf("saknar %q i %s", want, got)
		}
	}
}

// TestContainersIntegration kör mot en riktig podman eller docker om
// EC_TEST_CONTAINER_BINARY är satt, till exempel till "podman".
func TestContainersIntegration(t *testing.T) {
	bin := os.Getenv("EC_TEST_CONTAINER_BINARY")
	if bin == "" {
		t.Skip("EC_TEST_CONTAINER_BINARY är inte satt")
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Skip(bin + " finns inte")
	}
	c := &Containers{Binary: bin}
	ctx := context.Background()
	w := agentapi.Workload{Name: "ec-integrationstest", Kind: agentapi.Container, Image: "docker.io/library/busybox:1.36", Args: []string{"sleep", "300"}}
	t.Cleanup(func() { _ = c.Remove(ctx, w.Name) })
	s, err := c.Apply(ctx, w)
	if err != nil || s.State != agentapi.Running {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, w.Name); err != nil {
		t.Fatal(err)
	}
}
