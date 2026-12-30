package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// fakePodman simulates the podman commands that Containers uses.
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
		return []byte("true|" + c["image"] + "|" + c["status"] + "|" + c["restarts"]), nil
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
	case "logs":
		if _, ok := f.ctr[args[len(args)-1]]; !ok {
			return nil, errors.New("no such container")
		}
		return []byte(strings.Join(args, " ")), nil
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
	c := &Containers{Run: f.run, DataRoot: t.TempDir()}
	ctx := context.Background()
	w := agentapi.Workload{Name: "dns", Kind: agentapi.Container, Image: "ec/dns:1", Ports: []agentapi.Port{{Host: 53, Container: 53, Protocol: "udp"}}}

	for range 3 {
		s, err := c.Apply(ctx, w)
		if err != nil || s.State != agentapi.Running {
			t.Fatalf("%+v %v", s, err)
		}
	}
	if f.count("run") != 1 {
		t.Fatalf("the container was created %d times", f.count("run"))
	}

	// A stopped container is started again without being recreated.
	f.ctr["ec-dns"]["status"] = "exited"
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	if f.count("start") != 1 || f.count("run") != 1 {
		t.Fatalf("anrop: %v", f.calls)
	}

	// A changed specification recreates the container.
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
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestRunArgs(t *testing.T) {
	c := &Containers{DataRoot: "/d", ServiceRootfs: "/r"}
	got := strings.Join(c.runArgs(agentapi.Workload{
		Name: "dhcp", Image: "ec/dhcp:1", HostNetwork: true,
		Env: map[string]string{"B": "2", "A": "1"},
		Volumes: []agentapi.Volume{{Host: "/var/lib/ec/dhcp", Container: "/data", ReadOnly: true},
			{Host: "/run/disk", Container: "/disk", Propagation: "rslave"}},
		Capabilities: []string{"NET_ADMIN"},
		Args:         []string{"-v"},
	}, "abc"), " ")
	want := "run -d --name ec-dhcp --restart always --label se.emergencycompany.managed=true --label se.emergencycompany.spec=abc --hostname dhcp --network host -e A=1 -e B=2 -v /var/lib/ec/dhcp:/data:ro -v /run/disk:/disk:rslave --cap-add NET_ADMIN ec/dhcp:1 -v"
	if got != want {
		t.Fatalf("\nfick  %s\nville %s", got, want)
	}

	got = strings.Join(c.runArgs(agentapi.Workload{
		Name: "dns", Service: "dns", Files: map[string]string{"config.json": "{}"}, Data: true, Args: []string{"-v"},
	}, "h"), " ")
	for _, want := range []string{"-v /d/dns/etc:/etc/ec:ro", "-v /d/dns/data:/data", "--read-only --rootfs /r /ec-svc dns -v"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}

	// Service in its own image: ec-svc is mounted in and becomes the entrypoint.
	got = strings.Join(c.runArgs(agentapi.Workload{
		Name: "fileserver", Image: "ghcr.io/x/samba", Service: "fileserver", Data: true,
	}, "h"), " ")
	if want := "-v /d/fileserver/data:/data -v /r/ec-svc:/ec-svc:ro --entrypoint /ec-svc ghcr.io/x/samba fileserver"; !strings.HasSuffix(got, want) {
		t.Errorf("\ngot  %s\nwanted it to end with %s", got, want)
	}
	if strings.Contains(got, "--rootfs") || strings.Contains(got, "--read-only") {
		t.Errorf("the image should not run with --rootfs: %s", got)
	}
}

func TestNetworkPortIPAndOwner(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{}}
	c := &Containers{Run: f.run, DataRoot: t.TempDir()}
	w := agentapi.Workload{Name: "chat", Image: "mm", Network: "ec", Data: true,
		Ports: []agentapi.Port{{HostIP: "10.20.0.5", Host: 443, Container: 8065}}}
	w.Hosts = map[string]string{"id.exempel.se": "10.20.0.10"}
	w.Devices = []string{"/dev/net/tun"}
	args := strings.Join(c.runArgs(w, "h"), " ")
	w.Hosts, w.Devices = nil, nil
	if !strings.Contains(args, "--network ec") || !strings.Contains(args, "-p 10.20.0.5:443:8065/tcp") ||
		!strings.Contains(args, "--add-host id.exempel.se:10.20.0.10") || !strings.Contains(args, "--device /dev/net/tun") {
		t.Fatalf("argument: %s", args)
	}
	if _, err := c.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if f.count("network") != 1 { // "network exists" succeeds in the fake podman, so no create
		t.Fatalf("network-anrop: %d", f.count("network"))
	}
	for _, bad := range []agentapi.Workload{
		{Name: "a", Image: "x", Network: "ec", HostNetwork: true},
		{Name: "a", Image: "x", Network: "Invalid Net"},
		{Name: "a", Image: "x", Ports: []agentapi.Port{{HostIP: "not-ip", Host: 1, Container: 1}}},
		{Name: "a", Image: "x", Owner: -1},
		{Name: "a", Image: "x", Hosts: map[string]string{"id.exempel.se": "not-ip"}},
		{Name: "a", Image: "x", Devices: []string{"/etc/passwd"}},
	} {
		if validate(bad) == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	if os.Geteuid() == 0 {
		w.Owner = 2000
		w.Files = map[string]string{"tls.key": "k"}
		if err := c.prepare(w); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"etc", "etc/tls.key", "data"} {
			st, _ := os.Stat(filepath.Join(c.DataRoot, "chat", p))
			if st.Sys().(*syscall.Stat_t).Uid != 2000 {
				t.Errorf("%s is not owned by 2000", p)
			}
		}
	}
}

func TestValidateWorkload(t *testing.T) {
	bad := []agentapi.Workload{
		{Name: "a"},
		{Name: "a", Image: "x", Service: "DNS"},
		{Name: "a", Service: "DNS"},
		{Name: "a", Service: "dns", Files: map[string]string{"../x": ""}},
		{Name: "a", Service: "dns", Files: map[string]string{"a/b": ""}},
		{Name: "a", Service: "firewall", IPForward: true},
	}
	for _, w := range bad {
		if validate(w) == nil {
			t.Errorf("accepted: %+v", w)
		}
	}
	if err := validate(agentapi.Workload{Name: "a", Service: "dns", Files: map[string]string{"config.json": "{}"}}); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareWritesFiles(t *testing.T) {
	c := &Containers{DataRoot: t.TempDir()}
	w := agentapi.Workload{Name: "ldap", Service: "ldap", Files: map[string]string{"config.json": "{\"a\":1}"}, Data: true}
	if err := c.prepare(w); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(c.DataRoot + "/ldap/etc/config.json")
	if err != nil || string(b) != "{\"a\":1}" {
		t.Fatalf("%q %v", b, err)
	}
	if st, err := os.Stat(c.DataRoot + "/ldap/data"); err != nil || !st.IsDir() {
		t.Fatal("data directory missing")
	}
	// A new version without files removes the old ones.
	w.Files = nil
	if err := c.prepare(w); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.DataRoot + "/ldap/etc/config.json"); !os.IsNotExist(err) {
		t.Fatal("old files remained")
	}
}

// An app may run as any user, and has to be able to read the company CA.
func TestPrepareAppFiles(t *testing.T) {
	c := &Containers{DataRoot: t.TempDir()}
	for name, want := range map[string]os.FileMode{"app-wiki": 0o644, "vault": 0o600} {
		if err := c.prepare(agentapi.Workload{Name: name, Files: map[string]string{"ca.crt": "CA"}}); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(filepath.Join(c.DataRoot, name, "etc", "ca.crt"))
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", name, fi.Mode(), err, want)
		}
	}
}

func TestVMInstallArgs(t *testing.T) {
	got := strings.Join(installArgs(agentapi.Workload{Name: "win1", Image: "/var/lib/ec/win1.qcow2", MemoryMB: 8192, CPUs: 4}, "qemu:///system", "/var/lib/ec/win1.qcow2", ""), " ")
	for _, want := range []string{"--name ec-win1", "--memory 8192", "--vcpus 4", "path=/var/lib/ec/win1.qcow2,format=qcow2", "bridge=br0", "--import", "--noautoconsole"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}

func TestWindowsVMInstall(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var calls []string
	exists := false
	v := &VMs{ImageDir: dir, KeyPresses: 50 * time.Millisecond, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "virsh" && args[2] == "domstate":
			if !exists {
				return nil, errors.New("does not exist")
			}
			return []byte("running\n"), nil
		case name == "virt-install":
			exists = true
		case name == "xorriso":
			// The answer file should be in the directory that becomes the disc.
			b, err := os.ReadFile(filepath.Join(args[len(args)-1], "autounattend.xml"))
			if err != nil || string(b) != "<unattend/>" {
				t.Errorf("the answer file is missing: %v", err)
			}
		}
		return nil, nil
	}}
	st, err := v.Apply(context.Background(), agentapi.Workload{Name: "pc-0001", Kind: agentapi.VM, DiskGB: 64, Windows: true,
		InstallISO: "/var/lib/emergencycompany/media/windows.iso", MAC: "52:54:00:12:34:56",
		InstallFiles: map[string]string{"autounattend.xml": "<unattend/>"}})
	if err != nil || st.State != agentapi.Running {
		t.Fatalf("%v %+v", err, st)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	all := strings.Join(calls, "\n")
	mu.Unlock()
	for _, want := range []string{
		"qemu-img create -q -f qcow2 " + dir + "/ec-pc-0001.qcow2 64G",
		"--cdrom /var/lib/emergencycompany/media/windows.iso",
		"path=" + dir + "/ec-pc-0001-svarsfil.iso,device=cdrom",
		"bus=sata", "model=e1000e,mac=52:54:00:12:34:56", "secure-boot", "--tpm backend.type=emulator",
		"send-key ec-pc-0001 KEY_ENTER",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "--import") {
		t.Error("installation from ISO should not use --import")
	}
	mu.Lock()
	exists = false
	mu.Unlock()
	if _, err := v.Apply(context.Background(), agentapi.Workload{Name: "x", Kind: agentapi.VM}); err == nil {
		t.Error("VM without disk was accepted")
	}
}

// TestContainersIntegration runs against a real podman or docker if
// EC_TEST_CONTAINER_BINARY is set, for example to "podman".
func TestContainersIntegration(t *testing.T) {
	bin := os.Getenv("EC_TEST_CONTAINER_BINARY")
	if bin == "" {
		t.Skip("EC_TEST_CONTAINER_BINARY is not set")
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Skip(bin + " does not exist")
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

// TestServiceIntegration runs a built-in service with podman --rootfs if
// EC_TEST_SERVICE_ROOTFS points to a root directory with ec-svc.
func TestServiceIntegration(t *testing.T) {
	rootfs := os.Getenv("EC_TEST_SERVICE_ROOTFS")
	if rootfs == "" {
		t.Skip("EC_TEST_SERVICE_ROOTFS is not set")
	}
	c := &Containers{Binary: "podman", ServiceRootfs: rootfs, DataRoot: t.TempDir()}
	ctx := context.Background()
	w := agentapi.Workload{Name: "svc-integrationstest", Kind: agentapi.Container, Service: "version",
		Files: map[string]string{"config.json": "{}"}, Data: true}
	t.Cleanup(func() { _ = c.Remove(ctx, w.Name) })
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	// `ec-svc version` writes the version on stderr and exits.
	var out []byte
	for i := 0; i < 50 && len(strings.TrimSpace(string(out))) == 0; i++ {
		out, _ = exec.Command("podman", "logs", Prefix+w.Name).CombinedOutput()
		time.Sleep(100 * time.Millisecond)
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		t.Fatal("the service wrote nothing")
	}
}

func TestIPForwardEnabledBeforeStart(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{}}
	enabled := 0
	c := &Containers{Run: f.run, DataRoot: t.TempDir(), EnableForwarding: func() error {
		if f.count("run") != 0 {
			t.Error("forwarding was turned on after the container started")
		}
		enabled++
		return nil
	}}
	w := agentapi.Workload{Name: "fw", Kind: agentapi.Container, Image: "x", HostNetwork: true, IPForward: true}
	if _, err := c.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if enabled != 1 {
		t.Fatalf("forwarding was turned on %d times", enabled)
	}
	w.IPForward = false
	w.Name = "annan"
	if _, err := c.Apply(context.Background(), w); err != nil || enabled != 1 {
		t.Fatalf("%v, %d", err, enabled)
	}
}

func TestImageLoadedFromImageDir(t *testing.T) {
	dir := t.TempDir()
	ref := "docker.io/library/postgres:16-alpine"
	if got := ArchiveName(ref); got != "docker.io_library_postgres_16-alpine.tar.zst" {
		t.Fatalf("ArchiveName: %s", got)
	}
	if err := os.WriteFile(filepath.Join(dir, ArchiveName(ref)), []byte("arkiv"), 0o644); err != nil {
		t.Fatal(err)
	}
	var calls []string
	loaded := map[string]bool{}
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch {
		case args[0] == "inspect":
			return nil, errors.New("no such container")
		case args[0] == "image" && args[1] == "exists":
			if !loaded[args[2]] {
				return nil, errors.New("missing")
			}
		case args[0] == "load":
			loaded[ref] = true
		}
		return nil, nil
	}
	c := &Containers{Run: run, DataRoot: t.TempDir(), ImageDir: dir}
	ctx := context.Background()
	_, _ = c.Apply(ctx, agentapi.Workload{Name: "db", Kind: agentapi.Container, Image: ref})
	want := "load -i " + filepath.Join(dir, ArchiveName(ref))
	if !strings.Contains(strings.Join(calls, "\n"), want) {
		t.Fatalf("the image was not loaded: %q", calls)
	}

	// An image that already exists is not loaded again, and an image without an archive
	// is left for `run` to fetch.
	calls = nil
	_, _ = c.Apply(ctx, agentapi.Workload{Name: "db", Kind: agentapi.Container, Image: ref})
	_, _ = c.Apply(ctx, agentapi.Workload{Name: "x", Kind: agentapi.Container, Image: "docker.io/library/annat:1"})
	for _, call := range calls {
		if strings.HasPrefix(call, "load") {
			t.Fatalf("unnecessary load: %q", calls)
		}
	}
}

func TestContainerLogs(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{}}
	c := &Containers{Run: f.run, DataRoot: t.TempDir()}
	if _, err := c.Apply(context.Background(), agentapi.Workload{Name: "dns", Kind: agentapi.Container, Image: "img"}); err != nil {
		t.Fatal(err)
	}
	out, err := Multi{agentapi.Container: c}.Logs(context.Background(), "dns", 10000)
	if err != nil || out != "logs --tail 500 ec-dns" {
		t.Fatalf("logs: %q %v", out, err)
	}
	if _, err := c.Logs(context.Background(), "missing", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("saknad container: %v", err)
	}
}

// Two workloads started at the same time can both try to create the network; the
// one that comes last gets "already exists" and should start anyway (found with
// image/e2e).
func TestContainersApplyNetworkCreatedConcurrently(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{}}
	exists := 0
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "network" {
			switch args[1] {
			case "exists":
				exists++
				if exists == 1 {
					return nil, errors.New("exit status 1")
				}
				return nil, nil
			case "create":
				return nil, errors.New("Error: network name ec already used: network already exists")
			}
		}
		return f.run(ctx, name, args...)
	}
	c := &Containers{Run: run, DataRoot: t.TempDir()}
	if _, err := c.Apply(context.Background(), agentapi.Workload{Name: "db", Image: "img", Network: "ec"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists != 2 {
		t.Fatalf("network exists was called %d times, want 2", exists)
	}
}

func TestContainersPurgeData(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{}}
	root := t.TempDir()
	c := &Containers{Run: f.run, DataRoot: root}
	ctx := context.Background()
	w := agentapi.Workload{Name: "vault", Kind: agentapi.Container, Image: "ec/vault:1", Data: true}
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "vault", "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "vault", "data", "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The data of a workload that exists is not deleted.
	if err := c.PurgeData(ctx, "vault"); err == nil {
		t.Fatal("the data of a running workload was deleted")
	}
	if err := c.Remove(ctx, "vault"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "vault", "data", "x")); err != nil {
		t.Fatalf("Remove should keep the data: %v", err)
	}
	if err := c.PurgeData(ctx, "vault"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "vault")); !os.IsNotExist(err) {
		t.Fatalf("the data is still there: %v", err)
	}
	if err := c.PurgeData(ctx, "../etc"); err == nil {
		t.Fatal("an invalid name was accepted")
	}
}

// A host that ran the vault under its Swedish name keeps the data when the
// workload gets its new one (ADR 0053).
func TestTakesOverOldName(t *testing.T) {
	f := &fakePodman{ctr: map[string]map[string]string{"ec-valv": {"spec": "x", "image": "img", "status": "running"}}}
	root := t.TempDir()
	c := &Containers{Run: f.run, DataRoot: root}
	ctx := context.Background()
	put := func(dir, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, dir, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "data", "x"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("valv", "secret")
	w := agentapi.Workload{Name: "vault", Kind: agentapi.Container, Image: "ec/vault:1", Data: true}
	apply := func(want string) {
		t.Helper()
		if _, err := c.Apply(ctx, w); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(root, "vault", "data", "x")); err != nil || string(b) != want {
			t.Fatalf("data = %q, %v", b, err)
		}
	}
	apply("secret")
	if f.ctr["ec-valv"] != nil || f.ctr["ec-vault"] == nil {
		t.Fatalf("containers: %v", f.ctr)
	}
	if _, err := os.Stat(filepath.Join(root, "valv")); !os.IsNotExist(err) {
		t.Fatalf("the old directory is still there: %v", err)
	}
	// Data that is already there is never replaced, nor is the old deleted.
	put("valv", "old")
	apply("secret")
	if b, _ := os.ReadFile(filepath.Join(root, "valv", "data", "x")); string(b) != "old" {
		t.Fatalf("the old data is gone: %q", b)
	}
}
