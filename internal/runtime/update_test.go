package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// updPodman simulates podman for the updates: containers with image and
// start time, and a local image store where pull can give a new image.
type updPodman struct {
	images  map[string]string // referens -> id
	remote  map[string]string // reference -> id after pull
	ctrs    map[string]*updCtr
	offline bool
	ran     []string
}

type updCtr struct {
	image   string // id
	started time.Time
	spec    string
}

func (f *updPodman) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.ran = append(f.ran, strings.Join(args, " "))
	last := args[len(args)-1]
	switch {
	case args[0] == "ps":
		var lines []string
		for n := range f.ctrs {
			lines = append(lines, n+"|img|running")
		}
		return []byte(strings.Join(lines, "\n")), nil
	case args[0] == "image" && args[1] == "inspect":
		id, ok := f.images[last]
		if !ok {
			return nil, errors.New("no such image")
		}
		return []byte(id + "\n"), nil
	case args[0] == "image" && args[1] == "exists":
		if _, ok := f.images[last]; !ok {
			return nil, errors.New("no such image")
		}
	case args[0] == "pull":
		if f.offline {
			return nil, errors.New("dial tcp: no route to host")
		}
		f.images[last] = f.remote[last]
	case args[0] == "inspect":
		c, ok := f.ctrs[last]
		if !ok {
			return nil, errors.New("no such container")
		}
		switch {
		case strings.Contains(args[4], "StartedAt"):
			return []byte(c.image + "|" + strconv.FormatInt(c.started.Unix(), 10)), nil
		case strings.Contains(args[4], labelSpec):
			return []byte(c.spec + " true"), nil
		default:
			return []byte("true|img|running|0"), nil
		}
	case args[0] == "rm":
		delete(f.ctrs, last)
	case args[0] == "run":
		var name, spec, image string
		for i, a := range args {
			switch {
			case a == "--name":
				name = args[i+1]
			case a == "--label" && strings.HasPrefix(args[i+1], labelSpec):
				spec = strings.SplitN(args[i+1], "=", 2)[1]
			case strings.Contains(a, ":") && f.images[a] != "":
				image = f.images[a]
			}
		}
		f.ctrs[name] = &updCtr{image: image, started: time.Now(), spec: spec}
	}
	return nil, nil
}

func TestPullPendingRestart(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	_ = os.MkdirAll(rootfs, 0o755)
	svc := filepath.Join(rootfs, "ec-svc")
	_ = os.WriteFile(svc, []byte("v1"), 0o755)
	f := &updPodman{
		images: map[string]string{"docker.io/library/postgres:16-alpine": "sha-16.4"},
		remote: map[string]string{"docker.io/library/postgres:16-alpine": "sha-16.6"},
		ctrs:   map[string]*updCtr{},
	}
	c := &Containers{Binary: "podman", Run: f.run, DataRoot: filepath.Join(dir, "data"), ServiceRootfs: rootfs, ImageDir: dir}
	ctx := context.Background()
	for _, w := range []agentapi.Workload{
		{Name: "chatt-db", Kind: agentapi.Container, Image: "docker.io/library/postgres:16-alpine", Data: true, Env: map[string]string{"POSTGRES_PASSWORD": "hemligt"}},
		{Name: "dns", Kind: agentapi.Container, Service: "dns"},
	} {
		if _, err := c.Apply(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := os.Stat(filepath.Join(dir, "data", "chatt-db", specFile)); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the specification was not saved protected: %v", st)
	}
	if p, _ := c.Pending(ctx); len(p) != 0 {
		t.Fatalf("nothing should wait directly after start: %v", p)
	}

	// Without internet nothing changes.
	f.offline = true
	if _, err := c.Pull(ctx); err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("error without internet: %v", err)
	}
	f.offline = false
	changed, err := c.Pull(ctx)
	if err != nil || !reflect.DeepEqual(changed, []agentapi.ImageCheck{
		{Image: "docker.io/library/postgres:16-alpine", Workloads: []string{"chatt-db"}, Changed: true}, {Workloads: []string{"dns"}}}) {
		t.Fatalf("pull: %v %v", changed, err)
	}
	// A new ec-svc (from a release) makes the services with it wait too.
	later := time.Now().Add(time.Hour)
	_ = os.Chtimes(svc, later, later)
	p, err := c.Pending(ctx)
	if err != nil || !reflect.DeepEqual(slices.Sorted(slices.Values(p)), []string{"chatt-db", "dns"}) {
		t.Fatalf("waiting: %v %v", p, err)
	}

	if _, err := c.Restart(ctx, "chatt-db"); err != nil {
		t.Fatal(err)
	}
	if got := f.ctrs["ec-chatt-db"]; got == nil || got.image != "sha-16.6" {
		t.Fatalf("the container did not get the new image: %+v", got)
	}
	f.ctrs["ec-dns"].started = later.Add(time.Minute)
	if p, _ := c.Pending(ctx); len(p) != 0 {
		t.Fatalf("still waiting: %v", p)
	}
	if err := c.Remove(ctx, "chatt-db"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "chatt-db", specFile)); !os.IsNotExist(err) {
		t.Fatal("the specification with passwords remained after removal")
	}
}

// A private image is pulled with its sign-in, which is gone from the disk
// afterwards, and Update pulls again and recreates the container.
func TestPrivateImage(t *testing.T) {
	ctx := context.Background()
	const ref = "ghcr.io/clbi/minapp:1.2"
	f := &updPodman{images: map[string]string{}, remote: map[string]string{ref: "one"}, ctrs: map[string]*updCtr{}}
	var authfile, auth string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if i := slices.Index(args, "--authfile"); i >= 0 {
			authfile = args[i+1]
			b, err := os.ReadFile(authfile)
			if err != nil {
				t.Error(err)
			}
			auth = string(b)
		}
		return f.run(ctx, name, args...)
	}
	c := &Containers{Run: run, DataRoot: t.TempDir(), ServiceRootfs: t.TempDir(), ImageDir: t.TempDir()}
	w := agentapi.Workload{Name: "app-minapp", Image: ref, Network: "apps", Alias: "minapp", Data: true, DataPath: "/var/lib/minapp",
		RegistryAuth: &agentapi.RegistryAuth{Registry: "ghcr.io", Username: "clbi", Password: "token"}}
	if _, err := c.Apply(ctx, w); err != nil {
		t.Fatal(err)
	}
	if auth != `{"auths":{"ghcr.io":{"auth":"Y2xiaTp0b2tlbg=="}}}` {
		t.Fatalf("authfile: %s", auth)
	}
	if _, err := os.Stat(authfile); !os.IsNotExist(err) {
		t.Fatal("the sign-in is still on the disk")
	}
	ran := strings.Join(f.ran, "\n")
	if !strings.Contains(ran, "--network-alias minapp") || !strings.Contains(ran, "/data:/var/lib/minapp") || strings.Contains(ran, "token") {
		t.Fatalf("podman:\n%s", ran)
	}
	h := specHash(w)
	w.RegistryAuth = nil
	if specHash(w) != h {
		t.Fatal("a new token should not recreate the container")
	}

	f.remote[ref] = "two"
	if _, err := c.Update(ctx, "app-minapp"); err != nil {
		t.Fatal(err)
	}
	if got := f.ctrs["ec-app-minapp"].image; got != "two" {
		t.Fatalf("image %s", got)
	}
	// Without internet the app keeps running.
	f.offline = true
	if _, err := c.Update(ctx, "app-minapp"); err == nil || f.ctrs["ec-app-minapp"] == nil {
		t.Fatalf("offline: %v", err)
	}
	for _, bad := range []agentapi.Workload{
		{Image: "x", DataPath: "/x"}, {Image: "x", Data: true, DataPath: "/"}, {Image: "x", Data: true, DataPath: "/a/../b"},
		{Image: "x", Data: true, DataPath: "/a:ro"}, {Image: "x", Alias: "a"}, {Image: "x", RegistryAuth: &agentapi.RegistryAuth{}},
	} {
		if validate(bad) == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestStartAll(t *testing.T) {
	f := &updPodman{}
	c := &Containers{Run: f.run}
	if err := c.StartAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Only ours, and only those that should always run.
	want := []string{"start --all --filter restart-policy=always --filter label=" + labelManaged + "=true"}
	if !reflect.DeepEqual(f.ran, want) {
		t.Fatalf("%q", f.ran)
	}
}
