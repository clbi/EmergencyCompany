package runtime

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/oldnames"
)

const (
	labelManaged = "se.emergencycompany.managed"
	labelSpec    = "se.emergencycompany.spec"
)

// Default paths on a host.
const (
	DefaultServiceRootfs = "/usr/lib/emergencycompany/rootfs"
	DefaultDataRoot      = "/var/lib/emergencycompany/vardagent/workloads"
	// DefaultImageDir is the directory on the USB stick with container images as
	// zstd-compressed docker archives (see image/avbilder.txt).
	DefaultImageDir = "/usr/lib/emergencycompany/images"
)

// ArchiveName is the file name for the image ref in the image directory. The same rule
// is used by scripts/hamta-avbilder.sh.
func ArchiveName(ref string) string {
	return strings.NewReplacer("/", "_", ":", "_", "@", "_").Replace(ref) + ".tar.zst"
}

// Containers runs containers with the podman or docker command line.
type Containers struct {
	// Binary is "podman" (default) or "docker". Built-in services
	// (Workload.Service) require podman.
	Binary string
	Run    Runner
	// ServiceRootfs is the root directory with ec-svc that built-in services run from.
	ServiceRootfs string
	// DataRoot is the directory where the workloads' files and data are saved.
	DataRoot string
	// ImageDir is the directory with bundled container images. An image that
	// is missing locally is loaded from there before it is fetched from the internet.
	ImageDir string
	// EnableForwarding turns on IPv4 forwarding for Workload.IPForward.
	// Default is EnableIPv4Forwarding.
	EnableForwarding func() error
}

// EnableIPv4Forwarding turns on IPv4 forwarding and saves the setting in
// /etc/sysctl.d so that it also applies after a restart. Saving can
// fail in live mode (read-only root); that is ignored.
func EnableIPv4Forwarding() error {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		return err
	}
	_ = os.WriteFile("/etc/sysctl.d/90-emergencycompany-router.conf",
		[]byte("# Created by the host agent: the host is the router for the company network.\nnet.ipv4.ip_forward = 1\n"), 0o644)
	return nil
}

func (c *Containers) rootfs() string {
	if c.ServiceRootfs == "" {
		return DefaultServiceRootfs
	}
	return c.ServiceRootfs
}

func (c *Containers) imageDir() string {
	if c.ImageDir == "" {
		return DefaultImageDir
	}
	return c.ImageDir
}

// ensureImage loads the image from the image directory if it is missing locally.
// If there is no archive, `run` fetches the image from the internet as usual;
// a private image is pulled here, with its sign-in.
func (c *Containers) ensureImage(ctx context.Context, w agentapi.Workload) error {
	ref := w.Image
	if _, err := c.run(ctx, "image", "exists", ref); err == nil {
		return nil
	}
	p := filepath.Join(c.imageDir(), ArchiveName(ref))
	if _, err := os.Stat(p); err != nil {
		if w.RegistryAuth != nil {
			return c.pull(ctx, w)
		}
		return nil
	}
	if _, err := c.run(ctx, "load", "-i", p); err != nil {
		return fmt.Errorf("load %s from %s: %w", ref, p, err)
	}
	return nil
}

func (c *Containers) dataRoot() string {
	if c.DataRoot == "" {
		return DefaultDataRoot
	}
	return c.DataRoot
}

var validService = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// validAlias is a name, or a full DNS name when the certificate is made for one.
var validAlias = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62})*$`)

func validate(w agentapi.Workload) error {
	switch {
	case w.Service == "" && w.Image == "":
		return fmt.Errorf("image or service is missing")
	case w.Service != "" && !validService.MatchString(w.Service):
		return fmt.Errorf("invalid service %q", w.Service)
	}
	if w.IPForward && !w.HostNetwork {
		return fmt.Errorf("ipForward requires hostNetwork")
	}
	if w.Network != "" && (w.HostNetwork || !validService.MatchString(w.Network)) {
		return fmt.Errorf("invalid network %q (cannot be combined with hostNetwork)", w.Network)
	}
	for name, ip := range w.Hosts {
		if _, err := netip.ParseAddr(ip); err != nil || name == "" || strings.ContainsAny(name, ": \t\n") {
			return fmt.Errorf("invalid host entry %q -> %q", name, ip)
		}
	}
	for _, d := range w.Devices {
		if !strings.HasPrefix(d, "/dev/") || strings.Contains(d, "..") || strings.ContainsAny(d, ": ") {
			return fmt.Errorf("invalid device %q", d)
		}
	}
	if w.DataPath != "" && (!w.Data || !path.IsAbs(w.DataPath) || path.Clean(w.DataPath) != w.DataPath || w.DataPath == "/" || strings.ContainsAny(w.DataPath, ": \t\n")) {
		return fmt.Errorf("invalid data path %q", w.DataPath)
	}
	if w.Alias != "" && (w.Network == "" || !validAlias.MatchString(w.Alias) || len(w.Alias) > 253) {
		return fmt.Errorf("invalid alias %q (requires network)", w.Alias)
	}
	if a := w.RegistryAuth; a != nil && (w.Image == "" || a.Registry == "" || a.Username == "" || a.Password == "") {
		return fmt.Errorf("registryAuth requires image, registry, username and password")
	}
	if w.Owner < 0 {
		return fmt.Errorf("invalid owner %d", w.Owner)
	}
	for _, p := range w.Ports {
		if p.HostIP != "" {
			if _, err := netip.ParseAddr(p.HostIP); err != nil {
				return fmt.Errorf("invalid address %q for port %d", p.HostIP, p.Host)
			}
		}
	}
	for name := range w.Files {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return fmt.Errorf("invalid file name %q", name)
		}
	}
	return nil
}

// prepare writes the workload's files and creates the data directory.
func (c *Containers) prepare(w agentapi.Workload) error {
	base := filepath.Join(c.dataRoot(), w.Name)
	etc := filepath.Join(base, "etc")
	if err := os.RemoveAll(etc); err != nil {
		return err
	}
	if len(w.Files) > 0 {
		dirMode, mode := fs.FileMode(0o700), fs.FileMode(0o600)
		if strings.HasPrefix(w.Name, agentapi.AppPrefix) {
			// An app may run as any user and only gets the company CA here.
			dirMode, mode = 0o755, 0o644
		}
		if err := os.MkdirAll(etc, dirMode); err != nil {
			return err
		}
		// Not subject to the umask.
		if err := os.Chmod(etc, dirMode); err != nil {
			return err
		}
		for name, content := range w.Files {
			p := filepath.Join(etc, name)
			if err := os.WriteFile(p, []byte(content), mode); err != nil {
				return err
			}
			if err := os.Chmod(p, mode); err != nil {
				return err
			}
		}
	}
	if w.Data {
		if err := os.MkdirAll(filepath.Join(base, "data"), 0o700); err != nil {
			return err
		}
	}
	if w.Owner > 0 {
		for _, d := range []string{etc, filepath.Join(base, "data")} {
			if _, err := os.Stat(d); err != nil {
				continue
			}
			if err := filepath.WalkDir(d, func(p string, _ fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				return os.Lchown(p, w.Owner, w.Owner)
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Containers) bin() string {
	if c.Binary == "" {
		return "podman"
	}
	return c.Binary
}

func (c *Containers) run(ctx context.Context, args ...string) ([]byte, error) {
	r := c.Run
	if r == nil {
		r = Exec
	}
	return r(ctx, c.bin(), args...)
}

// Apply creates the container, or recreates it if the specification has changed.
func (c *Containers) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if err := validate(w); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	if w.Service != "" && w.Image == "" && c.bin() != "podman" {
		return agentapi.WorkloadStatus{}, fmt.Errorf("built-in services require podman")
	}
	if w.IPForward {
		enable := c.EnableForwarding
		if enable == nil {
			enable = EnableIPv4Forwarding
		}
		if err := enable(); err != nil {
			return agentapi.WorkloadStatus{}, fmt.Errorf("turn on IP forwarding: %w", err)
		}
	}
	if err := c.takeOver(ctx, w.Name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	hash := specHash(w)
	// The specification is saved so that the container can be recreated with a new
	// image in the maintenance window (ADR 0021).
	if err := c.saveSpec(w); err != nil {
		return agentapi.WorkloadStatus{}, fmt.Errorf("spara specifikationen: %w", err)
	}
	out, err := c.run(ctx, "inspect", "--type", "container", "--format",
		`{{index .Config.Labels "`+labelSpec+`"}} {{.State.Running}}`, Prefix+w.Name)
	if err == nil {
		f := strings.Fields(string(out))
		if len(f) == 2 && f[0] == hash {
			if f[1] != "true" {
				if _, err := c.run(ctx, "start", Prefix+w.Name); err != nil {
					return agentapi.WorkloadStatus{}, err
				}
			}
			return c.Get(ctx, w.Name)
		}
		if _, err := c.run(ctx, "rm", "-f", "-v", Prefix+w.Name); err != nil {
			return agentapi.WorkloadStatus{}, err
		}
	}
	if err := c.prepare(w); err != nil {
		return agentapi.WorkloadStatus{}, fmt.Errorf("prepare files: %w", err)
	}
	if w.Network != "" {
		if _, err := c.run(ctx, "network", "exists", w.Network); err != nil {
			if _, err := c.run(ctx, "network", "create", w.Network); err != nil {
				// Two steps can create the same network at the same time (for example the chat
				// and CCCP's database); then it is enough that the network exists.
				if _, eerr := c.run(ctx, "network", "exists", w.Network); eerr != nil {
					return agentapi.WorkloadStatus{}, fmt.Errorf("create the network %s: %w", w.Network, err)
				}
			}
		}
	}
	if w.Image != "" {
		if err := c.ensureImage(ctx, w); err != nil {
			return agentapi.WorkloadStatus{}, err
		}
	}
	if _, err := c.run(ctx, c.runArgs(w, hash)...); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	return c.Get(ctx, w.Name)
}

// takeOver removes the container that ran the workload under its old Swedish
// name and gives its directory, with the data, the new name (ADR 0053). If the
// new directory already has data, nothing is touched.
func (c *Containers) takeOver(ctx context.Context, name string) error {
	old := oldnames.WorkloadBefore(name)
	if old == "" {
		return nil
	}
	from, to := filepath.Join(c.dataRoot(), old), filepath.Join(c.dataRoot(), name)
	_, gerr := c.Get(ctx, old)
	_, derr := os.Stat(from)
	if gerr != nil && derr != nil {
		return nil
	}
	if gerr == nil {
		// The old one has the same ports, and must not write while its data moves.
		if _, err := c.run(ctx, "rm", "-f", "-v", Prefix+old); err != nil {
			return fmt.Errorf("remove %s, which is now called %s: %w", old, name, err)
		}
	}
	if derr != nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(to, "data")); err == nil {
		return nil
	}
	// Without data there is only configuration, which Apply writes anew.
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return fmt.Errorf("move the data of %s to %s: %w", old, name, err)
	}
	return nil
}

func (c *Containers) runArgs(w agentapi.Workload, hash string) []string {
	args := []string{"run", "-d", "--name", Prefix + w.Name,
		"--restart", "always",
		"--label", labelManaged + "=true",
		"--label", labelSpec + "=" + hash,
		"--hostname", w.Name,
	}
	if w.HostNetwork {
		args = append(args, "--network", "host")
	}
	if w.Network != "" {
		args = append(args, "--network", w.Network)
	}
	if w.Alias != "" {
		args = append(args, "--network-alias", w.Alias)
	}
	keys := make([]string, 0, len(w.Env))
	for k := range w.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-e", k+"="+w.Env[k])
	}
	for _, p := range w.Ports {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		hp := fmt.Sprintf("%d", p.Host)
		if p.HostIP != "" {
			hp = net.JoinHostPort(p.HostIP, hp)
		}
		args = append(args, "-p", fmt.Sprintf("%s:%d/%s", hp, p.Container, proto))
	}
	for _, v := range w.Volumes {
		m := v.Host + ":" + v.Container
		var opts []string
		if v.ReadOnly {
			opts = append(opts, "ro")
		}
		if v.Propagation != "" {
			opts = append(opts, v.Propagation)
		}
		if len(opts) > 0 {
			m += ":" + strings.Join(opts, ",")
		}
		args = append(args, "-v", m)
	}
	base := filepath.Join(c.dataRoot(), w.Name)
	if len(w.Files) > 0 {
		args = append(args, "-v", filepath.Join(base, "etc")+":/etc/ec:ro")
	}
	if w.Data {
		at := w.DataPath
		if at == "" {
			at = "/data"
		}
		args = append(args, "-v", filepath.Join(base, "data")+":"+at)
	}
	hostNames := make([]string, 0, len(w.Hosts))
	for n := range w.Hosts {
		hostNames = append(hostNames, n)
	}
	sort.Strings(hostNames)
	for _, n := range hostNames {
		args = append(args, "--add-host", n+":"+w.Hosts[n])
	}
	for _, d := range w.Devices {
		args = append(args, "--device", d)
	}
	for _, cap := range w.Capabilities {
		args = append(args, "--cap-add", cap)
	}
	switch {
	case w.Service != "" && w.Image != "":
		// The service runs in an image with the programs it needs, and ec-svc
		// is mounted in from the host's root directory for services.
		args = append(args, "-v", filepath.Join(c.rootfs(), "ec-svc")+":/ec-svc:ro", "--entrypoint", "/ec-svc", w.Image, w.Service)
		return append(args, w.Args...)
	case w.Service != "":
		args = append(args, "--read-only", "--rootfs", c.rootfs(), "/ec-svc", w.Service)
		return append(args, w.Args...)
	}
	args = append(args, w.Image)
	return append(args, w.Args...)
}

// Get fetches the container's state.
func (c *Containers) Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	out, err := c.run(ctx, "inspect", "--type", "container", "--format",
		`{{index .Config.Labels "`+labelManaged+`"}}|{{.Config.Image}}|{{.State.Status}}|{{.RestartCount}}`, Prefix+name)
	if err != nil {
		return agentapi.WorkloadStatus{}, ErrNotFound
	}
	f := strings.SplitN(strings.TrimSpace(string(out)), "|", 4)
	if len(f) < 3 || f[0] != "true" {
		return agentapi.WorkloadStatus{}, ErrNotFound
	}
	st := status(name, f[1], f[2])
	if len(f) == 4 {
		st.Restarts, _ = strconv.Atoi(f[3])
	}
	return st, nil
}

func status(name, image, state string) agentapi.WorkloadStatus {
	s := agentapi.WorkloadStatus{Name: name, Kind: agentapi.Container, Image: image, Detail: state}
	if state == "running" {
		s.State = agentapi.Running
	} else {
		s.State = agentapi.Stopped
	}
	return s
}

// List lists the host agent's containers.
func (c *Containers) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	out, err := c.run(ctx, "ps", "-a", "--filter", "label="+labelManaged+"=true",
		"--format", "{{.Names}}|{{.Image}}|{{.State}}")
	if err != nil {
		return nil, err
	}
	var list []agentapi.WorkloadStatus
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.SplitN(line, "|", 3)
		if len(f) != 3 || !strings.HasPrefix(f[0], Prefix) {
			continue
		}
		list = append(list, status(strings.TrimPrefix(f[0], Prefix), f[1], f[2]))
	}
	return list, nil
}

// Logs gives the container's latest lines log lines, both stdout and stderr.
func (c *Containers) Logs(ctx context.Context, name string, lines int) (string, error) {
	if _, err := c.Get(ctx, name); err != nil {
		return "", err
	}
	lines = max(1, min(lines, MaxLogLines))
	args := []string{"logs", "--tail", strconv.Itoa(lines), Prefix + name}
	if c.Run != nil {
		out, err := c.Run(ctx, c.bin(), args...)
		return string(out), err
	}
	// The services log to stderr, so both streams are needed.
	out, err := exec.CommandContext(ctx, c.bin(), args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s logs: %s", c.bin(), strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// PurgeData deletes the data of a removed container (DataPurger).
func (c *Containers) PurgeData(ctx context.Context, name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if _, err := c.Get(ctx, name); err == nil {
		return fmt.Errorf("the workload %q still exists; remove it first", name)
	}
	return os.RemoveAll(filepath.Join(c.dataRoot(), name))
}

// Remove removes the container.
func (c *Containers) Remove(ctx context.Context, name string) error {
	if _, err := c.Get(ctx, name); err != nil {
		return err
	}
	if _, err := c.run(ctx, "rm", "-f", "-v", Prefix+name); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(c.dataRoot(), name, specFile))
	// The configuration is removed, but data remains if the service is started again.
	return os.RemoveAll(filepath.Join(c.dataRoot(), name, "etc"))
}
