package runtime

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// DefaultVMImageDir is the directory for the VMs' disks.
const DefaultVMImageDir = "/var/lib/libvirt/images"

// VMs runs virtual machines via libvirt (virsh and virt-install).
type VMs struct {
	Run Runner
	// Connect is the libvirt URI, default qemu:///system.
	Connect string
	// ImageDir is the directory for new disks and answer-file discs.
	ImageDir string
	// KeyPresses is how long Enter is sent after starting from an
	// installation disc, so that "Press any key to boot from CD" is passed.
	// Default 40 seconds; negative turns it off.
	KeyPresses time.Duration
}

func (v *VMs) uri() string {
	if v.Connect == "" {
		return "qemu:///system"
	}
	return v.Connect
}

func (v *VMs) imageDir() string {
	if v.ImageDir == "" {
		return DefaultVMImageDir
	}
	return v.ImageDir
}

func (v *VMs) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r := v.Run
	if r == nil {
		r = Exec
	}
	return r(ctx, name, args...)
}

func (v *VMs) virsh(ctx context.Context, args ...string) ([]byte, error) {
	return v.run(ctx, "virsh", append([]string{"--connect", v.uri()}, args...)...)
}

func validateVM(w agentapi.Workload) error {
	if w.Image == "" && w.DiskGB <= 0 {
		return fmt.Errorf("disk (image) or diskGB is missing for the VM")
	}
	if w.InstallISO != "" && !filepath.IsAbs(w.InstallISO) {
		return fmt.Errorf("installISO must be an absolute path")
	}
	if w.MAC != "" {
		if _, err := net.ParseMAC(w.MAC); err != nil {
			return fmt.Errorf("invalid MAC address %q", w.MAC)
		}
	}
	for name := range w.InstallFiles {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return fmt.Errorf("invalid file name %q", name)
		}
	}
	return nil
}

// Apply creates and starts the VM if it does not exist, or starts it if it
// is switched off. A changed specification for an existing VM is not applied;
// VMs have state on the disk and are only replaced through Remove and Apply.
func (v *VMs) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if s, err := v.Get(ctx, w.Name); err == nil {
		if s.State != agentapi.Running {
			if _, err := v.virsh(ctx, "start", Prefix+w.Name); err != nil {
				return agentapi.WorkloadStatus{}, err
			}
		}
		return v.Get(ctx, w.Name)
	}
	if err := validateVM(w); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	disk := w.Image
	if disk == "" {
		disk = filepath.Join(v.imageDir(), Prefix+w.Name+".qcow2")
		if _, err := os.Stat(disk); err != nil {
			if err := os.MkdirAll(v.imageDir(), 0o711); err != nil {
				return agentapi.WorkloadStatus{}, err
			}
			if _, err := v.run(ctx, "qemu-img", "create", "-q", "-f", "qcow2", disk, fmt.Sprintf("%dG", w.DiskGB)); err != nil {
				return agentapi.WorkloadStatus{}, err
			}
		}
	}
	extra := ""
	if len(w.InstallFiles) > 0 {
		var err error
		if extra, err = v.filesISO(ctx, w); err != nil {
			return agentapi.WorkloadStatus{}, fmt.Errorf("disc with answer file: %w", err)
		}
	}
	if _, err := v.run(ctx, "virt-install", installArgs(w, v.uri(), disk, extra)...); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	if _, err := v.virsh(ctx, "autostart", Prefix+w.Name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	if w.InstallISO != "" && v.KeyPresses >= 0 {
		go v.pressKeys(context.WithoutCancel(ctx), w.Name)
	}
	return v.Get(ctx, w.Name)
}

// filesISO writes InstallFiles to a small ISO with xorriso.
func (v *VMs) filesISO(ctx context.Context, w agentapi.Workload) (string, error) {
	dir, err := os.MkdirTemp("", "ec-iso-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	names := make([]string, 0, len(w.InstallFiles))
	for n := range w.InstallFiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(w.InstallFiles[n]), 0o600); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(v.imageDir(), 0o711); err != nil {
		return "", err
	}
	iso := filepath.Join(v.imageDir(), Prefix+w.Name+"-svarsfil.iso")
	_ = os.Remove(iso)
	if _, err := v.run(ctx, "xorriso", "-as", "mkisofs", "-quiet", "-J", "-r", "-V", "EC_SVARSFIL", "-o", iso, dir); err != nil {
		return "", err
	}
	return iso, nil
}

// pressKeys sends Enter to the VM a while after start, so that the Windows
// installation disc starts without anyone pressing a key.
func (v *VMs) pressKeys(ctx context.Context, name string) {
	d := v.KeyPresses
	if d == 0 {
		d = 40 * time.Second
	}
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		_, _ = v.virsh(ctx, "send-key", Prefix+name, "KEY_ENTER")
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func installArgs(w agentapi.Workload, uri, disk, extraISO string) []string {
	mem, cpus, bridge := w.MemoryMB, w.CPUs, w.Bridge
	if mem == 0 {
		mem = 2048
		if w.Windows {
			mem = 4096
		}
	}
	if cpus == 0 {
		cpus = 2
	}
	if bridge == "" {
		bridge = "br0"
	}
	bus, nic := "virtio", "virtio"
	if w.Windows {
		bus, nic = "sata", "e1000e"
	}
	network := "bridge=" + bridge + ",model=" + nic
	if w.MAC != "" {
		network += ",mac=" + w.MAC
	}
	args := []string{
		"--connect", uri,
		"--name", Prefix + w.Name,
		"--memory", fmt.Sprint(mem),
		"--vcpus", fmt.Sprint(cpus),
		"--disk", "path=" + disk + ",format=qcow2,bus=" + bus,
		"--network", network,
		"--graphics", "vnc,listen=127.0.0.1",
		"--noautoconsole",
	}
	if w.InstallISO != "" {
		args = append(args, "--cdrom", w.InstallISO)
	} else {
		args = append(args, "--import")
	}
	if extraISO != "" {
		args = append(args, "--disk", "path="+extraISO+",device=cdrom,bus=sata")
	}
	if w.Windows {
		args = append(args,
			"--osinfo", "win11",
			"--boot", "uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes",
			"--tpm", "backend.type=emulator,backend.version=2.0,model=tpm-crb",
			"--features", "smm.state=on",
		)
	} else {
		args = append(args, "--osinfo", "detect=on,require=off")
	}
	return args
}

// Get fetches the VM's state.
func (v *VMs) Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	out, err := v.virsh(ctx, "domstate", Prefix+name)
	if err != nil {
		return agentapi.WorkloadStatus{}, ErrNotFound
	}
	state := strings.TrimSpace(string(out))
	s := agentapi.WorkloadStatus{Name: name, Kind: agentapi.VM, State: agentapi.Stopped, Detail: state}
	if state == "running" {
		s.State = agentapi.Running
	}
	return s, nil
}

// List lists the host agent's VMs.
func (v *VMs) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	out, err := v.virsh(ctx, "list", "--all", "--name")
	if err != nil {
		return nil, err
	}
	var list []agentapi.WorkloadStatus
	for _, n := range strings.Fields(string(out)) {
		if !strings.HasPrefix(n, Prefix) {
			continue
		}
		if s, err := v.Get(ctx, strings.TrimPrefix(n, Prefix)); err == nil {
			list = append(list, s)
		}
	}
	return list, nil
}

// Remove switches off and removes the VM. The disk is left.
func (v *VMs) Remove(ctx context.Context, name string) error {
	s, err := v.Get(ctx, name)
	if err != nil {
		return err
	}
	if s.State == agentapi.Running {
		if _, err := v.virsh(ctx, "destroy", Prefix+name); err != nil {
			return err
		}
	}
	_, err = v.virsh(ctx, "undefine", Prefix+name, "--nvram", "--tpm")
	return err
}
