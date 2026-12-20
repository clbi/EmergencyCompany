package runtime

import (
	"context"
	"fmt"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// VMs kör virtuella maskiner via libvirt (virsh och virt-install).
type VMs struct {
	Run Runner
	// Connect är libvirt-URI, standard qemu:///system.
	Connect string
}

func (v *VMs) uri() string {
	if v.Connect == "" {
		return "qemu:///system"
	}
	return v.Connect
}

func (v *VMs) virsh(ctx context.Context, args ...string) ([]byte, error) {
	r := v.Run
	if r == nil {
		r = Exec
	}
	return r(ctx, "virsh", append([]string{"--connect", v.uri()}, args...)...)
}

// Apply skapar och startar VM:en om den inte finns, eller startar den om den
// är avstängd. En ändrad specifikation för en befintlig VM tillämpas inte;
// VM:ar har tillstånd på disken och byts bara ut genom Remove och Apply.
func (v *VMs) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if s, err := v.Get(ctx, w.Name); err == nil {
		if s.State != agentapi.Running {
			if _, err := v.virsh(ctx, "start", Prefix+w.Name); err != nil {
				return agentapi.WorkloadStatus{}, err
			}
		}
		return v.Get(ctx, w.Name)
	}
	if w.Image == "" {
		return agentapi.WorkloadStatus{}, fmt.Errorf("disk (image) saknas för VM")
	}
	r := v.Run
	if r == nil {
		r = Exec
	}
	if _, err := r(ctx, "virt-install", installArgs(w, v.uri())...); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	if _, err := v.virsh(ctx, "autostart", Prefix+w.Name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	return v.Get(ctx, w.Name)
}

func installArgs(w agentapi.Workload, uri string) []string {
	mem, cpus, bridge := w.MemoryMB, w.CPUs, w.Bridge
	if mem == 0 {
		mem = 2048
	}
	if cpus == 0 {
		cpus = 2
	}
	if bridge == "" {
		bridge = "br0"
	}
	return []string{
		"--connect", uri,
		"--name", Prefix + w.Name,
		"--memory", fmt.Sprint(mem),
		"--vcpus", fmt.Sprint(cpus),
		"--import",
		"--disk", "path=" + w.Image + ",format=qcow2,bus=virtio",
		"--network", "bridge=" + bridge + ",model=virtio",
		"--osinfo", "detect=on,require=off",
		"--graphics", "vnc,listen=127.0.0.1",
		"--noautoconsole",
	}
}

// Get hämtar VM:ens tillstånd.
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

// List listar värdagentens VM:ar.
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

// Remove stänger av och tar bort VM:en. Disken lämnas kvar.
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
	_, err = v.virsh(ctx, "undefine", Prefix+name, "--nvram")
	return err
}
