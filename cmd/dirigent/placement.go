package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostbackup"
	"github.com/clbi/emergencycompany/internal/oldnames"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/addresses"
)

// movable is a service that company.yaml can place on any host (ADR 0024).
type movable struct {
	// name is the service's name under hosts[].services and the ID of the
	// plan step that deploys it.
	name string
	// address is the service's own address.
	address conductor.ServiceName
	// workloads are the service's workloads.
	workloads []string
}

// movables are the services in company.MovableServices, in the same order.
var movables = []movable{
	{"pki", conductor.SvcPKI, []string{"pki"}},
	{"idp", conductor.SvcID, []string{"idp"}},
	{"vault", conductor.SvcVault, []string{"vault"}},
	{"chat", conductor.SvcChat, []string{"chat"}},
	{"socd", conductor.SvcSOC, []string{"socd"}},
	{"cccp", conductor.SvcCCCP, []string{cccpDB, "cccp"}},
	{"fileserver", conductor.SvcFiles, []string{"fileserver"}},
	{"sambaad", conductor.SvcAD, []string{"sambaad"}},
	{"clientmgmt", conductor.SvcClients, []string{"clientmgmt"}},
	{"windeploy", conductor.SvcDeploy, []string{"windeploy"}},
	{"intranet", conductor.SvcIntranet, []string{"intranet"}},
	{wafStepID, conductor.SvcWAF, []string{wafWorkload}},
}

// followers are steps that deploy on the same host as a movable service
// without being one: the installation media are prepared where the network
// installation runs, and the VM step fetches it there.
var followers = map[string]string{"windowsmedia": "windeploy", "ubuntumedia": "windeploy", "windowsvm": "windeploy"}

// rereaders are the followers that are rerun when the service moves.
var rereaders = map[string]string{"windowsmedia": "windeploy", "ubuntumedia": "windeploy"}

// moveRetention is how long a moved service's data stays on the old host.
const moveRetention = 30 * 24 * time.Hour

// addressesWorkload keeps the service addresses on a host that is not the router.
const addressesWorkload = "addresses"

// placementsFile records where the movable workloads run and the data
// that moved services left behind.
const placementsFile = "placements.json"

func movableNamed(name string) (movable, bool) {
	for _, m := range movables {
		if m.name == name {
			return m, true
		}
	}
	return movable{}, false
}

func movableWithWorkload(w string) (movable, bool) {
	for _, m := range movables {
		if slices.Contains(m.workloads, w) {
			return m, true
		}
	}
	return movable{}, false
}

// addPlacementReads makes the movable steps read their place in the file,
// and the router step all places, since it keeps the addresses (ADR 0024).
func addPlacementReads(steps []plan.Step) []plan.Step {
	for i := range steps {
		id := steps[i].ID
		if _, ok := movableNamed(id); ok {
			steps[i].Reads = append(steps[i].Reads, "placement."+id)
		}
		if svc, ok := rereaders[id]; ok {
			steps[i].Reads = append(steps[i].Reads, "placement."+svc)
		}
		if id == "router" {
			steps[i].Reads = append(steps[i].Reads, "placement")
		}
	}
	return steps
}

// placedHost is the host company.yaml places the step's service on, or
// empty for the router.
func (env *Env) placedHost(ctx context.Context, step string) string {
	svc := step
	if f, ok := followers[step]; ok {
		svc = f
	}
	if _, ok := movableNamed(svc); !ok {
		return ""
	}
	f := env.desired(ctx)
	if f == nil {
		return ""
	}
	return f.Placement()[svc]
}

// placementOf is where each movable service should run: the host in the
// file, or the router.
func (env *Env) placementOf(ctx context.Context, router string) map[string]string {
	out := map[string]string{}
	var p map[string]string
	if f := env.desired(ctx); f != nil {
		p = f.Placement()
	}
	for _, m := range movables {
		out[m.name] = router
		if h := p[m.name]; h != "" {
			out[m.name] = h
		}
	}
	return out
}

// routerAddresses splits the service addresses into those the router keeps
// and those it lets go because their services run on another host.
func (env *Env) routerAddresses(ctx context.Context, s *conductor.Site) (keep, release []string) {
	placed := env.placementOf(ctx, s.RouterHost)
	away := map[conductor.ServiceName]bool{}
	for _, m := range movables {
		if placed[m.name] != s.RouterHost {
			away[m.address] = true
		}
	}
	for _, n := range conductor.ServiceNames {
		a := s.Addr.Services[n].String()
		if away[n] {
			release = append(release, a)
		} else {
			keep = append(keep, a)
		}
	}
	return keep, release
}

// syncAddresses sets the service addresses on the hosts that are not the
// router: each host keeps the addresses of the services placed on it and
// lets go of the others. A host that has never had a service placed on it
// gets nothing.
func (env *Env) syncAddresses(ctx context.Context, sc *plan.StepContext, s *conductor.Site) error {
	placed := env.placementOf(ctx, s.RouterHost)
	var errs []error
	for _, h := range env.Hosts.List() {
		if h.Name == s.RouterHost {
			continue
		}
		var add, release []string
		for _, m := range movables {
			a := s.Addr.Services[m.address].String()
			if placed[m.name] == h.Name {
				add = append(add, a)
			} else {
				release = append(release, a)
			}
		}
		c, err := env.Hosts.Client(h.Name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if len(add) == 0 {
			if list, err := c.List(ctx); err != nil || !hasWorkload(list, addressesWorkload) {
				continue
			}
		}
		info, err := c.Info(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("the host %s: %w", h.Name, err))
			continue
		}
		ip, _, _ := net.SplitHostPort(h.APIAddr)
		card := hostPort(info.Interfaces, ip)
		if card == "" {
			errs = append(errs, fmt.Errorf("the host %s has no card with the address %s for the service addresses", h.Name, ip))
			continue
		}
		cfg := addresses.Config{Card: card, Network: s.Addr.Subnet.String(), Addresses: add, Release: release}
		if _, err := cfg.Parse(); err != nil {
			errs = append(errs, err)
			continue
		}
		sc.Log.Info("service addresses", "host", h.Name, "card", card, "addresses", add)
		if _, err := c.Apply(ctx, agentapi.Workload{Name: addressesWorkload, Kind: agentapi.Container, Service: "addresses",
			HostNetwork: true, Capabilities: []string{"NET_ADMIN"}, Inbound: &agentapi.Inbound{},
			Files: map[string]string{"config.json": conductor.MustJSON(cfg)}}); err != nil {
			errs = append(errs, fmt.Errorf("the service addresses on %s: %w", h.Name, err))
		}
	}
	return errors.Join(errs...)
}

func hasWorkload(list []agentapi.WorkloadStatus, name string) bool {
	return slices.ContainsFunc(list, func(w agentapi.WorkloadStatus) bool { return w.Name == name })
}

// placements is what placementsFile holds.
type placements struct {
	// Deployed is the host each movable workload was last deployed on.
	Deployed map[string]string `json:"deployed"`
	// Moved are workloads that have moved, until their data on the old host
	// has been deleted.
	Moved []*movedWorkload `json:"moved,omitempty"`
}

// movedWorkload is a workload that has moved to another host.
type movedWorkload struct {
	Workload string `json:"workload"`
	From     string `json:"from"`
	To       string `json:"to"`
	// Snapshot is the backup taken on the old host just before the move.
	// Empty for a workload without data in the backup.
	Snapshot string    `json:"snapshot,omitempty"`
	Restored bool      `json:"restored,omitempty"`
	Removed  time.Time `json:"removed"`
}

// placementsMu guards placementsFile.
var placementsMu sync.Mutex

func (env *Env) loadPlacements() (*placements, error) {
	p := &placements{Deployed: map[string]string{}}
	raw, err := os.ReadFile(filepath.Join(env.StateDir, placementsFile))
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, p)
	}
	if p.Deployed == nil {
		p.Deployed = map[string]string{}
	}
	// Saved before the services got English names (ADR 0053).
	for w, h := range p.Deployed {
		if n := oldnames.Workload(w); n != w {
			delete(p.Deployed, w)
			p.Deployed[n] = h
		}
	}
	for _, m := range p.Moved {
		if m.Restored {
			continue // its data lies on the old host under the old name
		}
		m.Workload = oldnames.Workload(m.Workload)
	}
	return p, err
}

// updatePlacements changes placementsFile under the lock.
func (env *Env) updatePlacements(change func(p *placements)) error {
	placementsMu.Lock()
	defer placementsMu.Unlock()
	p, err := env.loadPlacements()
	if err != nil {
		return err
	}
	change(p)
	return writeJSONFile(filepath.Join(env.StateDir, placementsFile), p)
}

// pendingMove is a move of the workload to host whose data is not yet back.
func (p *placements) pendingMove(workload, host string) *movedWorkload {
	for _, m := range p.Moved {
		if m.Workload == workload && m.To == host && !m.Restored {
			return m
		}
	}
	return nil
}

// moveHere moves the workload to s.Host if it runs on another host: it is
// backed up there, removed (its data stays for moveRetention) and recorded,
// so that the data is restored here. It gives the move, or nil when there is
// nothing to move.
func (env *Env) moveHere(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload) (*movedWorkload, error) {
	if !canMove(w.Name) {
		return nil, nil
	}
	placementsMu.Lock()
	p, err := env.loadPlacements()
	placementsMu.Unlock()
	if err != nil {
		return nil, err
	}
	if m := p.pendingMove(w.Name, s.Host); m != nil {
		return m, nil // an earlier attempt stopped half way
	}
	from := p.Deployed[w.Name]
	if from == "" {
		// Deployed before the places were recorded: on the router, if at all.
		from = s.RouterHost
	}
	if from == s.Host {
		return nil, nil
	}
	if _, ok := env.Hosts.Get(from); !ok {
		return nil, nil // the host is no longer paired; the data is gone with it
	}
	c, err := env.Hosts.Client(from)
	if err != nil {
		return nil, err
	}
	list, err := c.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s runs on %s, which does not answer, so its data cannot be moved to %s: %w. Start %s again, or put the service back on %s in company.yaml",
			w.Name, from, s.Host, err, from, from)
	}
	if !hasWorkload(list, w.Name) {
		return nil, nil
	}
	m := &movedWorkload{Workload: w.Name, From: from, To: s.Host}
	if w.Data && (isApp(w.Name) || slices.Contains(backupWorkloads, w.Name)) {
		sc.Progress(0.1, "backing up "+w.Name+" on "+from+" before it moves to "+s.Host)
		if m.Snapshot, err = env.backupForMove(ctx, from, c, w.Name); err != nil {
			return nil, fmt.Errorf("the backup of %s on %s before the move failed, so it still runs there: %w", w.Name, from, err)
		}
	}
	sc.Progress(0.2, "stopping "+w.Name+" on "+from+"; its data stays there for 30 days")
	if err := c.Remove(ctx, w.Name); err != nil {
		return nil, fmt.Errorf("stop %s on %s: %w", w.Name, from, err)
	}
	m.Removed = time.Now().UTC()
	sc.Log.Info("the workload is moving", "workload", w.Name, "from", from, "to", s.Host, "snapshot", m.Snapshot)
	err = env.updatePlacements(func(p *placements) {
		// Data left here by an earlier move is in use again and must not be deleted.
		p.Moved = slices.DeleteFunc(p.Moved, func(o *movedWorkload) bool { return o.Workload == w.Name && o.From == s.Host })
		p.Moved = append(p.Moved, m)
		p.Deployed[w.Name] = ""
	})
	return m, err
}

// backupRunner is the conductor's backup runner, or a new one in tests.
func (env *Env) backupRunner() *backupRunner {
	if env.backups != nil {
		return env.backups
	}
	return newBackupRunner(env, nil)
}

// backupForMove backs up one workload on a host now and gives the snapshot.
func (env *Env) backupForMove(ctx context.Context, host string, c *agentapi.Client, name string) (string, error) {
	r := env.backupRunner()
	if !r.enabled() {
		return "", errors.New("the backup store is not deployed yet, and the data moves through the backup")
	}
	// One backup at a time: wait for the nightly one if it runs.
	r.mu.Lock()
	defer r.mu.Unlock()
	req, err := r.request()
	if err != nil {
		return "", err
	}
	if req.Cert, req.Key, err = env.companyClientCertFor(ctx, host); err != nil {
		return "", err
	}
	req.Workloads = []agentapi.BackupWorkload{{Name: name}}
	st, err := r.backupAndWait(ctx, c, req)
	if err != nil {
		return "", err
	}
	for _, res := range st.Results {
		if res.Name != name {
			continue
		}
		r.record(backupstatus.Backup{Host: host, Workload: res.Name, Time: res.Finished, OK: res.State == agentapi.BackupDone,
			Error: res.Detail, Files: res.FilesChanged, Bytes: res.Bytes, Snapshot: res.Snapshot})
		if res.State != agentapi.BackupDone || res.Snapshot == "" {
			if res.Detail != "" {
				return "", errors.New(res.Detail)
			}
			return "", errors.New("the host reported no snapshot")
		}
		return res.Snapshot, nil
	}
	return "", errors.New("the host reported no backup")
}

// restoreMove restores the moved workload's data on its new host.
func (env *Env) restoreMove(ctx context.Context, sc *plan.StepContext, s *conductor.Site, m *movedWorkload) error {
	if m == nil || m.Restored {
		return nil
	}
	if m.Snapshot != "" {
		r := env.backupRunner()
		req, err := r.request()
		if err != nil {
			return err
		}
		if req.Cert, req.Key, err = env.companyClientCertFor(ctx, s.Host); err != nil {
			return err
		}
		sc.Progress(0.4, "restoring "+m.Workload+" on "+s.Host+" from the backup taken on "+m.From)
		res, err := s.Client.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: m.Workload, Snapshot: m.Snapshot})
		if err != nil {
			return fmt.Errorf("restore %s on %s: %w. The data is still on %s for 30 days", m.Workload, s.Host, err, m.From)
		}
		sc.Log.Info("moved workload restored", "workload", m.Workload, "host", s.Host, "target", res.Target)
	}
	m.Restored = true
	return env.updatePlacements(func(p *placements) {
		for _, o := range p.Moved {
			if o.Workload == m.Workload && o.To == m.To && o.Removed.Equal(m.Removed) {
				o.Restored = true
			}
		}
	})
}

// restoreMoveBefore restores a moved workload whose data is files before it
// starts; restoreMoveAfter restores a database once it has started.
func (env *Env) restoreMoveBefore(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload, m *movedWorkload) error {
	if m == nil || hostbackup.MethodFor(w.Name) == agentapi.BackupPgDump {
		return nil
	}
	return env.restoreMove(ctx, sc, s, m)
}

func (env *Env) restoreMoveAfter(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload, m *movedWorkload) error {
	if m == nil || hostbackup.MethodFor(w.Name) != agentapi.BackupPgDump {
		return nil
	}
	// The database takes a while to start the first time.
	return waitFor(ctx, 3*time.Minute, func() error { return env.restoreMove(ctx, sc, s, m) })
}

// canMove is true for the workloads the file can place on any host: the
// movable services' and the company's own apps.
func canMove(workload string) bool {
	_, ok := movableWithWorkload(workload)
	return ok || isApp(workload)
}

// recordDeployed notes where a movable workload runs. Data it left on that
// host earlier is in use again and must not be deleted.
func (env *Env) recordDeployed(s *conductor.Site, name string) error {
	if !canMove(name) {
		return nil
	}
	return env.updatePlacements(func(p *placements) {
		p.Deployed[name] = s.Host
		p.Moved = slices.DeleteFunc(p.Moved, func(o *movedWorkload) bool { return o.Workload == name && o.From == s.Host })
	})
}

// purgeMoved deletes the data moved workloads left on their old hosts once
// moveRetention has passed. A host that does not answer is tried again
// the next night.
func (env *Env) purgeMoved(ctx context.Context, log *slog.Logger, now time.Time) {
	placementsMu.Lock()
	p, err := env.loadPlacements()
	placementsMu.Unlock()
	if err != nil {
		log.Warn("the moved services could not be read", "error", err)
		return
	}
	done := map[*movedWorkload]bool{}
	for _, m := range p.Moved {
		if !m.Restored || now.Sub(m.Removed) < moveRetention {
			continue
		}
		if _, ok := env.Hosts.Get(m.From); !ok {
			done[m] = true
			continue
		}
		c, err := env.Hosts.Client(m.From)
		if err == nil {
			err = c.PurgeData(ctx, m.Workload)
		}
		if err != nil {
			log.Warn("the data of a moved service could not be deleted", "workload", m.Workload, "host", m.From, "error", err)
			continue
		}
		log.Info("the data of a moved service was deleted", "workload", m.Workload, "host", m.From, "moved", m.Removed)
		done[m] = true
	}
	if len(done) == 0 {
		return
	}
	if err := env.updatePlacements(func(p *placements) {
		p.Moved = slices.DeleteFunc(p.Moved, func(o *movedWorkload) bool {
			for d := range done {
				if o.Workload == d.Workload && o.From == d.From && o.Removed.Equal(d.Removed) {
					return true
				}
			}
			return false
		})
	}); err != nil {
		log.Warn("the moved services could not be saved", "error", err)
	}
}

// exportPlacement lists, for the file, the movable services that run on each
// host. A service that does not run anywhere keeps the place it had in base.
func (env *Env) exportPlacement(ctx context.Context, base *company.Description, hosts []company.Host) []company.Host {
	placementsMu.Lock()
	p, err := env.loadPlacements()
	placementsMu.Unlock()
	if err != nil {
		return hosts
	}
	old := base.Placement()
	at := map[string][]string{}
	for _, m := range movables {
		h := ""
		for _, w := range m.workloads {
			if d := p.Deployed[w]; d != "" {
				h = d
			}
		}
		if h == "" {
			h = old[m.name]
		}
		if h != "" {
			at[h] = append(at[h], m.name)
		}
	}
	for i := range hosts {
		hosts[i].Services = at[hosts[i].Name]
		slices.Sort(hosts[i].Services)
	}
	return hosts
}
