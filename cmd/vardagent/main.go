// Command vardagent runs service containers and VMs on behalf of the conductor.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"github.com/clbi/emergencycompany/internal/backupdisk"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/banner"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/hostbackup"
	"github.com/clbi/emergencycompany/internal/hostfw"
	"github.com/clbi/emergencycompany/internal/hostnet"
	"github.com/clbi/emergencycompany/internal/hostusage"
	"github.com/clbi/emergencycompany/internal/logfwd"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/media"
	"github.com/clbi/emergencycompany/internal/netconfig"
	"github.com/clbi/emergencycompany/internal/nettest"
	"github.com/clbi/emergencycompany/internal/osupdate"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/role"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/version"
)

func main() {
	var (
		showVersion = flag.Bool("version", false, "print the version and exit")
		listen      = flag.String("listen", ":7443", "address for the API")
		stateDir    = flag.String("state-dir", "/var/lib/emergencycompany/vardagent", "directory for certificates, state and log buffer")
		ctrBinary   = flag.String("container-binary", "podman", "podman or docker")
		rootfs      = flag.String("service-rootfs", runtime.DefaultServiceRootfs, "root directory with ec-svc for built-in services")
		ttys        = flag.String("banner-tty", "", "comma-separated terminals where the pairing code is shown, for example /dev/tty1,/dev/ttyS0")
		cccpTool    = flag.String("cccp-tool", cccpscan.DefaultToolZip, "the CCCP tool (zip) for the host's own audit")
		rollFil     = flag.String("roll", role.Path, "the file with the machine's role")
		kodFil      = flag.String("lokal-kod", role.CodePath, "where the pairing code is left for the conductor when it runs on the same machine")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	// When the conductor runs on the same machine (ADR 0023) it gets the
	// pairing code from a file instead of from the screen.
	if !role.IsSammaMaskin(*rollFil) {
		*kodFil = ""
	}
	if err := run(*listen, *stateDir, *ctrBinary, *rootfs, *cccpTool, *rollFil, *kodFil, strings.Split(*ttys, ",")); err != nil {
		fmt.Fprintln(os.Stderr, "vardagent:", err)
		os.Exit(1)
	}
}

func run(listen, stateDir, ctrBinary, serviceRootfs, cccpTool, rollFil, localCode string, ttys []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Podman keeps a container's supervisor (conmon) in the service that started
	// the container when systemd has set INVOCATION_ID. The containers would then
	// be stopped with the host agent every time it restarts for an update. Without
	// it each supervisor gets a scope of its own.
	if err := os.Unsetenv("INVOCATION_ID"); err != nil {
		return err
	}

	// A host from before the web application firewall puts the program with the
	// others when it is updated, and not in the services' root directory (ADR 0035).
	if err := os.Rename("/usr/local/bin/waf", filepath.Join(serviceRootfs, "waf")); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "vardagent: the web application firewall:", err)
	}

	exp, err := logging.NewExporter(filepath.Join(stateDir, "logg"), "vardagent")
	if err != nil {
		return err
	}
	go exp.Run(ctx, 10*time.Second)
	log := logging.New(logging.Options{Component: "vardagent", Output: os.Stderr, Exporter: exp})

	rt := runtime.Multi{}
	var apiRT runtime.Runtime = rt
	kinds := []agentapi.Kind{}
	var images *hostagent.ImageUpdater
	if _, err := exec.LookPath(ctrBinary); err == nil {
		ctrs := &runtime.Containers{
			Binary:        ctrBinary,
			ServiceRootfs: serviceRootfs,
			DataRoot:      filepath.Join(stateDir, "workloads"),
		}
		rt[agentapi.Container] = ctrs
		kinds = append(kinds, agentapi.Container)
		// The images are fetched again every night (ADR 0021).
		images = &hostagent.ImageUpdater{C: ctrs, Log: log, Hour: 4}
		go images.Run(ctx)
		go func() {
			if err := ctrs.StartAll(ctx); err != nil {
				log.Warn("cannot start the containers that have stopped", "error", err)
			}
		}()
	}
	if _, err := exec.LookPath("virsh"); err == nil {
		rt[agentapi.VM] = &runtime.VMs{}
		kinds = append(kinds, agentapi.VM)
	}
	upgrader := &osupdate.Upgrader{Log: log}
	usage := &hostusage.Sampler{}
	go usage.Run(ctx)
	info := func() agentapi.HostInfo {
		h, _ := os.Hostname()
		ifs, err := hostnet.Default.Interfaces()
		if err != nil {
			log.Warn("cannot list network cards", "error", err)
		}
		mem, err := hostusage.ReadMemory()
		if err != nil {
			log.Warn("cannot read the memory size", "error", err)
		}
		upd := osupdate.Read("/")
		upgrader.Status(&upd)
		if images != nil {
			upd.PendingWorkloads = images.Pending(ctx)
		}
		return agentapi.HostInfo{Hostname: h, Version: version.Version, CPUs: goruntime.NumCPU(), MemoryMB: mem.TotalMB, Usage: usage.Usage(), Kinds: kinds,
			Interfaces: ifs, Nameservers: hostnet.Default.Nameservers(), Updates: &upd}
	}

	// The network settings can be changed from the conductor and on the
	// machine's own screen, already before the pairing (ADR 0036).
	netman := netconfig.NewManager(rollFil, log)
	if netman != nil {
		go netman.Watch(ctx)
		netconfig.StartMenu(ctx, log)
	}

	tlsDir := filepath.Join(stateDir, "tls")
	if !pairing.Paired(tlsDir) {
		if err := pair(ctx, tlsDir, log, ttys, localCode); err != nil {
			return err
		}
	}
	// Logs from the containers and the system journal go along to socd.
	fwd := &logfwd.Forwarder{Exporter: exp, StateDir: filepath.Join(stateDir, "logg"), Log: log}
	if _, ok := rt[agentapi.Container]; ok {
		fwd.Podman = ctrBinary
	}
	if _, err := os.Stat("/run/systemd/journal/socket"); err == nil {
		fwd.Journal = true
	}
	go fwd.Run(ctx)
	// The host audits itself with CCCP once the conductor has said where
	// the CCCP server is (ADR 0017).
	cccp := cccpscan.StartLocal(ctx, filepath.Join(stateDir, "cccp"), cccpTool, log)

	backup := &hostbackup.Backup{
		Restic:    filepath.Join(serviceRootfs, "restic"),
		Container: ctrBinary,
		Runtime:   rt,
		DataRoot:  filepath.Join(stateDir, "workloads"),
		StateDir:  stateDir,
		Log:       log,
	}
	if _, err := os.Stat(backup.Restic); err != nil {
		backup.Restic = "" // restic in PATH
	}

	// The host's own firewall (ADR 0016). It is loaded after pairing, so that
	// the pairing port is open until then.
	guard := &hostfw.Guard{StatePath: filepath.Join(stateDir, "guard.json")}
	fw := &hostfw.Firewall{StatePath: filepath.Join(stateDir, "brandvagg.json"), Conductor: localCode != ""}
	if _, err := exec.LookPath("nft"); err == nil {
		if c, ok := rt[agentapi.Container]; ok {
			if list, err := c.List(ctx); err == nil {
				var names []string
				for _, w := range list {
					names = append(names, w.Name)
				}
				fw.Adopt(names)
			}
		}
		if err := fw.Apply(ctx); err != nil {
			log.Warn("the host firewall could not be loaded", "error", err)
		}
		log.Info("the host firewall", "mode", fw.Status())
		if err := guard.Apply(ctx); err != nil {
			log.Warn("the guard for the web services could not be loaded", "error", err)
		}
		apiRT = runtime.Firewalled{Runtime: rt, FW: fw}
	} else {
		log.Warn("nft is missing, the host has no firewall of its own")
	}

	var netOpt hostagent.Option = func(*http.ServeMux, *slog.Logger) {}
	if netman != nil {
		netOpt = hostagent.WithNetwork(netman)
		// A conductor on the same machine reads the address itself.
		if localCode == "" {
			go func() {
				h, _ := os.Hostname()
				if err := pairing.AnnouncePaired(ctx, netconfig.Bridge, pairing.Announcement{Hostname: h, Port: pairing.APIPort}, 15*time.Second); err != nil {
					log.Warn("could not announce the host's address", "error", err)
				}
			}()
		}
	}

	tlsConf, err := serverTLS(tlsDir)
	if err != nil {
		return fmt.Errorf("the host is not paired with a conductor (%w)", err)
	}
	srv := &http.Server{
		Addr: listen,
		Handler: hostagent.Handler(apiRT, info, log, hostagent.WithMedia(&media.Store{Log: log}), hostagent.WithDisks(backupdisk.Exec), hostagent.WithReboot(osupdate.Reboot),
			hostagent.WithProgram(&programupdate.Installer{Current: version.Version, TempDir: filepath.Join(stateDir, "program")}, filepath.Join(stateDir, "program"), func() {
				// systemd starts the host agent again with the new programs (Restart=always).
				os.Exit(0)
			}), hostagent.WithBackup(backup), hostagent.WithImages(images), hostagent.WithSecurityUpdates(func() { upgrader.Start(ctx) }), hostagent.WithFirewall(hostfw.List), hostagent.WithGuard(guard.Set), hostagent.WithInternetTest(nettest.New().Run), netOpt, hostagent.WithLogging(func(l agentapi.Logging) error {
				err := exp.Configure(logging.Settings{Address: l.Address, ServerName: l.ServerName, CA: l.CA, Cert: l.Cert, Key: l.Key})
				if err == nil {
					go func() { _ = exp.Flush(context.WithoutCancel(ctx)) }()
				}
				return err
			}), hostagent.WithCCCP(func(c agentapi.CCCP) error {
				return cccp.Configure(cccpscan.Settings{Server: c.Server, Token: c.Token, CA: c.CA, Address: c.Address})
			})),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Info("vardagent starting", "version", version.Version, "listen", listen, "kinds", kinds)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exp.Flush(shutdown)
	return srv.Shutdown(shutdown)
}

// pair waits for a conductor to pair with the host. The code is printed
// on the console so that the technician can read it. When the conductor runs
// on the same machine, the code is instead put in the file localCode, where
// the conductor picks it up.
func pair(ctx context.Context, dir string, log *slog.Logger, ttys []string, localCode string) error {
	hostname, _ := os.Hostname()
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		err := pairing.Announce(actx, fmt.Sprintf("255.255.255.255:%d", pairing.AnnouncePort),
			pairing.Announcement{Hostname: hostname, Port: pairing.PairPort}, 3*time.Second)
		if err != nil {
			log.Warn("could not announce the host", "error", err)
		}
	}()
	if localCode != "" {
		defer func() { _ = os.Remove(localCode) }()
	}
	h := &pairing.Host{Dir: dir, Hostname: hostname, Log: log, OnCode: func(code string) {
		if localCode != "" {
			if err := role.WriteCode(localCode, code); err != nil {
				log.Warn("cannot leave the pairing code for the conductor", "error", err)
			}
			banner.Write(os.Stderr, ttys, banner.Box(
				fmt.Sprintf("Host %s is waiting for the conductor on the same machine.", hostname),
				"No code is needed: they pair by themselves.",
			))
			return
		}
		banner.Write(os.Stderr, ttys, banner.Box(
			fmt.Sprintf("Host %s (%s) is waiting to be paired.", hostname, strings.Join(banner.Addresses(), ", ")),
			"Enter this code in the conductor's web interface:",
			"",
			"         "+code[:3]+" "+code[3:],
			"",
			netconfig.MenuHint,
		))
	}}
	return h.Run(ctx, fmt.Sprintf(":%d", pairing.PairPort))
}

// serverTLS reads the host's certificate and the conductor's CA. Only clients with
// certificates from that CA are let in.
func serverTLS(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "vard.crt"), filepath.Join(dir, "vard.key"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	ca, err := pki.DecodeCert(caPEM)
	if err != nil {
		return nil, err
	}
	pool := (&pki.CA{Cert: ca}).Pool()
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
