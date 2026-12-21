// Command vardagent kör tjänstecontainrar och VM:ar på uppdrag av dirigenten.
package main

import (
	"bufio"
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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/banner"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/hostfw"
	"github.com/clbi/emergencycompany/internal/hostnet"
	"github.com/clbi/emergencycompany/internal/logfwd"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/media"
	"github.com/clbi/emergencycompany/internal/osupdate"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/programuppdatering"
	"github.com/clbi/emergencycompany/internal/roll"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/vardagent"
	"github.com/clbi/emergencycompany/internal/vardbackup"
	"github.com/clbi/emergencycompany/internal/version"
)

func main() {
	var (
		showVersion = flag.Bool("version", false, "skriv ut version och avsluta")
		listen      = flag.String("listen", ":7443", "adress för API:t")
		stateDir    = flag.String("state-dir", "/var/lib/emergencycompany/vardagent", "katalog för certifikat, tillstånd och loggbuffert")
		ctrBinary   = flag.String("container-binary", "podman", "podman eller docker")
		rootfs      = flag.String("service-rootfs", runtime.DefaultServiceRootfs, "rotkatalog med ec-svc för inbyggda tjänster")
		ttys        = flag.String("banner-tty", "", "kommaseparerade terminaler där parningskoden visas, till exempel /dev/tty1,/dev/ttyS0")
		cccpTool    = flag.String("cccp-tool", cccpscan.DefaultToolZip, "CCCP-verktyget (zip) för värdens egen granskning")
		rollFil     = flag.String("roll", roll.Path, "filen med maskinens roll")
		kodFil      = flag.String("lokal-kod", roll.CodePath, "där parningskoden läggs åt dirigenten när den kör på samma maskin")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	// Kör dirigenten på samma maskin (ADR 0023) får den parningskoden i en
	// fil i stället för från skärmen.
	if !roll.IsSammaMaskin(*rollFil) {
		*kodFil = ""
	}
	if err := run(*listen, *stateDir, *ctrBinary, *rootfs, *cccpTool, *kodFil, strings.Split(*ttys, ",")); err != nil {
		fmt.Fprintln(os.Stderr, "vardagent:", err)
		os.Exit(1)
	}
}

func run(listen, stateDir, ctrBinary, serviceRootfs, cccpTool, localCode string, ttys []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	exp, err := logging.NewExporter(filepath.Join(stateDir, "logg"), "vardagent")
	if err != nil {
		return err
	}
	go exp.Run(ctx, 10*time.Second)
	log := logging.New(logging.Options{Component: "vardagent", Output: os.Stderr, Exporter: exp})

	rt := runtime.Multi{}
	var apiRT runtime.Runtime = rt
	kinds := []agentapi.Kind{}
	var images *vardagent.ImageUpdater
	if _, err := exec.LookPath(ctrBinary); err == nil {
		ctrs := &runtime.Containers{
			Binary:        ctrBinary,
			ServiceRootfs: serviceRootfs,
			DataRoot:      filepath.Join(stateDir, "workloads"),
		}
		rt[agentapi.Container] = ctrs
		kinds = append(kinds, agentapi.Container)
		// Avbilderna hämtas på nytt varje natt (ADR 0021).
		images = &vardagent.ImageUpdater{C: ctrs, Log: log, Hour: 4}
		go images.Run(ctx)
	}
	if _, err := exec.LookPath("virsh"); err == nil {
		rt[agentapi.VM] = &runtime.VMs{}
		kinds = append(kinds, agentapi.VM)
	}
	info := func() agentapi.HostInfo {
		h, _ := os.Hostname()
		ifs, err := hostnet.Default.Interfaces()
		if err != nil {
			log.Warn("kan inte lista nätverkskort", "fel", err)
		}
		upd := osupdate.Read("/")
		if images != nil {
			upd.PendingWorkloads = images.Pending(ctx)
		}
		return agentapi.HostInfo{Hostname: h, Version: version.Version, CPUs: goruntime.NumCPU(), MemoryMB: memoryMB(), Kinds: kinds,
			Interfaces: ifs, Nameservers: hostnet.Default.Nameservers(), Updates: &upd}
	}

	tlsDir := filepath.Join(stateDir, "tls")
	if !pairing.Paired(tlsDir) {
		if err := pair(ctx, tlsDir, log, ttys, localCode); err != nil {
			return err
		}
	}
	// Loggar från containrarna och systemjournalen följer med till socd.
	fwd := &logfwd.Forwarder{Exporter: exp, StateDir: filepath.Join(stateDir, "logg"), Log: log}
	if _, ok := rt[agentapi.Container]; ok {
		fwd.Podman = ctrBinary
	}
	if _, err := os.Stat("/run/systemd/journal/socket"); err == nil {
		fwd.Journal = true
	}
	go fwd.Run(ctx)
	// Värden granskar sig själv med CCCP när dirigenten talat om var
	// CCCP-servern finns (ADR 0017).
	cccp := cccpscan.StartLocal(ctx, filepath.Join(stateDir, "cccp"), cccpTool, log)

	backup := &vardbackup.Backup{
		Restic:    filepath.Join(serviceRootfs, "restic"),
		Container: ctrBinary,
		Runtime:   rt,
		DataRoot:  filepath.Join(stateDir, "workloads"),
		StateDir:  stateDir,
		Log:       log,
	}
	if _, err := os.Stat(backup.Restic); err != nil {
		backup.Restic = "" // restic i PATH
	}

	// Värdens egen brandvägg (ADR 0016). Den laddas efter parningen, så att
	// parningsporten är öppen tills dess.
	fw := &hostfw.Firewall{StatePath: filepath.Join(stateDir, "brandvagg.json"), Dirigent: localCode != ""}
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
			log.Warn("värdens brandvägg kunde inte laddas", "fel", err)
		}
		log.Info("värdens brandvägg", "läge", fw.Status())
		apiRT = runtime.Firewalled{Runtime: rt, FW: fw}
	} else {
		log.Warn("nft saknas, värden har ingen egen brandvägg")
	}

	tlsConf, err := serverTLS(tlsDir)
	if err != nil {
		return fmt.Errorf("värden är inte parad med en dirigent (%w)", err)
	}
	srv := &http.Server{
		Addr: listen,
		Handler: vardagent.Handler(apiRT, info, log, vardagent.WithMedia(&media.Store{Log: log}), vardagent.WithDisks(backupdisk.Exec), vardagent.WithReboot(osupdate.Reboot),
			vardagent.WithProgram(&programuppdatering.Installer{Current: version.Version, TempDir: filepath.Join(stateDir, "program")}, filepath.Join(stateDir, "program"), func() {
				// systemd startar värdagenten igen med de nya programmen (Restart=always).
				os.Exit(0)
			}), vardagent.WithBackup(backup), vardagent.WithFirewall(hostfw.List), vardagent.WithLogging(func(l agentapi.Logging) error {
				err := exp.Configure(logging.Settings{Address: l.Address, ServerName: l.ServerName, CA: l.CA, Cert: l.Cert, Key: l.Key})
				if err == nil {
					go func() { _ = exp.Flush(context.WithoutCancel(ctx)) }()
				}
				return err
			}), vardagent.WithCCCP(func(c agentapi.CCCP) error {
				return cccp.Configure(cccpscan.Settings{Server: c.Server, Token: c.Token, CA: c.CA, Address: c.Address})
			})),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Info("vardagent startar", "version", version.Version, "listen", listen, "typer", kinds)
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

// pair väntar på att en dirigent parar ihop sig med värden. Koden skrivs ut
// på konsolen så att teknikern kan läsa av den. Kör dirigenten på samma
// maskin läggs koden i stället i filen localCode, där dirigenten hämtar den.
func pair(ctx context.Context, dir string, log *slog.Logger, ttys []string, localCode string) error {
	hostname, _ := os.Hostname()
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		err := pairing.Announce(actx, fmt.Sprintf("255.255.255.255:%d", pairing.AnnouncePort),
			pairing.Announcement{Hostname: hostname, Port: pairing.PairPort}, 3*time.Second)
		if err != nil {
			log.Warn("kunde inte annonsera värden", "fel", err)
		}
	}()
	if localCode != "" {
		defer func() { _ = os.Remove(localCode) }()
	}
	h := &pairing.Host{Dir: dir, Hostname: hostname, Log: log, OnCode: func(code string) {
		if localCode != "" {
			if err := roll.WriteCode(localCode, code); err != nil {
				log.Warn("kan inte lämna parningskoden till dirigenten", "fel", err)
			}
			banner.Write(os.Stderr, ttys, banner.Box(
				fmt.Sprintf("Värd %s väntar på dirigenten på samma maskin.", hostname),
				"Ingen kod behövs: de paras ihop av sig själva.",
			))
			return
		}
		banner.Write(os.Stderr, ttys, banner.Box(
			fmt.Sprintf("Värd %s (%s) väntar på att paras ihop.", hostname, strings.Join(banner.Addresses(), ", ")),
			"Ange den här koden i dirigentens webbgränssnitt:",
			"",
			"         "+code[:3]+" "+code[3:],
		))
	}}
	return h.Run(ctx, fmt.Sprintf(":%d", pairing.PairPort))
}

// serverTLS läser värdens certifikat och dirigentens CA. Bara klienter med
// certifikat från den CA:n släpps in.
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

func memoryMB() int {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "MemTotal:"); ok {
			kb, _ := strconv.Atoi(strings.Fields(v)[0])
			return kb / 1024
		}
	}
	return 0
}
