// Command dirigent runs the web GUI and the plan engine that builds the company's environment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/banner"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/conductor/phoneprofile"
	"github.com/clbi/emergencycompany/internal/gui"
	"github.com/clbi/emergencycompany/internal/guiauth"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/kiosk"
	"github.com/clbi/emergencycompany/internal/logfwd"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/netconfig"
	"github.com/clbi/emergencycompany/internal/osupdate"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/role"
	"github.com/clbi/emergencycompany/internal/useradmin"
	"github.com/clbi/emergencycompany/internal/version"
)

func main() {
	var (
		showVersion = flag.Bool("version", false, "print the version and exit")
		listen      = flag.String("listen", ":8080", "address for the web GUI")
		stateDir    = flag.String("state-dir", "/var/lib/emergencycompany/dirigent", "directory for state and log buffer")
		ttys        = flag.String("banner-tty", "", "comma-separated terminals where the GUI address is shown")
		cccpTool    = flag.String("cccp-tool", cccpscan.DefaultToolZip, "the CCCP tool (zip) for the conductor's own audit")
		rollFil     = flag.String("roll", role.Path, "the file with the machine's role")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	if err := run(*listen, *stateDir, *cccpTool, *rollFil, strings.Split(*ttys, ",")); err != nil {
		fmt.Fprintln(os.Stderr, "dirigent:", err)
		os.Exit(1)
	}
}

func run(listen, stateDir, cccpTool, rollFil string, ttys []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	exp, err := logging.NewExporter(filepath.Join(stateDir, "logg"), "dirigent")
	if err != nil {
		return err
	}
	go exp.Run(ctx, 10*time.Second)
	log := logging.New(logging.Options{Component: "dirigent", Output: os.Stderr, Exporter: exp})
	// Conductor and host on the same machine (ADR 0023).
	sm := newSameMachine(rollFil)
	// The conductor machine's system log (sign-ins, the kernel) goes to socd
	// too. When the host agent runs on the same machine, it sends the log.
	if _, err := os.Stat("/run/systemd/journal/socket"); err == nil && sm == nil {
		go (&logfwd.Forwarder{Exporter: exp, Journal: true, StateDir: filepath.Join(stateDir, "logg"), Log: log}).Run(ctx)
	}
	log.Info("conductor starting", "version", version.Version, "listen", listen)

	reg, err := hosts.Open(stateDir)
	if err != nil {
		return err
	}
	disc := &pairing.Discovery{}
	go func() {
		if err := disc.Listen(ctx, fmt.Sprintf(":%d", pairing.AnnouncePort)); err != nil {
			log.Warn("cannot listen for hosts", "error", err)
		}
	}()
	kat, err := openDirectory(stateDir, reg)
	if err != nil {
		return err
	}
	sec, err := openSecrets(stateDir)
	if err != nil {
		return err
	}
	ms, err := m365tenant.OpenStore(stateDir)
	if err != nil {
		return err
	}
	xs, err := openExport(stateDir)
	if err != nil {
		return err
	}
	docs, err := openDocuments(stateDir, log)
	if err != nil {
		return err
	}
	bs, err := backupstatus.Open(stateDir, log)
	if err != nil {
		return err
	}
	go bs.Watch(ctx)
	env := &Env{Hosts: reg, Discovery: disc, Directory: kat, Secrets: sec, StateDir: stateDir, Logs: exp, Log: log,
		GUIURLs: func() []string { return guiURLs(listen, guiAddrs(sm)) }, M365: &m365tenant.Capability{Store: ms}, Export: xs, Documents: docs, Backup: bs, LocalAddrs: localAddrs}
	env.M365.Deps = capabilityDeps{env}
	env.Phones = phoneprofile.New(stateDir, capabilityDeps{env}, log)
	env.Mail = newMailChecker(env, log)
	if sm != nil {
		log.Info("the conductor runs on the same machine as the host")
		env.SameMachine = sm
		env.LocalAddrs = sm.Addrs
	} else {
		// The host agent audits the machine when it is also a host.
		env.CCCP = cccpscan.StartLocal(ctx, filepath.Join(stateDir, "cccp"), cccpTool, log)
	}

	upgrader := &osupdate.Upgrader{Log: log}
	env.LocalUpdates = func() agentapi.UpdateStatus {
		s := osupdate.Read("/")
		upgrader.Status(&s)
		return s
	}
	env.Restart = func() {
		// systemd starts the conductor again (Restart=always).
		log.Info("the conductor restarts")
		os.Exit(0)
	}
	go env.watchBackupStore(ctx)
	backups := newBackupRunner(env, log)
	env.backups = backups
	go backups.Run(ctx)
	// New programs from the release and restarts after security updates on
	// Sundays at 05.00 (ADR 0021).
	env.Programs = newProgramUpdates(stateDir, log)
	maint := newMaintenance(env, log)
	env.Updates = newUpdater(env, maint, log)
	if sm == nil {
		// Otherwise the host agent on the same machine installs them.
		env.Updates.upgradeSelf = upgrader.Start
	}
	go maint.Run(ctx)
	go env.Updates.Run(ctx)

	eng, err := plan.New(Steps(env), oldAnswersStore{plan.FileStore{Path: filepath.Join(stateDir, "plan.json")}}, log)
	if err != nil {
		return err
	}
	eng.WaitForRetry = true
	env.Plan = eng
	env.Updates.setPlan(eng.Snapshot)
	go docs.run(ctx, env.syncDocuments)
	going, err := openGetGoing(env, log)
	if err != nil {
		return err
	}
	packages := newCollected(env, log, going)
	go packages.Run(ctx)

	// The company description company.yaml in the environment repo (ADR 0022).
	// Without git (for example in a development environment) the conductor still works.
	mstore, err := openEnv(env, log)
	if err != nil {
		log.Error("the environment repo cannot be opened; changes are not saved as commits", "error", err)
	} else {
		env.Env = mstore
		mstore.eng = eng
		// A company.yaml on the USB stick is read in at the first start.
		mstore.importStartFile(ctx)
		// The plan's questions are answered from the file when the answer is there.
		if f, head, err := mstore.current(ctx); err == nil && head != "" {
			eng.Preset(f.AnswersInFile())
		}
		go mstore.Watch(ctx, eng)
		go mstore.RunReconciliation(ctx)
		go mstore.RunRemote(ctx)
		go mstore.RunDeviations(ctx)
		mstore.CheckSoon()
	}
	go going.Run(ctx)

	if pem, err := os.ReadFile(filepath.Join(stateDir, companyCAFile)); err == nil {
		if changed, err := trustSystemCA(ctx, pem); err != nil {
			log.Warn("the conductor's machine could not trust the company CA", "error", err)
		} else if changed {
			log.Info("the conductor's machine now trusts the company CA")
		}
	}

	// The links in the GUI work on the machine's own screen too (ADR 0037).
	go env.runCompanyDNS(ctx)
	if env.stepDone("dns") {
		if changed, err := useCompanyDNS(ctx, strings.ToLower(strings.TrimSpace(env.savedAnswer(conductor.QDomain)))); err != nil {
			log.Warn("the conductor's machine could not be set to look up the company's names", "error", err)
		} else if changed {
			log.Info("the conductor's machine now looks up the company's names")
		}
	}

	kiosk.Install(ctx, log)

	// The network settings from the installation can be changed afterwards (ADR 0036).
	var own hostagent.NetworkManager
	if m := netconfig.NewManager(rollFil, log); m != nil {
		own = m
		go m.Watch(ctx)
		netconfig.StartMenu(ctx, log)
	}
	netset := newNetworkSettings(env, own, listen, log)
	go netset.Run(ctx)

	auth, err := guiauth.New(stateDir, log)
	if err != nil {
		return err
	}
	go showAddress(ctx, listen, ttys, auth.Code(), guiAddrs(sm))

	mux := http.NewServeMux()
	// The company's root CA is public and needed before you can sign in.
	mux.HandleFunc("GET /foretags-ca.crt", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(stateDir, companyCAFile))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="foretags-ca.crt"`)
		_, _ = w.Write(b)
	})
	mux.Handle("/api/m365", auth.Wrap(env.M365.API()))
	mux.Handle("/api/m365/", auth.Wrap(env.M365.API()))
	mux.Handle("/api/mail", auth.Wrap(env.Mail.api()))
	mux.Handle("/api/mail/", auth.Wrap(env.Mail.api()))
	mux.Handle("/api/phones", auth.Wrap(env.Phones.API()))
	mux.Handle("/api/phones/", auth.Wrap(env.Phones.API()))
	exportAPI := auth.Wrap(env.exportAPI(func() string { return env.savedAnswer(conductor.QDomain) }, auth.User))
	mux.Handle("/api/export", exportAPI)
	intakeAPI := auth.Wrap(packages.api(func() string { return env.savedAnswer(conductor.QDomain) }, auth.User))
	mux.Handle("/api/intake", intakeAPI)
	mux.Handle("/api/intake/", intakeAPI)
	documentsAPI := auth.Wrap(docs.api())
	mux.Handle("/api/documents", documentsAPI)
	mux.Handle("/api/documents/", documentsAPI)
	mux.Handle("GET /api/backup", auth.Wrap(backupAPI(bs)))
	mux.Handle("/api/backup/diskar", auth.Wrap(env.backupDisksAPI()))
	mux.Handle("POST /api/backup/nu", auth.Wrap(backups.backupNowAPI()))
	mux.Handle("POST /api/backup/klockslag", auth.Wrap(backups.scheduleAPI()))
	restoreAPI := auth.Wrap(backups.restoreAPI())
	mux.Handle("GET /api/backup/ogonblicksbilder", restoreAPI)
	mux.Handle("POST /api/backup/aterstall", restoreAPI)
	mux.Handle("/api/export/", exportAPI)
	miljoAPI := auth.Wrap(mstore.api(auth.User))
	// The git server's webhooks are signed and require no sign-in.
	if mstore != nil {
		mux.Handle("POST /api/miljo/webhook", mstore.webhook())
	}
	mux.Handle("/api/miljo", miljoAPI)
	mux.Handle("/api/miljo/", miljoAPI)
	appsAPI := auth.Wrap(env.appsAPI(auth.User))
	mux.Handle("/api/apps", appsAPI)
	mux.Handle("/api/apps/", appsAPI)
	remainingAPI := auth.Wrap(env.remainingAPI())
	mux.Handle("/api/remaining", remainingAPI)
	mux.Handle("/api/remaining/", remainingAPI)
	networkAPI := auth.Wrap(netset.api())
	internetAPI := auth.Wrap(env.internetAPI(newLANProbe()))
	mux.Handle("/api/network/settings", networkAPI)
	mux.Handle("/api/network/settings/", networkAPI)
	mux.Handle("/api/internet", internetAPI)
	mux.Handle("/api/internet/", internetAPI)
	mux.Handle("GET /api/network/map", auth.Wrap(env.networkMapAPI(newMapProbe(env))))
	updatesAPI := auth.Wrap(env.Updates.api(ctx, auth.User))
	mux.Handle("/api/updates", updatesAPI)
	mux.Handle("/api/updates/", updatesAPI)
	computersAPI := auth.Wrap(env.computersAPI(ctx, auth.User))
	mux.Handle("/api/datorer", computersAPI)
	mux.Handle("/api/datorer/", computersAPI)
	mux.Handle("/", auth.Wrap(gui.Handler(eng, useradmin.Handler(useradmin.Config{
		Directory:   kat.Directory,
		Domain:      func() string { return env.savedAnswer(conductor.QDomain) },
		UserDeleted: env.Phones.RemoveUser,
	}))))
	// Every successful change in the GUI becomes a commit in the environment repo.
	handler := mstore.middleware(auth.User, mux)
	srv := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	go func() {
		for {
			if err := eng.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Error("the plan stopped", "error", err)
			} else if err == nil {
				log.Info("the plan is done")
			}
			// A changed answer can turn finished steps into waiting ones.
			select {
			case <-ctx.Done():
				return
			case <-eng.Reopened():
			}
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errc:
		return err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exp.Flush(shutdown)
	log.Info("conductor shutting down")
	return srv.Shutdown(shutdown)
}

// guiAddrs gives the addresses the GUI can be reached on. On a machine that
// is also a host, the firewall only lets the GUI in from the LAN (br0), so
// only the installed LAN address is shown, not the WAN card's DHCP address.
// The installed address is shown even before the LAN card has a cable.
func guiAddrs(sm *sameMachine) func() []string {
	if sm == nil {
		return banner.Addresses
	}
	return func() []string {
		var out []string
		for _, p := range sm.Addrs() {
			out = append(out, p.Addr().String())
		}
		return out
	}
}

// guiURLs gives the GUI's addresses: the given listen address if it is
// specific, otherwise the machine's addresses from addrs.
func guiURLs(listen string, addrs func() []string) []string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	hosts := []string{host}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		hosts = addrs()
	}
	out := make([]string, 0, len(hosts))
	for _, a := range hosts {
		out = append(out, "http://"+net.JoinHostPort(a, port))
	}
	return out
}

// showAddress shows the GUI's address on the screen, and again if the
// addresses change (for example when DHCP is ready).
func showAddress(ctx context.Context, listen string, ttys []string, code string, guiAddrs func() []string) {
	_, port, _ := net.SplitHostPort(listen)
	last := ""
	for {
		addrs := guiAddrs()
		cur := strings.Join(addrs, ",")
		if cur != last && len(addrs) > 0 {
			lines := []string{"EmergencyCompany conductor is running.", "Open the interface in a web browser:", ""}
			for _, a := range addrs {
				lines = append(lines, "    http://"+net.JoinHostPort(a, port)+"/")
			}
			lines = append(lines, "", "Code to sign in:     "+code, "", netconfig.MenuHint)
			banner.Write(os.Stderr, ttys, banner.Box(lines...))
			last = cur
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
