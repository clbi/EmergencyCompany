// Command dirigent kör webb-GUI:t och planmotorn som bygger upp företagets miljö.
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
	"github.com/clbi/emergencycompany/internal/gui"
	"github.com/clbi/emergencycompany/internal/guiauth"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/logfwd"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/osupdate"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/roll"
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
		rollFil     = flag.String("roll", roll.Path, "the file with the machine's role")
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
	// Dirigent och värd på samma maskin (ADR 0023).
	sm := newSammaMaskin(rollFil)
	// Dirigentmaskinens systemlogg (inloggningar, kärnan) följer med till
	// socd. Kör värdagenten på samma maskin skickar den systemloggen.
	if _, err := os.Stat("/run/systemd/journal/socket"); err == nil && sm == nil {
		go (&logfwd.Forwarder{Exporter: exp, Journal: true, StateDir: filepath.Join(stateDir, "logg"), Log: log}).Run(ctx)
	}
	log.Info("dirigent startar", "version", version.Version, "listen", listen)

	reg, err := hosts.Open(stateDir)
	if err != nil {
		return err
	}
	disc := &pairing.Discovery{}
	go func() {
		if err := disc.Listen(ctx, fmt.Sprintf(":%d", pairing.AnnouncePort)); err != nil {
			log.Warn("kan inte lyssna efter värdar", "fel", err)
		}
	}()
	kat, err := openKatalog(stateDir, reg)
	if err != nil {
		return err
	}
	sec, err := openSecrets(stateDir)
	if err != nil {
		return err
	}
	ms, err := openM365(stateDir)
	if err != nil {
		return err
	}
	xs, err := openExport(stateDir)
	if err != nil {
		return err
	}
	bs, err := backupstatus.Open(stateDir, log)
	if err != nil {
		return err
	}
	go bs.Watch(ctx)
	env := &Env{Hosts: reg, Discovery: disc, Katalog: kat, Secrets: sec, StateDir: stateDir, Logs: exp,
		GUIURLs: func() []string { return guiURLs(listen) }, M365: &m365Env{Store: ms}, Export: xs, Backup: bs, LocalAddrs: localAddrs}
	if sm != nil {
		log.Info("dirigenten kör på samma maskin som värden")
		env.SammaMaskin = sm
		env.LocalAddrs = sm.Addrs
	} else {
		// Värdagenten granskar maskinen när den också är värd.
		env.CCCP = cccpscan.StartLocal(ctx, filepath.Join(stateDir, "cccp"), cccpTool, log)
	}

	env.LocalUpdates = func() agentapi.UpdateStatus { return osupdate.Read("/") }
	env.Restart = func() {
		// systemd startar dirigenten igen (Restart=always).
		log.Info("dirigenten startar om efter återställning från backup")
		os.Exit(0)
	}
	go env.watchBackuplager(ctx)
	backups := newBackupRunner(env, log)
	go backups.Run(ctx)
	// Nya program från releasen och omstarter efter säkerhetsuppdateringar
	// söndagar 05.00 (ADR 0021).
	env.Programs = newProgramUpdates(stateDir, log)
	go env.Programs.Run(ctx)
	go newMaintenance(env, log).Run(ctx)

	eng, err := plan.New(Steps(env), gamlaSvarStore{plan.FileStore{Path: filepath.Join(stateDir, "plan.json")}}, log)
	if err != nil {
		return err
	}
	eng.WaitForRetry = true
	env.Answers = eng.Answers
	env.Rerun = eng.Rerun
	env.StepDone = func(id string) bool {
		for _, st := range eng.Snapshot() {
			if st.ID == id {
				return st.State == plan.Done
			}
		}
		return false
	}

	// Företagsbeskrivningen foretaget.yaml i miljörepot (ADR 0022).
	// Utan git (till exempel i en utvecklingsmiljö) går dirigenten ändå.
	mstore, err := openMiljo(env, log)
	if err != nil {
		log.Error("miljörepot kan inte öppnas; ändringar sparas inte som commits", "fel", err)
	} else {
		env.Miljo = mstore
		mstore.eng = eng
		// En foretaget.yaml på USB-minnet läses in vid första starten.
		mstore.importStartfil(ctx)
		// Planens frågor besvaras från filen när svaret finns där.
		if f, head, err := mstore.current(ctx); err == nil && head != "" {
			eng.Preset(f.SvarIFilen())
		}
		go mstore.Watch(ctx, eng)
		go mstore.RunAvstamning(ctx)
		go mstore.RunRemote(ctx)
		go mstore.RunAvvikelser(ctx)
		mstore.CheckSoon()
	}

	auth, err := guiauth.New(stateDir, log)
	if err != nil {
		return err
	}
	go showAddress(ctx, listen, ttys, auth.Code())

	mux := http.NewServeMux()
	// Företagets rot-CA är publik och behövs innan man kan logga in.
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
	mux.Handle("/api/m365", auth.Wrap(env.m365API()))
	mux.Handle("/api/m365/", auth.Wrap(env.m365API()))
	exportAPI := auth.Wrap(env.exportAPI(func() string { return eng.Answers()["foretag.doman"] }, auth.User))
	mux.Handle("/api/export", exportAPI)
	mux.Handle("GET /api/backup", auth.Wrap(backupAPI(bs)))
	mux.Handle("/api/backup/diskar", auth.Wrap(env.backupDisksAPI()))
	mux.Handle("POST /api/backup/nu", auth.Wrap(backups.backupNowAPI()))
	mux.Handle("POST /api/backup/klockslag", auth.Wrap(backups.scheduleAPI()))
	restoreAPI := auth.Wrap(backups.restoreAPI())
	mux.Handle("GET /api/backup/ogonblicksbilder", restoreAPI)
	mux.Handle("POST /api/backup/aterstall", restoreAPI)
	mux.Handle("/api/export/", exportAPI)
	miljoAPI := auth.Wrap(mstore.api(auth.User))
	// Git-serverns webhooks är signerade och kräver ingen inloggning.
	if mstore != nil {
		mux.Handle("POST /api/miljo/webhook", mstore.webhook())
	}
	mux.Handle("/api/miljo", miljoAPI)
	mux.Handle("/api/miljo/", miljoAPI)
	computersAPI := auth.Wrap(env.computersAPI(ctx))
	mux.Handle("/api/datorer", computersAPI)
	mux.Handle("/api/datorer/", computersAPI)
	mux.Handle("/", auth.Wrap(gui.Handler(eng, useradmin.Handler(useradmin.Config{
		Directory: kat.Directory,
		Domain:    func() string { return eng.Answers()["foretag.doman"] },
	}))))
	// Varje lyckad ändring i GUI:t blir en commit i miljörepot.
	handler := mstore.middleware(auth.User, mux)
	srv := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	go func() {
		for {
			if err := eng.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Error("planen stannade", "fel", err)
			} else if err == nil {
				log.Info("planen är klar")
			}
			// Ett ändrat svar kan göra om klara steg till väntande.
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
	log.Info("dirigent stängs")
	return srv.Shutdown(shutdown)
}

// guiURLs ger GUI:ts adresser: den angivna lyssnaradressen om den är
// specifik, annars maskinens adresser.
func guiURLs(listen string) []string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	addrs := []string{host}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		addrs = banner.Addresses()
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, "http://"+net.JoinHostPort(a, port))
	}
	return out
}

// showAddress visar GUI:ts adress på skärmen, och igen om adresserna ändras
// (till exempel när DHCP blir klart).
func showAddress(ctx context.Context, listen string, ttys []string, code string) {
	_, port, _ := net.SplitHostPort(listen)
	last := ""
	for {
		addrs := banner.Addresses()
		cur := strings.Join(addrs, ",")
		if cur != last && len(addrs) > 0 {
			lines := []string{"EmergencyCompany conductor is running.", "Open the interface in a web browser:", ""}
			for _, a := range addrs {
				lines = append(lines, "    http://"+net.JoinHostPort(a, port)+"/")
			}
			lines = append(lines, "", "Code to sign in:     "+code)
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
