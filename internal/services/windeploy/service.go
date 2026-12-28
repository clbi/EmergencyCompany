package windeploy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pin/tftp/v3"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Service is the network installation.
var Service = svc.Service{
	Name:        "windeploy",
	Description: "network installation of Windows and Ubuntu (TFTP, HTTP and SMB)",
	Run:         run,
}

// tftpFiles are the files served over TFTP.
var tftpFiles = map[string]bool{"ipxe.efi": true, "snponly.efi": true, "undionly.kpxe": true}

// TFTPHandler reads files from dir, but only iPXE.
func TFTPHandler(dir string, log *slog.Logger) func(string, io.ReaderFrom) error {
	return func(name string, rf io.ReaderFrom) error {
		name = strings.TrimPrefix(name, "/")
		if !tftpFiles[name] {
			return fmt.Errorf("%s does not exist", name)
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if st, err := f.Stat(); err == nil {
			if t, ok := rf.(tftp.OutgoingTransfer); ok {
				t.SetSize(st.Size())
			}
		}
		var from string
		if t, ok := rf.(tftp.OutgoingTransfer); ok {
			ra := t.RemoteAddr()
			from = ra.String()
		}
		log.Info("iPXE fetched over TFTP", "file", name, "from", from)
		_, err = rf.ReadFrom(f)
		return err
	}
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if err := cfg.defaults(); err != nil {
		return err
	}
	read := func(name string) string { b, _ := env.File(name); return strings.TrimSpace(string(b)) }
	sharePw := read("share-password")
	if sharePw == "" {
		return fmt.Errorf("share-password missing")
	}
	cfg.Unattend.AdminPassword = read("admin-password")
	cfg.Unattend.JoinPassword = read("join-password")
	cfg.Ubuntu.AdminPassword = read("ubuntu-password")
	shares := map[string]string{}
	for _, m := range []struct{ share, dir, file string }{
		{"windows", cfg.MediaDir, "setup.exe"},
		{"ubuntu", cfg.UbuntuDir, "casper/vmlinuz"},
	} {
		if m.dir == "" {
			continue
		}
		shares[m.share] = m.dir
		if _, err := os.Stat(filepath.Join(m.dir, m.file)); err != nil {
			env.Log.Warn("the installation media is missing so far", "system", m.share, "directory", m.dir)
		}
	}
	machines, err := OpenMachines(filepath.Join(env.DataDir, "datorer.json"), cfg.NamePrefix)
	if err != nil {
		return err
	}

	smb := &SMB{Dir: filepath.Join(env.DataDir, "smb"), IP: cfg.IP, Shares: shares, Run: execRun}
	if err := smb.Setup(ctx, sharePw); err != nil {
		return fmt.Errorf("SMB: %w", err)
	}
	errc := make(chan error, 3)
	go func() { errc <- smb.Serve(ctx, env.Log) }()

	ts := tftp.NewServer(TFTPHandler(cfg.IPXEDir, env.Log), nil)
	ts.SetTimeout(5 * time.Second)
	go func() { errc <- ts.ListenAndServe(net.JoinHostPort(cfg.IP, "69")) }()

	srv := &Server{Cfg: cfg, Machines: machines, SharePassword: sharePw, Log: env.Log}
	hs := &http.Server{Addr: net.JoinHostPort(cfg.IP, "80"), Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { errc <- hs.ListenAndServe() }()

	env.Log.Info("listening", "ip", cfg.IP, "windows", cfg.MediaDir, "ubuntu", cfg.UbuntuDir, "join", cfg.Unattend.Join)
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errc:
	}
	ts.Shutdown()
	_ = hs.Close()
	return err
}

// SMB is the read-only shares \\<ip>\windows and \\<ip>\ubuntu with the
// installation files.
type SMB struct {
	Dir    string // smb.conf and Samba's state
	IP     string
	Shares map[string]string // name -> directory
	Run    func(ctx context.Context, stdin, name string, args ...string) error
}

func (s *SMB) conf() string { return filepath.Join(s.Dir, "smb.conf") }

// Config returns smb.conf.
func (s *SMB) Config() string {
	d := s.Dir
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, `[global]
	server role = standalone server
	netbios name = %s
	workgroup = WORKGROUP
	interfaces = %s
	bind interfaces only = yes
	disable netbios = yes
	smb ports = 445
	server min protocol = SMB2
	map to guest = never
	load printers = no
	private dir = %s/private
	lock directory = %s/lock
	state directory = %s/state
	cache directory = %s/cache
	pid directory = %s/run
	ncalrpc dir = %s/run/ncalrpc
	passdb backend = tdbsam:%s/private/passdb.tdb
`, NetBIOSName, s.IP, d, d, d, d, d, d, d)
	for _, name := range slices.Sorted(maps.Keys(s.Shares)) {
		_, _ = fmt.Fprintf(&b, `
[%s]
	path = %s
	read only = yes
	valid users = %s
`, name, s.Shares[name], ShareUser)
	}
	return b.String()
}

// Setup writes the configuration and creates the account for Windows PE.
func (s *SMB) Setup(ctx context.Context, password string) error {
	for _, sub := range []string{"private", "lock", "state", "cache", "run"} {
		if err := os.MkdirAll(filepath.Join(s.Dir, sub), 0o700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(s.conf(), []byte(s.Config()), 0o644); err != nil {
		return err
	}
	// The account needs a Unix user in the container.
	if err := s.Run(ctx, "", "id", ShareUser); err != nil {
		if err := s.Run(ctx, "", "useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", ShareUser); err != nil {
			return err
		}
	}
	return s.Run(ctx, password+"\n"+password+"\n", "smbpasswd", "-c", s.conf(), "-s", "-a", ShareUser)
}

// Serve runs smbd in the foreground.
func (s *SMB) Serve(ctx context.Context, log *slog.Logger) error {
	cmd := exec.CommandContext(ctx, "smbd", "--foreground", "--no-process-group", "--debug-stdout", "--configfile="+s.conf())
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			log.Debug(line, "source", "smbd")
		}
	}
	return fmt.Errorf("smbd avslutades: %w", cmd.Wait())
}

func execRun(ctx context.Context, stdin, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
