// Command ec-usb skapar USB-minnet: det hämtar den senaste signerade
// releasen, kontrollerar den och skriver imagen direkt till ett USB-minne.
// Det körs på teknikerns egen dator (Linux, macOS eller Windows) och startas
// av en enradare, se scripts/usb.sh och scripts/usb.ps1.
//
//	ec-usb [-disk enhet]
//
// Utan -disk visas USB-minnena att välja bland. -disk kan också vara en
// vanlig fil, till exempel för att testa.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/usbdisk"
	"github.com/clbi/emergencycompany/internal/version"
)

func main() {
	disk := flag.String("disk", "", "enhet eller fil att skriva till i stället för att välja")
	base := flag.String("url", "", "releasesidan (för test)")
	key := flag.String("key", "", "publik releasenyckel, base64 (för test)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	in := bufio.NewReader(os.Stdin)
	err := run(ctx, in, *disk, &release.Client{BaseURL: *base, Key: *key})
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nFel:", err)
	}
	if runtime.GOOS == "windows" {
		// Fönstret stängs annars innan teknikern hinner läsa.
		fmt.Print("\nTryck Enter för att stänga.")
		_, _ = in.ReadString('\n')
	}
	if err != nil {
		os.Exit(1)
	}
}

func run(ctx context.Context, in *bufio.Reader, diskPath string, c *release.Client) error {
	fmt.Printf("EmergencyCompany – skapa USB-minnet (ec-usb %s)\n\n", version.Version)
	if runtime.GOOS != "windows" && os.Geteuid() != 0 && !isRegularFile(diskPath) {
		return errors.New("kör som root (sudo)")
	}

	fmt.Println("Hämtar uppgifter om den senaste versionen …")
	m, err := c.Latest(ctx)
	if err != nil {
		return fmt.Errorf("hämta den senaste releasen: %w", err)
	}
	fmt.Printf("Senaste version: %s (byggd %s), %s okomprimerad.\n\n", m.Version, m.Built.Local().Format("2006-01-02 15:04"), usbdisk.HumanSize(m.Image.Size))

	d, err := choose(in, diskPath, m.Image.Size)
	if err != nil {
		return err
	}
	if !isRegularFile(d.Path) {
		fmt.Printf("\nALLT på %s raderas.\nSkriv ja för att fortsätta: ", d)
		ans, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "ja" && a != "yes" {
			return errors.New("avbrutet, inget har skrivits")
		}
	}

	var f *os.File
	if isRegularFile(d.Path) {
		f, err = os.OpenFile(d.Path, os.O_WRONLY, 0)
	} else {
		f, err = usbdisk.Open(d)
	}
	if err != nil {
		return fmt.Errorf("öppna %s: %w", d.Path, err)
	}
	defer func() { _ = f.Close() }()

	img, err := c.OpenImage(ctx, m)
	if err != nil {
		return err
	}
	defer func() { _ = img.Close() }()

	fmt.Printf("\nHämtar och skriver %s till %s …\n", m.Version, d.ID)
	p := newProgress(m.Image.Size)
	if err := usbdisk.Write(f, img, m.Image.Size, p.update); err != nil {
		fmt.Println()
		return fmt.Errorf("%w\nUSB-minnet är inte färdigt och går inte att starta från. Kör igen", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = usbdisk.Done(d)
	fmt.Printf("\n\nKlart. USB-minnet har EmergencyCompany %s och är kontrollerat mot den signerade versionsfilen.\n", m.Version)
	if !isRegularFile(d.Path) {
		fmt.Println("Ta ut det och starta företagets datorer från det (se handboken, kapitel 2).")
	}
	return nil
}

// choose låter teknikern välja USB-minnet.
func choose(in *bufio.Reader, diskPath string, need int64) (usbdisk.Disk, error) {
	if diskPath != "" {
		d := usbdisk.Disk{ID: diskPath, Path: diskPath}
		if isRegularFile(diskPath) {
			return d, nil
		}
		disks, err := usbdisk.List()
		if err != nil {
			return d, err
		}
		for _, x := range disks {
			if x.Path == diskPath || x.ID == diskPath {
				return checkSize(x, need)
			}
		}
		return d, fmt.Errorf("%s är inget USB-minne", diskPath)
	}
	for {
		disks, err := usbdisk.List()
		if err != nil {
			return usbdisk.Disk{}, err
		}
		if len(disks) == 0 {
			fmt.Printf("Inget USB-minne hittades. Sätt i ett (minst %s) och tryck Enter, eller Ctrl+C för att avbryta. ", usbdisk.HumanSize(need))
			if _, err := in.ReadString('\n'); err != nil {
				return usbdisk.Disk{}, errors.New("avbrutet")
			}
			continue
		}
		fmt.Println("USB-minnen:")
		for i, d := range disks {
			fmt.Printf("  %d) %s\n", i+1, d)
		}
		fmt.Print("Välj nummer (Enter visar listan igen): ")
		ans, err := in.ReadString('\n')
		if err != nil && ans == "" {
			return usbdisk.Disk{}, errors.New("avbrutet")
		}
		n, err := strconv.Atoi(strings.TrimSpace(ans))
		if err != nil || n < 1 || n > len(disks) {
			fmt.Println()
			continue
		}
		return checkSize(disks[n-1], need)
	}
}

func checkSize(d usbdisk.Disk, need int64) (usbdisk.Disk, error) {
	if d.Size < need {
		return d, fmt.Errorf("%s är för litet: imagen behöver %s", d, usbdisk.HumanSize(need))
	}
	return d, nil
}

func isRegularFile(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

type progress struct {
	total int64
	start time.Time
	last  time.Time
	out   io.Writer
}

func newProgress(total int64) *progress {
	return &progress{total: total, start: time.Now(), out: os.Stdout}
}

func (p *progress) update(n int64) {
	now := time.Now()
	if n < p.total && now.Sub(p.last) < 500*time.Millisecond {
		return
	}
	p.last = now
	rate := float64(n) / now.Sub(p.start).Seconds() / 1e6
	left := ""
	if rate > 0 && n < p.total {
		s := time.Duration(float64(p.total-n)/1e6/rate) * time.Second
		left = fmt.Sprintf(", %s kvar", s.Round(time.Second))
	}
	_, _ = fmt.Fprintf(p.out, "\r  %5.1f / %.1f GB  %3d %%  %4.0f MB/s%s      ",
		float64(n)/1e9, float64(p.total)/1e9, n*100/p.total, rate, left)
}
