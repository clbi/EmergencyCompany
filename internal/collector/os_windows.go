//go:build windows

package collector

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const taskName = `EmergencyCompany\Collect`

// DefaultDir is where the collection keeps its files.
func DefaultDir() string {
	return filepath.Join(os.Getenv("ProgramData"), "EmergencyCompany", "collector")
}

// IsAdmin says whether the program may set up the schedule.
func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

func program() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "EmergencyCompany", "ec-export.exe")
}

// protect gives only the system and administrators access.
func protect(dir string) error {
	return command("icacls", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
}

func sticks() ([]string, func()) {
	var out []string
	mask, _ := windows.GetLogicalDrives()
	for i := range 26 {
		d := string(rune('A'+i)) + `:\`
		if mask&(1<<i) == 0 {
			continue
		}
		p, err := windows.UTF16PtrFromString(d)
		if err != nil {
			continue
		}
		if t := windows.GetDriveType(p); (t == windows.DRIVE_REMOVABLE || t == windows.DRIVE_FIXED) && isStick(d) {
			out = append(out, d)
		}
	}
	return out, func() {}
}

func escape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// schedule makes a task that runs as the system, whose account in the domain
// is the computer's. StartWhenAvailable catches up when the computer was off.
func schedule(prog, hhmm string) error {
	task := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>Collects what is needed to rebuild the company after an attack (ec-export).</Description></RegistrationInfo>
<Triggers><CalendarTrigger><StartBoundary>2026-01-01T` + hhmm + `:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><StartWhenAvailable>true</StartWhenAvailable><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><ExecutionTimeLimit>PT4H</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>` + escape(prog) + `</Command><Arguments>-collect</Arguments></Exec></Actions>
</Task>`
	f, err := os.CreateTemp("", "ec-task-*.xml")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	data := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(task)) {
		data = append(data, byte(u), byte(u>>8))
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return command("schtasks", "/Create", "/F", "/TN", taskName, "/XML", f.Name())
}

func unschedule() error {
	if exec.Command("schtasks", "/Query", "/TN", taskName).Run() != nil {
		return nil
	}
	return command("schtasks", "/Delete", "/F", "/TN", taskName)
}

func command(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
