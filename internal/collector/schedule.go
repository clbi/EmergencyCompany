package collector

import (
	"io"
	"os"
	"path/filepath"
)

// TurnOn copies the program to a permanent place, since the guide is often
// started from a USB stick, and runs it every day at the time in the configuration.
func (c *Collector) TurnOn(cfg Config) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dst := program()
	if src != dst {
		if err := copyProgram(src, dst); err != nil {
			return err
		}
	}
	return schedule(dst, cfg.Time)
}

// TurnOff stops the schedule and removes what is saved on the computer.
func (c *Collector) TurnOff() error {
	if err := unschedule(); err != nil {
		return err
	}
	return c.Remove()
}

func copyProgram(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // a directory for programs
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755) //nolint:gosec // a program
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(dst+".new", dst)
}
