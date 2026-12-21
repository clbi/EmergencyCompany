//go:build !linux && !darwin && !windows

package usbdisk

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("the operating system is not supported; use Linux, macOS or Windows")

func List() ([]Disk, error)         { return nil, errUnsupported }
func Open(d Disk) (*os.File, error) { return nil, errUnsupported }
func Done(d Disk) error             { return nil }
