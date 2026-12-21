//go:build !linux && !darwin && !windows

package usbdisk

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("operativsystemet stöds inte; använd Linux, macOS eller Windows")

func List() ([]Disk, error)         { return nil, errUnsupported }
func Open(d Disk) (*os.File, error) { return nil, errUnsupported }
func Done(d Disk) error             { return nil }
