// Package usbdisk finds USB sticks and writes the USB image to them on Linux,
// macOS and Windows. It is used by ec-usb, which the technician runs on their own
// computer to create the USB stick.
package usbdisk

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Disk is a whole disk the image can be written to.
type Disk struct {
	// ID is the disk's name in the operating system: /dev/sdb, disk4 or 2
	// (Windows disk number).
	ID string
	// Path is the device written: /dev/sdb, /dev/rdisk4 or \\.\PhysicalDrive2.
	Path  string
	Model string
	Size  int64
}

func (d Disk) String() string {
	m := strings.TrimSpace(d.Model)
	if m == "" {
		m = "unknown model"
	}
	return fmt.Sprintf("%s  %s  (%s)", d.ID, HumanSize(d.Size), m)
}

// HumanSize writes a size in GB with one decimal.
func HumanSize(n int64) string {
	return fmt.Sprintf("%.1f GB", float64(n)/1e9)
}

// flexBool parses both true/false and "0"/"1" (older lsblk).
type flexBool bool

func (b *flexBool) UnmarshalJSON(p []byte) error {
	s := strings.Trim(string(p), `"`)
	*b = flexBool(s == "true" || s == "1")
	return nil
}

// flexInt parses both numbers and numbers in strings (older lsblk).
type flexInt int64

func (n *flexInt) UnmarshalJSON(p []byte) error {
	s := strings.Trim(string(p), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	*n = flexInt(v)
	return err
}

type lsblkDev struct {
	Name        string     `json:"name"`
	Path        string     `json:"path"`
	Size        flexInt    `json:"size"`
	Tran        *string    `json:"tran"`
	RM          flexBool   `json:"rm"`
	Hotplug     flexBool   `json:"hotplug"`
	Model       *string    `json:"model"`
	Type        string     `json:"type"`
	RO          flexBool   `json:"ro"`
	Mountpoint  *string    `json:"mountpoint"`
	Mountpoints []*string  `json:"mountpoints"`
	Children    []lsblkDev `json:"children"`
}

func (d lsblkDev) mounts() []string {
	var m []string
	if d.Mountpoint != nil && *d.Mountpoint != "" {
		m = append(m, *d.Mountpoint)
	}
	for _, p := range d.Mountpoints {
		if p != nil && *p != "" && (d.Mountpoint == nil || *p != *d.Mountpoint) {
			m = append(m, *p)
		}
	}
	for _, c := range d.Children {
		m = append(m, c.mounts()...)
	}
	return m
}

// systemMounts are mount points that show the disk is the computer's own.
var systemMounts = map[string]bool{"/": true, "/boot": true, "/boot/efi": true, "/efi": true, "/usr": true, "/home": true, "[SWAP]": true}

// ParseLsblk parses the output of
//
//	lsblk -J -b -o NAME,PATH,SIZE,TRAN,RM,HOTPLUG,MODEL,TYPE,RO,MOUNTPOINT
//
// and returns USB disks and removable disks that do not carry the computer's own system.
func ParseLsblk(b []byte) ([]Disk, error) {
	var out struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("tolka lsblk: %w", err)
	}
	var disks []Disk
	for _, d := range out.Blockdevices {
		if d.Type != "disk" || d.Size <= 0 || bool(d.RO) {
			continue
		}
		usb := d.Tran != nil && *d.Tran == "usb"
		if !usb && !bool(d.RM) && !bool(d.Hotplug) {
			continue
		}
		system := false
		for _, m := range d.mounts() {
			if systemMounts[m] {
				system = true
			}
		}
		if system {
			continue
		}
		p := d.Path
		if p == "" {
			p = "/dev/" + d.Name
		}
		model := ""
		if d.Model != nil {
			model = *d.Model
		}
		disks = append(disks, Disk{ID: p, Path: p, Model: model, Size: int64(d.Size)})
	}
	return disks, nil
}

// LsblkMounts returns the mount points of the disk and its partitions from
// lsblk -J -o NAME,MOUNTPOINT for just that disk.
func LsblkMounts(b []byte) ([]string, error) {
	var out struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("tolka lsblk: %w", err)
	}
	var m []string
	for _, d := range out.Blockdevices {
		m = append(m, d.mounts()...)
	}
	return m, nil
}

type winDisk struct {
	Number       int     `json:"Number"`
	FriendlyName string  `json:"FriendlyName"`
	Size         flexInt `json:"Size"`
	BusType      any     `json:"BusType"`
	IsSystem     bool    `json:"IsSystem"`
	IsBoot       bool    `json:"IsBoot"`
	IsReadOnly   bool    `json:"IsReadOnly"`
}

// WindowsListCommand is the PowerShell command whose output ParseWindows parses.
const WindowsListCommand = `ConvertTo-Json -InputObject @(Get-Disk | Select-Object Number,FriendlyName,Size,@{n='BusType';e={[string]$_.BusType}},IsSystem,IsBoot,IsReadOnly)`

// ParseWindows parses the output of WindowsListCommand and returns the USB disks.
func ParseWindows(b []byte) ([]Disk, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, nil
	}
	var ds []winDisk
	if b[0] == '{' {
		var d winDisk
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("tolka Get-Disk: %w", err)
		}
		ds = []winDisk{d}
	} else if err := json.Unmarshal(b, &ds); err != nil {
		return nil, fmt.Errorf("tolka Get-Disk: %w", err)
	}
	var disks []Disk
	for _, d := range ds {
		bus := fmt.Sprint(d.BusType)
		// BusType 7 is USB when it is not written as text.
		if !strings.EqualFold(bus, "USB") && bus != "7" {
			continue
		}
		if d.IsSystem || d.IsBoot || d.IsReadOnly || d.Size <= 0 {
			continue
		}
		n := strconv.Itoa(d.Number)
		disks = append(disks, Disk{ID: n, Path: `\\.\PhysicalDrive` + n, Model: d.FriendlyName, Size: int64(d.Size)})
	}
	return disks, nil
}

// ParsePlist parses an XML plist (diskutil -plist) into map, []any, string,
// int64, bool and float64.
func ParsePlist(b []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("tolka plist: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			return plistValue(dec, nil)
		}
	}
}

// plistValue reads the next value. If start is set, it is the value's start element.
func plistValue(dec *xml.Decoder, start *xml.StartElement) (any, error) {
	if start == nil {
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if se, ok := tok.(xml.StartElement); ok {
				start = &se
				break
			}
			if _, ok := tok.(xml.EndElement); ok {
				return nil, io.EOF
			}
		}
	}
	switch start.Name.Local {
	case "dict":
		m := map[string]any{}
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return m, nil
			case xml.StartElement:
				if t.Name.Local != "key" {
					return nil, fmt.Errorf("expected key, got %s", t.Name.Local)
				}
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return nil, err
				}
				v, err := plistValue(dec, nil)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
		}
	case "array":
		var a []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return a, nil
			case xml.StartElement:
				v, err := plistValue(dec, &t)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
		}
	case "true", "false":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return start.Name.Local == "true", nil
	default:
		var s string
		if err := dec.DecodeElement(&s, start); err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		switch start.Name.Local {
		case "integer":
			return strconv.ParseInt(s, 10, 64)
		case "real":
			return strconv.ParseFloat(s, 64)
		}
		return s, nil
	}
}

// ParseDiskutilList returns the disks in WholeDisks from diskutil list -plist.
func ParseDiskutilList(b []byte) ([]string, error) {
	v, err := ParsePlist(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("diskutil list: unexpected format")
	}
	var out []string
	a, _ := m["WholeDisks"].([]any)
	for _, d := range a {
		if s, ok := d.(string); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ParseDiskutilInfo returns the disk from diskutil info -plist diskN, or ok=false
// if it is not an external, writable whole disk.
func ParseDiskutilInfo(b []byte) (Disk, bool, error) {
	v, err := ParsePlist(b)
	if err != nil {
		return Disk{}, false, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Disk{}, false, errors.New("diskutil info: unexpected format")
	}
	id, _ := m["DeviceIdentifier"].(string)
	size, _ := m["TotalSize"].(int64)
	if size == 0 {
		size, _ = m["Size"].(int64)
	}
	name, _ := m["MediaName"].(string)
	whole, _ := m["WholeDisk"].(bool)
	internal, _ := m["Internal"].(bool)
	writable, hasW := m["WritableMedia"].(bool)
	virtual, _ := m["VirtualOrPhysical"].(string)
	if id == "" || !whole || internal || (hasW && !writable) || size <= 0 || virtual == "Virtual" {
		return Disk{}, false, nil
	}
	return Disk{ID: id, Path: "/dev/r" + id, Model: name, Size: size}, true, nil
}
