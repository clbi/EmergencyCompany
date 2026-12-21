// Package collector is ec-export's unattended collection (ADR 0029): on a
// computer in the company it regularly reads users and network, adds the
// crisis documents and puts a sealed package on USB sticks, in a folder, in
// an S3 bucket or in the receiver of an EmergencyCompany installation.
//
// The computer keeps no passphrase. It can make packages but not open them.
package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/export/network"
	"github.com/clbi/emergencycompany/internal/services/intake"
)

const (
	configFile = "collector.json"
	statusFile = "status.json"
	// PackagePrefix is the start of the packages' names.
	PackagePrefix = "emergencycompany-export-"
	// keepFiles is how many packages are kept in a folder.
	keepFiles = 5
	// keepOnStick is fewer: the partition is small and is also copied to the
	// disk of the machines that are installed from the stick.
	keepOnStick = 2
)

// Config is what the guide has set up. It contains secrets and is only
// readable by administrators.
type Config struct {
	Company string `json:"company,omitempty"`
	// Key seals the packages.
	Key export.SealKey `json:"key"`
	// Time is when it runs every day, hh:mm.
	Time    string  `json:"time"`
	AD      *AD     `json:"ad,omitempty"`
	Entra   *Entra  `json:"entra,omitempty"`
	DHCP    *DHCP   `json:"dhcp,omitempty"`
	DNS     *DNS    `json:"dns,omitempty"`
	Targets Targets `json:"targets"`
}

// AD is Active Directory. Without User the computer's own account is used,
// which only works on Windows.
type AD struct {
	Server   string `json:"server,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	TLS      string `json:"tls,omitempty"`
	Insecure bool   `json:"insecure,omitempty"`
}

// Entra is an app registration with the application permission
// Directory.Read.All, since nobody is there to sign in.
type Entra struct {
	Tenant   string `json:"tenant"`
	ClientID string `json:"clientId"`
	Secret   string `json:"secret"`
}

// DHCP is a Windows DHCP server.
type DHCP struct {
	Server string `json:"server"`
}

// DNS are zones to transfer, zone@server.
type DNS struct {
	Zones []string `json:"zones"`
}

// Targets are where the packages go. All that are set are used.
type Targets struct {
	// USB puts the package on every EmergencyCompany stick that is plugged in.
	USB bool `json:"usb,omitempty"`
	// Folder is a folder, for example on another computer.
	Folder string `json:"folder,omitempty"`
	S3     *S3    `json:"s3,omitempty"`
	// Intake is the code from the conductor's Export package page.
	Intake string `json:"intake,omitempty"`
}

var timeRE = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

// Check says what is missing.
func (c Config) Check() error {
	if len(c.Key.Public) == 0 {
		return errors.New("choose a passphrase")
	}
	if !timeRE.MatchString(c.Time) {
		return errors.New("enter the time as hh:mm")
	}
	if c.AD != nil && (c.AD.User == "") != (c.AD.Password == "") {
		return errors.New("enter both account and password for Active Directory, or neither to use the computer's own account")
	}
	if e := c.Entra; e != nil && (e.Tenant == "" || e.ClientID == "" || e.Secret == "") {
		return errors.New("enter tenant, application ID and secret for Microsoft 365")
	}
	if c.DHCP != nil && c.DHCP.Server == "" {
		return errors.New("enter the DHCP server")
	}
	t := c.Targets
	if !t.USB && t.Folder == "" && t.S3 == nil && t.Intake == "" {
		return errors.New("choose at least one place to put the packages")
	}
	if t.Folder != "" && !filepath.IsAbs(t.Folder) {
		return errors.New("enter the whole path to the folder")
	}
	if t.S3 != nil {
		if err := t.S3.check(); err != nil {
			return err
		}
	}
	if t.Intake != "" {
		if _, err := intake.ParseCode(t.Intake); err != nil {
			return err
		}
	}
	return nil
}

// Result is how it went for a source or a target.
type Result struct {
	// LastOK is the latest time it worked.
	LastOK time.Time `json:"lastOk,omitzero"`
	// Error is empty if the latest run worked.
	Error string `json:"error,omitempty"`
	// Detail is for example which USB sticks got the package.
	Detail string `json:"detail,omitempty"`
}

// Status is the outcome of the latest run.
type Status struct {
	Started time.Time `json:"started,omitzero"`
	// Package is the name of the latest package.
	Package string            `json:"package,omitempty"`
	Sources map[string]Result `json:"sources,omitempty"`
	Targets map[string]Result `json:"targets,omitempty"`
}

// Err sums up what failed.
func (s Status) Err() error {
	var errs []error
	for _, m := range []map[string]Result{s.Sources, s.Targets} {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if m[k].Error != "" {
				errs = append(errs, fmt.Errorf("%s: %s", k, m[k].Error))
			}
		}
	}
	return errors.Join(errs...)
}

// Collector is the collection set up in a directory.
type Collector struct {
	Dir string
	// Read reads a source: ad, entra, dhcp or dns.
	Read func(ctx context.Context, source string, c Config) (*export.Bundle, error)
	// Tool is ec-export's version.
	Tool string

	now    func() time.Time
	sticks func() (dirs []string, release func())
	http   *http.Client
}

func (c *Collector) defaults() {
	if c.now == nil {
		c.now = time.Now
	}
	if c.sticks == nil {
		c.sticks = sticks
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Minute}
	}
}

// Load reads the configuration, or gives fs.ErrNotExist when nothing is set up.
func (c *Collector) Load() (Config, error) {
	var cfg Config
	err := readJSON(filepath.Join(c.Dir, configFile), &cfg)
	return cfg, err
}

// Save saves the configuration and the documents.
func (c *Collector) Save(cfg Config, docs []export.Document) error {
	if err := cfg.Check(); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	if err := protect(c.Dir); err != nil {
		return fmt.Errorf("protect %s: %w", c.Dir, err)
	}
	st, err := docstore.Open(filepath.Join(c.Dir, "documents"))
	if err != nil {
		return err
	}
	for _, old := range st.List() {
		if !slices.ContainsFunc(docs, func(d export.Document) bool { return d.ID == old.ID }) {
			if err := st.Remove(old.ID); err != nil {
				return err
			}
		}
	}
	if err := st.Put(docs...); err != nil {
		return err
	}
	return writeJSON(filepath.Join(c.Dir, configFile), cfg)
}

// Remove removes everything the collection has saved on the computer.
func (c *Collector) Remove() error { return os.RemoveAll(c.Dir) }

// Status gives the outcome of the latest run.
func (c *Collector) Status() Status {
	var s Status
	_ = readJSON(filepath.Join(c.Dir, statusFile), &s)
	return s
}

// Documents gives the saved documents with their content.
func (c *Collector) Documents() ([]export.Document, error) {
	st, err := docstore.Open(filepath.Join(c.Dir, "documents"))
	if err != nil {
		return nil, err
	}
	var out []export.Document
	for _, d := range st.List() {
		full, err := st.Get(d.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, full)
	}
	return out, nil
}

// Run collects once and puts the package in all places. One that fails does
// not stop the others. A source that cannot be read is replaced by what it
// gave last time, with a warning in the package.
func (c *Collector) Run(ctx context.Context) (Status, error) {
	c.defaults()
	cfg, err := c.Load()
	if err != nil {
		return Status{}, err
	}
	old := c.Status()
	st := Status{Started: c.now().UTC().Truncate(time.Second), Sources: map[string]Result{}, Targets: map[string]Result{}}
	b := export.New(c.Tool)
	b.Manifest.Created = st.Started
	for _, src := range []struct {
		name string
		on   bool
	}{{"ad", cfg.AD != nil}, {"entra", cfg.Entra != nil}, {"dhcp", cfg.DHCP != nil}, {"dns", cfg.DNS != nil}} {
		if !src.on {
			continue
		}
		last := filepath.Join(c.Dir, "last-"+src.name+".json")
		got, err := c.Read(ctx, src.name, cfg)
		if err == nil {
			got.Manifest.Created = st.Started
			err = writeJSON(last, got)
		}
		if err == nil {
			st.Sources[src.name] = Result{LastOK: st.Started}
			b.Merge(got)
			continue
		}
		r := Result{LastOK: old.Sources[src.name].LastOK, Error: err.Error()}
		st.Sources[src.name] = r
		var prev export.Bundle
		if readJSON(last, &prev) == nil {
			b.Merge(&prev)
			b.Warn(fmt.Sprintf("%s could not be read. The data from %s is used.", src.name, prev.Manifest.Created.Format("2006-01-02")))
		} else {
			b.Warn(fmt.Sprintf("%s could not be read: %v", src.name, err))
		}
	}
	if b.Documents, err = c.Documents(); err != nil {
		return st, err
	}
	if cfg.Company != "" {
		b.Manifest.Suggestions.Company = cfg.Company
	}
	if b.Manifest.Suggestions.Subnet == "" {
		b.Manifest.Suggestions.Subnet = network.SuggestSubnet(b.DHCP)
	}
	data, err := export.WriteSealed(b, cfg.Key)
	if err != nil {
		return st, err
	}
	st.Package = PackagePrefix + st.Started.Format("20060102-150405") + ".ecx"

	put := func(target string, detail string, err error) {
		r := Result{LastOK: st.Started, Detail: detail}
		if err != nil {
			r = Result{LastOK: old.Targets[target].LastOK, Detail: detail, Error: err.Error()}
		}
		st.Targets[target] = r
	}
	if cfg.Targets.USB {
		detail, err := c.toSticks(st.Package, data)
		put("usb", detail, err)
	}
	if f := cfg.Targets.Folder; f != "" {
		put("folder", f, toFolder(f, st.Package, data, keepFiles))
	}
	if s := cfg.Targets.S3; s != nil {
		put("s3", s.Bucket, s.send(ctx, c.http, st.Package, data, c.now()))
	}
	if t := cfg.Targets.Intake; t != "" {
		code, err := intake.ParseCode(t)
		if err == nil {
			err = code.Send(ctx, st.Package, data)
		}
		put("intake", code.Addr, err)
	}
	if err := writeJSON(filepath.Join(c.Dir, statusFile), st); err != nil {
		return st, err
	}
	return st, st.Err()
}

func (c *Collector) toSticks(name string, data []byte) (string, error) {
	dirs, release := c.sticks()
	defer release()
	if len(dirs) == 0 {
		return "", errors.New("no EmergencyCompany USB stick is plugged in")
	}
	var errs []error
	for _, d := range dirs {
		if err := toFolder(d, name, data, keepOnStick); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d, err))
		}
	}
	return strings.Join(dirs, ", "), errors.Join(errs...)
}

// toFolder writes the package and then removes the oldest ones, so that
// there is always a complete package. When the package does not fit, the
// oldest one makes room if there is another.
func toFolder(dir, name string, data []byte, keep int) error {
	err := writePackage(dir, name, data)
	for isFull(err) {
		old, lerr := Packages(dir)
		if lerr != nil || len(old) < 2 {
			return err
		}
		if rerr := os.Remove(filepath.Join(dir, old[0])); rerr != nil {
			return err
		}
		err = writePackage(dir, name, data)
	}
	if err != nil {
		return err
	}
	old, err := Packages(dir)
	if err != nil {
		return err
	}
	for _, o := range old[:max(0, len(old)-keep)] {
		if err := os.Remove(filepath.Join(dir, o)); err != nil {
			return err
		}
	}
	return nil
}

// isFull says whether the disk is full.
func isFull(err error) bool {
	const windowsDiskFull = syscall.Errno(112)
	return errors.Is(err, syscall.ENOSPC) || (runtime.GOOS == "windows" && errors.Is(err, windowsDiskFull))
}

func writePackage(dir, name string, data []byte) error {
	tmp := filepath.Join(dir, name+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil { // the stick may be pulled out at any time
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

var packageRE = regexp.MustCompile(`^` + PackagePrefix + `\d{8}-\d{6}\.ecx$`)

// Packages are the collected packages in a folder, oldest first. Those saved
// by hand have other names and are left alone.
func Packages(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if packageRE.MatchString(f.Name()) {
			out = append(out, f.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// PackageTime is when a package was made, according to its name.
func PackageTime(name string) (time.Time, error) {
	return time.Parse(PackagePrefix+"20060102-150405.ecx", name)
}

// MarkerFile is in the root of the visible partition of an EmergencyCompany
// USB stick. An empty file with this name makes any stick get packages.
const MarkerFile = "emergencycompany.usb"

func isStick(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, MarkerFile)); err == nil {
		return true
	}
	// Sticks made before the marker file existed.
	m, _ := filepath.Glob(filepath.Join(dir, "EFI", "Linux", "emergencycompany*.efi"))
	return len(m) > 0
}

func readJSON(name string, v any) error {
	b, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(name+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".tmp", name)
}
