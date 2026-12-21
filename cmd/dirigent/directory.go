package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/clbi/emergencycompany/internal/dirclient"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

// directory keeps track of where the directory's admin API is. The plan's directory step
// saves the address when the service is deployed; the GUI reads it.
type directory struct {
	path string
	reg  *hosts.Registry

	mu     sync.Mutex
	url    string
	client *dirclient.Client
	// fake replaces the directory in tests.
	fake useradmin.Directory
}

type directoryFile struct {
	AdminURL string `json:"adminURL"`
}

func openDirectory(stateDir string, reg *hosts.Registry) (*directory, error) {
	k := &directory{path: filepath.Join(stateDir, "katalog.json"), reg: reg}
	b, err := os.ReadFile(k.path)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	var f directoryFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	k.url = f.AdminURL
	return k, nil
}

// SetAdminURL saves the admin API's address, for example https://10.20.0.5:7389.
func (k *directory) SetAdminURL(u string) error {
	b, _ := json.Marshal(directoryFile{AdminURL: u})
	tmp := k.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, k.path); err != nil {
		return err
	}
	k.mu.Lock()
	k.url, k.client = u, nil
	k.mu.Unlock()
	return nil
}

// Directory gives a client for the directory, or useradmin.ErrNotInstalled.
func (k *directory) Directory() (useradmin.Directory, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fake != nil {
		return k.fake, nil
	}
	if k.url == "" {
		return nil, useradmin.ErrNotInstalled
	}
	if k.client == nil {
		k.client = dirclient.New(k.url, k.reg.ClientTLS())
	}
	return k.client, nil
}

func (k *directory) adminURL() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.url
}
