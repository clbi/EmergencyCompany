package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// secretStore holds secrets the plan creates (passwords for service accounts,
// client secrets, certificates). They are saved in the conductor's state directory
// so that the steps can be run again without everything being replaced, and are also put in the vault
// when it is running.
type secretStore struct {
	path string
	mu   sync.Mutex
	m    map[string]string
}

func openSecrets(stateDir string) (*secretStore, error) {
	s := &secretStore{path: filepath.Join(stateDir, "hemligheter.json"), m: map[string]string{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.m)
}

// get returns the secret name, or creates it with gen.
func (s *secretStore) get(name string, gen func() (string, error)) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[name]; ok {
		return v, nil
	}
	v, err := gen()
	if err != nil {
		return "", err
	}
	s.m[name] = v
	b, err := json.MarshalIndent(s.m, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(s.path+".tmp", b, 0o600); err != nil {
		return "", err
	}
	return v, os.Rename(s.path+".tmp", s.path)
}

// set saves the value, and replaces an earlier one.
func (s *secretStore) set(name, v string) (string, error) {
	s.mu.Lock()
	delete(s.m, name)
	s.mu.Unlock()
	return s.get(name, func() (string, error) { return v, nil })
}

// names are all saved names, sorted.
func (s *secretStore) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *secretStore) value(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[name]
}
