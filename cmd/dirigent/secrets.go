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

// secretStore är hemligheter som planen skapar (lösenord för tjänstekonton,
// klienthemligheter, certifikat). De sparas i dirigentens tillståndskatalog
// så att stegen kan köras om utan att allt byts, och läggs också i valvet
// när det är igång.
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

// get returnerar hemligheten name, eller skapar den med gen.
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

// set sparar värdet, och ersätter ett tidigare.
func (s *secretStore) set(name, v string) (string, error) {
	s.mu.Lock()
	delete(s.m, name)
	s.mu.Unlock()
	return s.get(name, func() (string, error) { return v, nil })
}

// names är alla sparade namn, sorterade.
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
