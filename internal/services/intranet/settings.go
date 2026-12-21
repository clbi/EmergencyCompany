package intranet

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"sync"
)

// Settings is what the administrators can change on the page.
type Settings struct {
	// ChatTeam is the team's name in the chat's addresses. Mattermost has no
	// address for a chat with a person without it.
	ChatTeam string `json:"chatTeam"`
}

var teamRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$`)

func (s Settings) validate() error {
	if s.ChatTeam != "" && !teamRE.MatchString(s.ChatTeam) {
		return errors.New("the team name may only contain a–z, 0–9 and hyphens, as in the chat's address")
	}
	return nil
}

type settingsStore struct {
	path string
	mu   sync.Mutex
	cur  Settings
}

func openSettings(path string) (*settingsStore, error) {
	s := &settingsStore{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.cur)
}

func (s *settingsStore) get() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *settingsStore) set(v Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(s.path+".tmp", s.path); err != nil {
		return err
	}
	s.cur = v
	return nil
}
