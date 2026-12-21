package plan

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Saved is what is saved between runs.
type Saved struct {
	Steps   map[string]Status `json:"steps"`
	Answers map[string]string `json:"answers"`
	// Asked says which step asked each answered question and which steps
	// have read the answer, so that an answer can be changed.
	Asked map[string]Asked `json:"asked,omitempty"`
}

// Asked is an answered question's origin.
type Asked struct {
	Step    string   `json:"step"`
	Prompt  string   `json:"prompt"`
	Choices []string `json:"choices,omitempty"`
	// Readers are other steps that have read the answer.
	Readers []string `json:"readers,omitempty"`
}

// Store saves the plan's state.
type Store interface {
	Load() (Saved, error)
	Save(Saved) error
}

// FileStore saves the state as JSON in a file. The write is atomic.
type FileStore struct{ Path string }

// Load reads the file. A missing file gives an empty state.
func (f FileStore) Load() (Saved, error) {
	var s Saved
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// Save writes the file atomically.
func (f FileStore) Save(s Saved) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o750); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}
