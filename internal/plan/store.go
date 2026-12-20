package plan

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Saved är det som sparas mellan körningar.
type Saved struct {
	Steps   map[string]Status `json:"steps"`
	Answers map[string]string `json:"answers"`
	// Asked säger vilket steg som ställde varje besvarad fråga och vilka steg
	// som läst svaret, så att ett svar kan ändras.
	Asked map[string]Asked `json:"asked,omitempty"`
}

// Asked är en besvarad frågas ursprung.
type Asked struct {
	Step    string   `json:"step"`
	Prompt  string   `json:"prompt"`
	Choices []string `json:"choices,omitempty"`
	// Readers är andra steg som läst svaret.
	Readers []string `json:"readers,omitempty"`
}

// Store sparar planens tillstånd.
type Store interface {
	Load() (Saved, error)
	Save(Saved) error
}

// FileStore sparar tillståndet som JSON i en fil. Skrivningen är atomisk.
type FileStore struct{ Path string }

// Load läser filen. En saknad fil ger ett tomt tillstånd.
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

// Save skriver filen atomiskt.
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
