// Package docstore keeps the crisis documents from the export package on disk.
// The conductor has all of them, and the intranet the ones that are published.
package docstore

import (
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/clbi/emergencycompany/internal/export"
)

const indexFile = "documents.json"

// Store is a directory with documents.json and one file per content, named
// after its checksum. A nil Store is empty.
type Store struct {
	dir string

	mu   sync.Mutex
	docs []export.Document // without Data
}

// Open opens the directory, which is created if it is missing.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	b, err := os.ReadFile(filepath.Join(dir, indexFile))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.docs)
}

// List gives the documents without their content, in the order of the kinds.
func (s *Store) List() []export.Document {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.docs)
}

// Get gives a document with its content, or fs.ErrNotExist.
func (s *Store) Get(id string) (export.Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.index(id)
	if i < 0 {
		return export.Document{}, fs.ErrNotExist
	}
	d := s.docs[i]
	var err error
	d.Data, err = os.ReadFile(s.file(d))
	return d, err
}

// Put adds the documents, or replaces those with the same ID.
func (s *Store) Put(docs ...export.Document) error {
	for _, d := range docs {
		if err := d.Check(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.docs)
	for _, d := range docs {
		if err := writeFile(s.file(d), d.Data); err != nil {
			return err
		}
		d.Data = nil
		if i := slices.IndexFunc(next, func(o export.Document) bool { return o.ID == d.ID }); i >= 0 {
			next[i] = d
		} else {
			next = append(next, d)
		}
	}
	return s.save(next)
}

// Change changes what is said about a document, not its content.
func (s *Store) Change(id string, change func(*export.Document)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.index(id)
	if i < 0 {
		return fs.ErrNotExist
	}
	next := slices.Clone(s.docs)
	change(&next[i])
	return s.save(next)
}

// Remove removes a document. One that does not exist is not an error.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(slices.DeleteFunc(slices.Clone(s.docs), func(d export.Document) bool { return d.ID == id }))
}

func (s *Store) index(id string) int {
	return slices.IndexFunc(s.docs, func(d export.Document) bool { return d.ID == id })
}

func (s *Store) file(d export.Document) string { return filepath.Join(s.dir, d.SHA256) }

// save writes the list and then removes content nobody refers to any more.
// s.mu must be held.
func (s *Store) save(next []export.Document) error {
	order := func(d export.Document) int {
		return slices.IndexFunc(export.DocumentKinds, func(k export.DocumentKind) bool { return k.ID == d.Kind })
	}
	slices.SortStableFunc(next, func(a, b export.Document) int {
		return cmp.Or(cmp.Compare(order(a), order(b)), cmp.Compare(a.Title, b.Title))
	})
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.dir, indexFile), b); err != nil {
		return err
	}
	s.docs = next
	keep := map[string]bool{indexFile: true}
	for _, d := range next {
		keep[d.SHA256] = true
	}
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if !keep[f.Name()] {
			if err := os.Remove(filepath.Join(s.dir, f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFile(name string, data []byte) error {
	if err := os.WriteFile(name+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".tmp", name)
}
