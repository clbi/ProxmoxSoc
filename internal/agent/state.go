package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// State keeps each source's resume position in a small JSON file, so a
// restarted agent continues where it left off instead of skipping or
// resending everything.
type State struct {
	path string

	mu      sync.Mutex
	cursors map[string]string
	dirty   bool
}

// LoadState reads path, or starts empty if it does not exist.
func LoadState(path string) (*State, error) {
	s := &State{path: path, cursors: map[string]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.cursors); err != nil {
		// A corrupt file must not stop log shipping; start over.
		s.cursors = map[string]string{}
	}
	return s, nil
}

// Get returns the saved cursor for source, or "".
func (s *State) Get(source string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursors[source]
}

// Set records a new cursor for source. Save writes it to disk.
func (s *State) Set(source, cursor string) {
	if cursor == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cursors[source] != cursor {
		s.cursors[source] = cursor
		s.dirty = true
	}
}

// Save writes the cursors if they changed, atomically.
func (s *State) Save() error {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	data, err := json.MarshalIndent(s.cursors, "", "  ")
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
