// Package fsjournal keeps the wanted state in one JSON file, replaced atomically.
package fsjournal

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/habituallyidle/kekkai/internal/core"
)

type Journal struct{ path string }

func New(path string) *Journal { return &Journal{path: path} }

func (j *Journal) Load() (core.State, error) {
	data, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return core.State{}, nil
	}
	if err != nil {
		return nil, err
	}
	state := core.State{}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return state, nil
}

// Save writes a new file, syncs it, renames it over the old one and syncs the directory, so a
// crash leaves either the old state or the new one.
func (j *Journal) Save(state core.State) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := j.path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, j.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(j.path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
