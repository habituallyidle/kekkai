// Package fsjournal keeps the wanted state in one JSON file, replaced atomically.
package fsjournal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/habituallyidle/kekkai/internal/core"
)

// Format is what the file holds. It goes up with every change to what is stored, so that a process
// started before an upgrade, a sandbox's supervisor or a server, refuses a file newer than itself
// instead of writing it back without what it does not know. Kekkai is upgraded under running
// sandboxes: the binary is replaced, its processes stay. The test of this package notices a change
// of fields; a new meaning, such as a new value of Desired or Lifetime, raises Format by hand.
const Format = 1

// file is the journal as written. Before formats, the file was the state alone: format 0.
type file struct {
	Format    int        `json:"format"`
	Sandboxes core.State `json:"sandboxes"`
}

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
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	var written file
	if raw, ok := top["format"]; !ok || json.Unmarshal(raw, &written.Format) != nil {
		written = file{Sandboxes: core.State{}} // format 0: a record is never a number
		err = json.Unmarshal(data, &written.Sandboxes)
		return written.Sandboxes, err
	}
	if written.Format > Format {
		return nil, fmt.Errorf("%s is of format %d, newer than this Kekkai's %d: Kekkai was upgraded since this process started, "+
			"and it must be started again", j.path, written.Format, Format)
	}
	if err := json.Unmarshal(data, &written); err != nil {
		return nil, err
	}
	if written.Sandboxes == nil {
		written.Sandboxes = core.State{}
	}
	return written.Sandboxes, nil
}

// Save writes a new file, syncs it, renames it over the old one and syncs the directory, so a
// crash leaves either the old state or the new one.
func (j *Journal) Save(state core.State) error {
	data, err := json.MarshalIndent(file{Format: Format, Sandboxes: state}, "", "  ")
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
