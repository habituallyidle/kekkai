// Package procid tells whether a remembered process is still the same process. A PID alone is
// not an identity: the kernel reuses it. A PID with its start time is.
package procid

import (
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"time"
)

// Mark is what gets written beside a VM: which process it is, and which run it serves.
type Mark struct {
	PID   int    `json:"pid"`
	Start string `json:"start"`
	Run   int    `json:"run"`
}

// Write records the process pid as serving run.
func Write(path string, pid, run int) error {
	start, ok := identity(pid)
	if !ok {
		return errors.New("process exited before it could be recorded")
	}
	data, _ := json.Marshal(Mark{PID: pid, Start: start, Run: run})
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Read reports the live process recorded at path, if there is one.
func Read(path string) (Mark, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Mark{}, false
	}
	var mark Mark
	if json.Unmarshal(data, &mark) != nil || mark.PID <= 1 {
		return Mark{}, false
	}
	start, ok := identity(mark.PID)
	return mark, ok && start == mark.Start
}

// Kill ends the recorded process and its process group, and waits until it is gone.
func Kill(path string, wait time.Duration) error {
	mark, alive := Read(path)
	if alive {
		_ = syscall.Kill(-mark.PID, syscall.SIGKILL)
		_ = syscall.Kill(mark.PID, syscall.SIGKILL)
		deadline := time.Now().Add(wait)
		for {
			if _, alive = Read(path); !alive {
				break
			}
			if time.Now().After(deadline) {
				return errors.New("process did not exit after SIGKILL")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
