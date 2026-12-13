// Package local runs each "sandbox" as a plain guest-agent process on this machine, with a
// directory as its disk. It isolates nothing. It exists so the whole system can be developed
// and tested without KVM.
package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/platform/logfile"
	"github.com/habituallyidle/kekkai/internal/platform/procid"
)

type Host struct {
	root     string // one directory per sandbox
	guestBin string
}

func New(root, guestBin string) (*Host, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return &Host{root: root, guestBin: guestBin}, nil
}

func (h *Host) dir(id core.ID) string { return filepath.Join(h.root, string(id)) }

func (h *Host) Make(_ context.Context, id core.ID, _ core.Spec) error {
	return os.MkdirAll(filepath.Join(h.dir(id), "disk"), 0o700)
}

// A folder beside the sandboxes stands in for a volume.
func (h *Host) volume(name string) string {
	return filepath.Join(filepath.Dir(h.root), "volumes", name)
}

func (h *Host) ExportVolume(ctx context.Context, volume, file string) error {
	if _, err := os.Stat(h.volume(volume)); err != nil {
		return fmt.Errorf("%w: no volume %q", core.ErrNotFound, volume)
	}
	if _, err := os.Lstat(file); err == nil {
		return fmt.Errorf("%w: %s exists", core.ErrInvalid, file)
	}
	return copyTree(ctx, h.volume(volume), file)
}

func (h *Host) ImportVolume(ctx context.Context, volume, file string) error {
	if err := os.MkdirAll(filepath.Dir(h.volume(volume)), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(file); err != nil {
		return fmt.Errorf("%w: %s is not there", core.ErrInvalid, file)
	}
	old := filepath.Join(filepath.Dir(h.volume(volume)), ".old-"+volume) // no volume can have this name
	_ = os.RemoveAll(old)
	if err := os.Rename(h.volume(volume), old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := copyTree(ctx, file, h.volume(volume)); err != nil {
		_ = os.Rename(old, h.volume(volume)) // the volume as it was
		return err
	}
	return os.RemoveAll(old)
}

func (h *Host) RemoveVolume(_ context.Context, volume string) error {
	return os.RemoveAll(h.volume(volume))
}

// copyTree copies the folder from to a path where nothing is yet.
func copyTree(ctx context.Context, from, to string) error {
	if out, err := exec.CommandContext(ctx, "cp", "-R", from, to).CombinedOutput(); err != nil {
		_ = os.RemoveAll(to)
		return fmt.Errorf("copy volume: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (h *Host) Remove(_ context.Context, id core.ID) error { return os.RemoveAll(h.dir(id)) }

func (h *Host) Exists(id core.ID) (bool, error) {
	_, err := os.Stat(filepath.Join(h.dir(id), "disk"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (h *Host) Boot(ctx context.Context, id core.ID, run int, spec core.Spec, _ int) error {
	dir := h.dir(id)
	socket := filepath.Join(dir, "guest.sock")
	_ = os.Remove(socket)
	log, err := os.OpenFile(filepath.Join(dir, "console.log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	if spec.Volume != "" {
		volume := h.volume(spec.Volume)
		link := filepath.Join(dir, "disk", "data")
		if err := os.MkdirAll(volume, 0o700); err != nil {
			return err
		}
		_ = os.Remove(link)
		if err := os.Symlink(volume, link); err != nil {
			return err
		}
	}
	cmd := exec.Command(h.guestBin, "-listen", "unix:"+socket, "-root", filepath.Join(dir, "disk"))
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlives the command that started it
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	if err := procid.Write(filepath.Join(dir, "vm.json"), cmd.Process.Pid, run); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	for {
		if _, err := os.Stat(socket); err == nil {
			return nil
		}
		if _, alive := procid.Read(filepath.Join(dir, "vm.json")); !alive {
			return errors.New("guest agent exited before listening")
		}
		select {
		case <-ctx.Done():
			_ = h.Halt(context.Background(), id)
			return errors.New("guest agent did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (h *Host) Halt(_ context.Context, id core.ID) error {
	return procid.Kill(filepath.Join(h.dir(id), "vm.json"), 5*time.Second)
}

func (h *Host) Alive(id core.ID) (bool, int, error) {
	mark, alive := procid.Read(filepath.Join(h.dir(id), "vm.json"))
	return alive, mark.Run, nil
}

// Dial connects to the agent's Unix socket.
func (h *Host) Dial(ctx context.Context, id core.ID) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(h.dir(id), "guest.sock"))
}

// Console reads the sandbox's log: everything its VM printed since the last boot.
func (h *Host) Console(id core.ID, offset int64) ([]byte, error) {
	return logfile.ReadFrom(filepath.Join(h.dir(id), "console.log"), offset, 1<<20)
}

func (h *Host) PID(id core.ID) int {
	if mark, alive := procid.Read(filepath.Join(h.dir(id), "vm.json")); alive {
		return mark.PID
	}
	return 0
}

// A process on the host has no processors of its own to stop: its volume is copied as it is.
func (h *Host) Pause(context.Context, core.ID) error    { return nil }
func (h *Host) Continue(context.Context, core.ID) error { return nil }

// The local driver cannot save a process's memory. The host says so in its limits, so the
// core never asks; these exist to satisfy the port.
func (h *Host) Suspend(context.Context, core.ID) error {
	return errors.New("the local driver cannot suspend")
}

func (h *Host) Resume(context.Context, core.ID, int, core.Spec, int) error {
	return errors.New("the local driver cannot resume")
}

func (h *Host) DropSnapshot(context.Context, core.ID) error { return nil }

func (h *Host) Snapshot(core.ID) (int, error) { return 0, nil }
