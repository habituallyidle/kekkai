// Package ports names what the application needs from the outside world. Adapters implement
// these; the application and the core never import an adapter.
package ports

import (
	"context"

	"github.com/habituallyidle/kekkai/internal/core"
)

// Journal stores the wanted state. Save must be atomic and durable.
type Journal interface {
	Load() (core.State, error)
	Save(core.State) error
}

// Disks holds one root disk per sandbox: a writable clone of its image, or for a read-only
// sandbox the image itself. It also holds the volumes, which outlive sandboxes.
type Disks interface {
	Make(ctx context.Context, id core.ID, spec core.Spec) error
	Remove(ctx context.Context, id core.ID) error
	Exists(id core.ID) (bool, error)
	// ExportVolume copies a volume, as it is on disk now, to a file that does not exist yet.
	ExportVolume(ctx context.Context, volume, file string) error
	// ImportVolume replaces a volume's content with a file's. The application calls it only
	// while no VM and no saved memory has the volume.
	ImportVolume(ctx context.Context, volume, file string) error
	// RemoveVolume deletes a volume, under the same condition. A volume that is not there is removed.
	RemoveVolume(ctx context.Context, volume string) error
}

// Machines runs one VM per sandbox.
type Machines interface {
	// Boot starts the VM for the given run and returns once it is launched.
	Boot(ctx context.Context, id core.ID, run int, spec core.Spec, slot int) error
	// Halt kills the VM and returns once it is gone. Halting a dead VM succeeds.
	Halt(ctx context.Context, id core.ID) error
	// Alive reports whether a VM is running and which run it was booted for.
	Alive(id core.ID) (alive bool, run int, err error)
	// PID is the process that is the sandbox's VM, or zero when it has none.
	PID(id core.ID) int
	// Pause stops the VM's processors and Continue starts them again. A paused VM writes
	// nothing to its disks.
	Pause(ctx context.Context, id core.ID) error
	Continue(ctx context.Context, id core.ID) error
	// Suspend saves the live VM's memory beside its disk, labelled with the VM's run, and
	// ends the VM. On failure the VM is either still running or dead; never paused.
	Suspend(ctx context.Context, id core.ID) error
	// Resume starts a VM for the given run from the saved memory. The saved memory is used
	// up by the attempt, whether or not it succeeds.
	Resume(ctx context.Context, id core.ID, run int, spec core.Spec, slot int) error
	// DropSnapshot removes saved memory. Removing none succeeds.
	DropSnapshot(ctx context.Context, id core.ID) error
	// Snapshot reports the run whose memory is saved, or zero when none is.
	Snapshot(id core.ID) (run int, err error)
	// Console returns a piece of the sandbox's log since its last boot, from a byte offset.
	// The log outlives the VM, until the next boot or the sandbox's destruction.
	Console(id core.ID, offset int64) ([]byte, error)
}

// Supervisors runs the process beside each running VM that answers for its sandbox on its socket.
type Supervisors interface {
	// Start starts the sandbox's supervisor and returns once it answers.
	Start(ctx context.Context, id core.ID) error
	// End ends the sandbox's supervisor and returns once it answers no more. Ending none succeeds.
	End(ctx context.Context, id core.ID) error
	// Up reports whether the sandbox's supervisor is up.
	Up(id core.ID) bool
}

// Guests is what running a sandbox needs of the agent inside it.
type Guests interface {
	Ready(ctx context.Context, id core.ID) error
	Shutdown(ctx context.Context, id core.ID) error
	// Sync asks the guest to flush its disk.
	Sync(ctx context.Context, id core.ID) error
	// SetClock sets the guest's clock to the host's: a VM that slept wakes with the time it
	// fell asleep at.
	SetClock(ctx context.Context, id core.ID) error
	// SetEnv gives the agent what every program in the sandbox starts with, as the spec's
	// encoded Env, which may be empty. It is given once per boot; the agent runs nothing before.
	SetEnv(ctx context.Context, id core.ID, env string) error
	// StartWorkload starts the program the sandbox boots into, given as encoded core.Workload.
	StartWorkload(ctx context.Context, id core.ID, workload string) error
}

// Clock gives the current time in Unix seconds.
type Clock interface{ Now() int64 }
