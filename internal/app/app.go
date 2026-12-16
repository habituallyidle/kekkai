// Package app is the application: it holds the wanted state, journals every change before
// acting on it, and drives the host toward it by repeating core.Step. All decisions are the
// core's; this package only sequences I/O.
package app

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/ports"
)

// maxRounds bounds one reconciliation. The model checker shows five faithful rounds reach a
// fixed point; the rest is room for actions that fail and are retried.
const maxRounds = 8

// Service serves one command of one process. A caller that changes anything holds the data
// directory's lock for as long as the service exists.
type Service struct {
	state       core.State
	limits      core.Limits
	journal     ports.Journal
	disks       ports.Disks
	machines    ports.Machines
	supervisors ports.Supervisors
	guests      ports.Guests
	clock       ports.Clock
	faults      map[core.ID]error // why the last action on a sandbox failed
}

func New(limits core.Limits, journal ports.Journal, disks ports.Disks, machines ports.Machines, supervisors ports.Supervisors, guests ports.Guests, clock ports.Clock) (*Service, error) {
	state, err := journal.Load()
	if err != nil {
		return nil, fmt.Errorf("load journal: %w", err)
	}
	return &Service{state: state, limits: limits, journal: journal, disks: disks, machines: machines, supervisors: supervisors, guests: guests, clock: clock, faults: map[core.ID]error{}}, nil
}

// View is what callers see of one sandbox.
type View struct {
	ID    core.ID   `json:"id"`
	Spec  core.Spec `json:"spec"`
	Phase string    `json:"phase"`
	PID   int       `json:"pid,omitempty"` // the VM's process, while it runs
}

func (s *Service) commit(next core.State) error {
	if core.Equal(next, s.state) {
		return nil
	}
	if err := s.journal.Save(next); err != nil {
		return fmt.Errorf("save journal: %w", err)
	}
	s.state = next
	return nil
}

func (s *Service) observe() (core.World, error) {
	world := core.World{}
	for id := range s.state {
		disk, err := s.disks.Exists(id)
		if err != nil {
			return nil, err
		}
		alive, run, err := s.machines.Alive(id)
		if err != nil {
			return nil, err
		}
		snap, err := s.machines.Snapshot(id)
		if err != nil {
			return nil, err
		}
		world[id] = core.Seen{Disk: disk, Alive: alive, Run: run, SnapRun: snap, Supervised: s.supervisors.Up(id)}
	}
	return world, nil
}

// reconcile repeats observe, decide, journal, act until nothing is left to do.
func (s *Service) reconcile(ctx context.Context) error {
	for round := 0; round < maxRounds; round++ {
		world, err := s.observe()
		if err != nil {
			return err
		}
		next, actions := core.Step(s.state, s.limits, world)
		records := s.state // actions may concern a record Step has just forgotten
		if err := s.commit(next); err != nil {
			return err // nothing was attempted: the journal comes first
		}
		if len(actions) == 0 {
			return nil
		}
		for _, action := range actions {
			if err := s.attempt(ctx, action, records[action.ID]); err != nil {
				s.faults[action.ID] = fmt.Errorf("%s: %w", action.Kind, err)
			} else if action.Kind == core.Boot || action.Kind == core.Resume {
				delete(s.faults, action.ID)
			}
		}
	}
	return nil
}

func (s *Service) attempt(ctx context.Context, action core.Action, record core.Record) error {
	id := action.ID
	switch action.Kind {
	case core.MakeDisk:
		return s.disks.Make(ctx, id, record.Spec)
	case core.RemoveDisk:
		return s.disks.Remove(ctx, id)
	case core.Boot:
		if err := s.machines.Boot(ctx, id, action.Run, record.Spec, record.Slot); err != nil {
			return err
		}
		if err := s.supervise(ctx, id); err != nil {
			return err
		}
		ready, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		err := s.guests.Ready(ready, id)
		if err == nil { // given even when empty: the agent runs nothing before it
			err = s.guests.SetEnv(ready, id, record.Spec.Env)
		}
		if err == nil && record.Spec.Workload != "" {
			err = s.guests.StartWorkload(ready, id, record.Spec.Workload)
		}
		if err != nil {
			_ = s.machines.Halt(ctx, id) // a VM without its environment or its workload is not the sandbox that was asked for
			return err
		}
		return nil
	case core.Suspend:
		flush, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = s.guests.Sync(flush, id) // so the disk alone is sound, should the memory be lost
		cancel()
		return s.machines.Suspend(ctx, id)
	case core.Resume:
		if err := s.machines.Resume(ctx, id, action.Run, record.Spec, record.Slot); err != nil {
			return err
		}
		if err := s.supervise(ctx, id); err != nil {
			return err
		}
		// The workload is in the memory that came back: it is not started again.
		ready, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		err := s.guests.Ready(ready, id)
		if err == nil {
			err = s.guests.SetClock(ready, id)
		}
		if err != nil {
			_ = s.machines.Halt(ctx, id) // a VM living in the past is not the sandbox that was asked for
			return err
		}
		return nil
	case core.DropSnapshot:
		return s.machines.DropSnapshot(ctx, id)
	case core.Supervise:
		return s.supervisors.Start(ctx, id)
	case core.Unsupervise:
		return s.supervisors.End(ctx, id)
	case core.Halt:
		if record.Spec.Volume != "" || (record.Spec.Lifetime == core.Persistent && record.Desired != core.Gone) {
			s.shutdown(ctx, id) // let the guest flush a disk that will be used again
		}
		return s.machines.Halt(ctx, id)
	}
	return nil
}

// supervise gives a VM that was just launched its supervisor. A VM without one is not the
// sandbox that was asked for: it has no way out and nothing to answer for it.
func (s *Service) supervise(ctx context.Context, id core.ID) error {
	if err := s.supervisors.Start(ctx, id); err != nil {
		_ = s.machines.Halt(ctx, id)
		return err
	}
	return nil
}

func (s *Service) shutdown(ctx context.Context, id core.ID) {
	ask, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if s.guests.Shutdown(ask, id) != nil {
		return
	}
	for deadline := time.Now().Add((core.WorkloadGraceSeconds + 2) * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if alive, _, _ := s.machines.Alive(id); !alive {
			return
		}
	}
}

// change applies one command and reconciles. It first catches up with what happened since the
// last command, because nothing runs in between: after a reboot the journal still wants VMs
// that are gone, and their memory must not be counted against this command.
func (s *Service) change(ctx context.Context, command func(core.State) (core.State, error)) error {
	if err := s.commit(core.Expire(s.state, s.clock.Now())); err != nil {
		return err
	}
	if err := s.reconcile(ctx); err != nil {
		return err
	}
	clear(s.faults)
	next, err := command(s.state)
	if err != nil {
		return err
	}
	if err := s.commit(next); err != nil {
		return err
	}
	return s.reconcile(ctx)
}

func (s *Service) view(id core.ID) (View, bool) {
	record, ok := s.state[id]
	if !ok {
		return View{}, false
	}
	disk, _ := s.disks.Exists(id)
	alive, run, _ := s.machines.Alive(id)
	view := View{ID: id, Spec: record.Spec, Phase: core.Phase(record, core.Seen{Disk: disk, Alive: alive, Run: run, Supervised: s.supervisors.Up(id)})}
	if view.Phase == "running" {
		view.PID = s.machines.PID(id)
	}
	return view, true
}

func (s *Service) Create(ctx context.Context, id core.ID, spec core.Spec) (View, error) {
	err := s.change(ctx, func(state core.State) (core.State, error) {
		return core.Create(state, s.limits, id, spec, s.clock.Now())
	})
	if err != nil {
		return View{}, err
	}
	view, _ := s.view(id)
	if fault := s.faults[id]; fault != nil {
		// Its disk could not be made, most often because the image is not installed. Leave
		// nothing behind, so the same Create can be tried again.
		_ = s.change(ctx, func(state core.State) (core.State, error) { return core.Destroy(state, id), nil })
		return view, fmt.Errorf("%w: %w", core.ErrFailed, fault)
	}
	return view, nil
}

func (s *Service) Start(ctx context.Context, id core.ID) (View, error) {
	if err := s.change(ctx, func(state core.State) (core.State, error) { return core.Start(state, s.limits, id) }); err != nil {
		return View{}, err
	}
	view, ok := s.view(id)
	if !ok || view.Phase != "running" {
		if fault := s.faults[id]; fault != nil {
			return view, fmt.Errorf("%w: %w", core.ErrFailed, fault)
		}
		return view, core.ErrFailed
	}
	return view, nil
}

func (s *Service) Stop(ctx context.Context, id core.ID) error {
	return s.ended(id, s.change(ctx, func(state core.State) (core.State, error) { return core.Stop(state, id) }))
}

// Sleep suspends a running sandbox: its memory is saved and it stops holding any of the
// budget. Start brings the same VM back, its programs where they were. Where the host cannot
// save memory, Sleep is Stop.
func (s *Service) Sleep(ctx context.Context, id core.ID) error {
	return s.ended(id, s.change(ctx, func(state core.State) (core.State, error) { return core.Sleep(state, s.limits, id) }))
}

func (s *Service) Destroy(ctx context.Context, id core.ID) error {
	return s.ended(id, s.change(ctx, func(state core.State) (core.State, error) { return core.Destroy(state, id), nil }))
}

// ended is what a stop, a sleep or a destroy answers once it has changed what it could: nothing
// of the sandbox may be left running, and nothing answering for it on its socket.
func (s *Service) ended(id core.ID, changed error) error {
	if changed != nil {
		return changed
	}
	alive, _, err := s.machines.Alive(id)
	if err != nil {
		return err
	}
	if !alive && !s.supervisors.Up(id) {
		return nil
	}
	if fault := s.faults[id]; fault != nil {
		return fmt.Errorf("sandbox %s did not end, its VM or its supervisor is still up: %w", id, fault)
	}
	return fmt.Errorf("sandbox %s did not end, its VM or its supervisor is still up", id)
}

// ExportVolume copies a volume to a file. A VM that has the volume is flushed and paused for
// the copy, so the copy is what a stop at that moment would have left.
func (s *Service) ExportVolume(ctx context.Context, volume, file string) (err error) {
	if err := s.Tick(ctx); err != nil {
		return err
	}
	world, err := s.observe()
	if err != nil {
		return err
	}
	if vm, used := core.VolumeUser(s.state, world, volume); used && world[vm].Alive {
		flush, cancel := context.WithTimeout(ctx, 15*time.Second)
		_ = s.guests.Sync(flush, vm)
		cancel()
		if err := s.machines.Pause(ctx, vm); err != nil {
			return err
		}
		defer func() {
			if resume := s.machines.Continue(context.WithoutCancel(ctx), vm); resume != nil {
				// A VM that stays paused would look alive for ever. Ended, it is a sandbox that died.
				_ = s.machines.Halt(context.WithoutCancel(ctx), vm)
				ended := fmt.Errorf("%w: the sandbox could not continue after the copy and was ended: %w", core.ErrFailed, resume)
				if err != nil {
					ended = fmt.Errorf("%w; %w", err, ended)
				}
				err = ended
			}
		}()
	}
	return s.disks.ExportVolume(ctx, volume, file)
}

// ImportVolume replaces a volume's content with a file's. It is refused while a sandbox runs
// on the volume or sleeps with it: the VM, or the memory saved of it, has the old content open.
func (s *Service) ImportVolume(ctx context.Context, volume, file string) error {
	if err := s.volumeFree(ctx, volume); err != nil {
		return err
	}
	return s.disks.ImportVolume(ctx, volume, file)
}

// RemoveVolume deletes a volume and what it holds, refused as an import is. A stopped sandbox
// that names the volume gets a new, empty one at its next start.
func (s *Service) RemoveVolume(ctx context.Context, volume string) error {
	if err := s.volumeFree(ctx, volume); err != nil {
		return err
	}
	return s.disks.RemoveVolume(ctx, volume)
}

func (s *Service) volumeFree(ctx context.Context, volume string) error {
	if err := s.Tick(ctx); err != nil {
		return err
	}
	world, err := s.observe()
	if err != nil {
		return err
	}
	if _, used := core.VolumeUser(s.state, world, volume); used {
		return core.ErrVolumeBusy
	}
	return nil
}

// Tick expires disposable sandboxes and repairs any drift, such as a VM that died.
func (s *Service) Tick(ctx context.Context) error {
	return s.change(ctx, func(state core.State) (core.State, error) { return state, nil })
}

func (s *Service) Get(id core.ID) (View, error) {
	view, ok := s.view(id)
	if !ok {
		return View{}, core.ErrNotFound
	}
	return view, nil
}

func (s *Service) List() []View {
	views := make([]View, 0, len(s.state))
	for id := range s.state {
		view, _ := s.view(id)
		views = append(views, view)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
	return views
}

// Log returns a piece of the sandbox's log since its last boot: what its workload printed. It
// can be read while the sandbox is stopped.
func (s *Service) Log(id core.ID, offset int64) ([]byte, error) {
	if _, ok := s.state[id]; !ok {
		return nil, core.ErrNotFound
	}
	if offset < 0 {
		return nil, fmt.Errorf("%w: offset", core.ErrInvalid)
	}
	return s.machines.Console(id, offset)
}
