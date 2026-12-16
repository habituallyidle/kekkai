// Package core is the whole decision logic of Kekkai, as pure functions over values.
// It performs no I/O and reads no clock: the model checker in model_test.go runs this exact
// code. Commands change what is wanted; Step compares what is wanted with what was seen and
// says what to do next.
package core

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ID names a sandbox. It is opaque: the core attaches no meaning to it.
type ID string

type Lifetime uint8

const (
	// Persistent sandboxes keep their disk across stops.
	Persistent Lifetime = iota
	// Disposable sandboxes run once: their first stop, exit or expiry destroys them.
	Disposable
)

// Spec is what a caller asks for. It never changes after Create.
type Spec struct {
	Image string `json:"image"`
	// ReadOnly makes the root disk the image itself, shared and never written: nothing is
	// copied, and what the sandbox keeps it keeps on its volume or in memory.
	ReadOnly   bool     `json:"readOnly,omitempty"`
	VCPUs      int      `json:"vcpus"`
	MemMiB     int      `json:"memMiB"`
	Lifetime   Lifetime `json:"lifetime"`
	TTLSeconds int64    `json:"ttlSeconds,omitempty"`
	// Egress is the normalized list of hosts the sandbox may reach, comma-separated. Empty
	// means the sandbox has no network device at all. See NormalizeEgress.
	Egress string `json:"egress,omitempty"`
	// Services is the normalized list of host services the sandbox may reach, comma-separated,
	// each a host name the operator of the host gave an address to.
	Services string `json:"services,omitempty"`
	// Shares is the normalized list of the host's shared folders the sandbox mounts, each
	// NAME:ro or NAME:rw, comma-separated. See NormalizeShares.
	Shares string `json:"shares,omitempty"`
	// Volume names a disk that is not the sandbox's own: it is mounted at /data, outlives the
	// sandbox, and is what a later sandbox of the same volume finds there. One sandbox at a
	// time has it. VolumeMiB is its size when it is first made.
	Volume    string `json:"volume,omitempty"`
	VolumeMiB int    `json:"volumeMiB,omitempty"`
	// Workload is what the sandbox boots into: a JSON-encoded Workload, opaque here. The
	// sandbox runs for as long as it does, and ends when it exits. Empty: the sandbox idles
	// until told what to run.
	Workload string `json:"workload,omitempty"`
	// Env is what every program in the sandbox starts with, besides what the sandbox itself
	// sets: a JSON-encoded object of names and values, opaque here. It is where a caller puts
	// what the host knows and the image does not, such as a key. It is never shown back.
	Env string `json:"env,omitempty"`
}

// MaxWorkloadBytes bounds an encoded Workload, and MaxEnvBytes an encoded Env.
const (
	MaxWorkloadBytes = 64 << 10
	MaxEnvBytes      = 64 << 10
)

type Desired uint8

const (
	Stopped Desired = iota
	Running
	// Gone means destruction was asked for and has not finished.
	Gone
	// Asleep means the VM is to be suspended: its memory saved beside its disk and the VM
	// ended, so it holds no memory of the budget. Start brings the same VM back.
	Asleep
)

// Record is everything Kekkai stores about a sandbox. Whether a VM is alive is never stored;
// it is observed.
type Record struct {
	Spec    Spec    `json:"spec"`
	Slot    int     `json:"slot"`
	Desired Desired `json:"desired"`
	// Run counts Start commands. Launched is the last run a boot was authorised for.
	// Only their equality, and whether Run is zero, influence any decision.
	Run       int   `json:"run"`
	Launched  int   `json:"launched"`
	CreatedAt int64 `json:"createdAt"`
}

// State is the journal's content. Functions here never modify a State they were given.
type State map[ID]Record

// Limits bound the host. MemMiB is the budget shared by all live VMs.
type Limits struct {
	MemMiB    int
	Slots     int
	MaxVCPUs  int
	MaxMemMiB int
	// Suspend says the host can save a VM's memory. Without it, Sleep is Stop.
	Suspend bool
	// Services is the normalized list of services the host's operator offers to sandboxes.
	Services string
	// Shares is the sorted, comma-separated list of the folders the operator offers to share.
	Shares string
}

var (
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("sandbox not found")
	ErrConflict = errors.New("sandbox exists with a different spec")
	ErrBusy     = errors.New("sandbox is still being destroyed")
	// ErrVolumeBusy: another sandbox is running on, or asleep with, the same volume.
	ErrVolumeBusy = errors.New("volume is in use by another sandbox")
	ErrCapacity   = errors.New("memory budget exhausted")
	ErrNoSlot     = errors.New("no free slot")
	ErrNotReady   = errors.New("sandbox is not running")
	ErrFailed     = errors.New("sandbox did not start")
	ErrRefused    = errors.New("nothing listens on that port in the sandbox")
)

const (
	minMemMiB    = 64
	minVolumeMiB = 16
	maxVolumeMiB = 1 << 20
)

// validName: 1 to 63 lowercase letters and digits, with '-', '.' or '_' after the first.
func validName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '.' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

// ValidID reports whether id is safe as a file name and a URL segment.
func ValidID(id ID) bool { return validName(string(id)) }

func (s Spec) validate(lim Limits) error {
	switch {
	case !validName(s.Image):
		return fmt.Errorf("%w: image name", ErrInvalid)
	case s.VCPUs < 1 || s.VCPUs > lim.MaxVCPUs:
		return fmt.Errorf("%w: vcpus must be 1..%d", ErrInvalid, lim.MaxVCPUs)
	case s.MemMiB < minMemMiB || s.MemMiB > lim.MaxMemMiB || s.MemMiB > lim.MemMiB:
		return fmt.Errorf("%w: memMiB must be %d..%d", ErrInvalid, minMemMiB, min(lim.MaxMemMiB, lim.MemMiB))
	case s.Lifetime != Persistent && s.Lifetime != Disposable:
		return fmt.Errorf("%w: lifetime", ErrInvalid)
	case s.TTLSeconds < 0 || (s.TTLSeconds > 0 && s.Lifetime != Disposable):
		return fmt.Errorf("%w: ttlSeconds is for disposable sandboxes", ErrInvalid)
	case s.Volume == "" && s.VolumeMiB != 0:
		return fmt.Errorf("%w: volumeMiB without a volume", ErrInvalid)
	case s.Volume != "" && (!validName(s.Volume) || s.VolumeMiB < minVolumeMiB || s.VolumeMiB > maxVolumeMiB):
		return fmt.Errorf("%w: a volume needs a name and volumeMiB of %d..%d", ErrInvalid, minVolumeMiB, maxVolumeMiB)
	}
	if normal, err := NormalizeServices(strings.Split(s.Services, ",")); err != nil || normal != s.Services {
		return fmt.Errorf("%w: services is not a normalized list of names", ErrInvalid)
	}
	for _, name := range strings.Split(s.Services, ",") {
		if name != "" && !listed(lim.Services, name) {
			return fmt.Errorf("%w: this host offers no service %q", ErrInvalid, name)
		}
	}
	if normal, err := NormalizeShares(strings.Split(s.Shares, ",")); err != nil || normal != s.Shares {
		return fmt.Errorf("%w: shares is not a normalized list of NAME:ro or NAME:rw", ErrInvalid)
	}
	for name := range SharesGranted(s.Shares) {
		if !listed(lim.Shares, name) {
			return fmt.Errorf("%w: this host offers no share %q", ErrInvalid, name)
		}
	}
	if len(s.Workload) > MaxWorkloadBytes {
		return fmt.Errorf("%w: workload is larger than %d bytes", ErrInvalid, MaxWorkloadBytes)
	}
	if len(s.Env) > MaxEnvBytes {
		return fmt.Errorf("%w: env is larger than %d bytes", ErrInvalid, MaxEnvBytes)
	}
	if normal, err := NormalizeEgress(strings.Split(s.Egress, ",")); err != nil || normal != s.Egress {
		return fmt.Errorf("%w: egress is not a normalized host list", ErrInvalid)
	}
	return nil
}

func clone(s State) State {
	n := make(State, len(s)+1)
	for id, r := range s {
		n[id] = r
	}
	return n
}

func sortedIDs(s State) []ID {
	ids := make([]ID, 0, len(s))
	for id := range s {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func freeSlot(s State, slots int) int {
	used := make(map[int]bool, len(s))
	for _, r := range s {
		used[r.Slot] = true
	}
	for i := 0; i < slots; i++ {
		if !used[i] {
			return i
		}
	}
	return -1
}

// Create registers a sandbox, stopped. Repeating it with the same spec changes nothing.
func Create(s State, lim Limits, id ID, spec Spec, now int64) (State, error) {
	if !ValidID(id) {
		return s, fmt.Errorf("%w: id", ErrInvalid)
	}
	if err := spec.validate(lim); err != nil {
		return s, err
	}
	if r, ok := s[id]; ok {
		switch {
		case r.Desired == Gone:
			return s, ErrBusy
		case r.Spec != spec:
			return s, ErrConflict
		}
		return s, nil
	}
	slot := freeSlot(s, lim.Slots)
	if slot < 0 {
		return s, ErrNoSlot
	}
	n := clone(s)
	n[id] = Record{Spec: spec, Slot: slot, Desired: Stopped, CreatedAt: now}
	return n, nil
}

// Start asks for a sandbox to run. It is refused when the sandboxes already wanted running,
// plus this one, exceed the memory budget.
func Start(s State, lim Limits, id ID) (State, error) {
	r, ok := s[id]
	switch {
	case !ok:
		return s, ErrNotFound
	case r.Desired == Gone:
		return s, ErrBusy
	case r.Desired == Running:
		return s, nil
	}
	// A sleeping sandbox holds its volume too: its saved memory has the volume mounted.
	if holder, held := VolumeHolder(s, r.Spec.Volume); held && holder != id {
		return s, ErrVolumeBusy
	}
	wanted := r.Spec.MemMiB
	for _, o := range s {
		if o.Desired == Running {
			wanted += o.Spec.MemMiB
		}
	}
	if wanted > lim.MemMiB {
		return s, ErrCapacity
	}
	n := clone(s)
	r.Desired = Running
	r.Run++
	n[id] = r
	return n, nil
}

// VolumeHolder names the sandbox that has a volume: the one wanted running on it or asleep
// with it, whose VM or saved memory has it mounted. Start lets at most one sandbox be that.
func VolumeHolder(s State, volume string) (ID, bool) {
	for _, id := range sortedIDs(s) {
		if r := s[id]; volume != "" && r.Spec.Volume == volume && (r.Desired == Running || r.Desired == Asleep) {
			return id, true
		}
	}
	return "", false
}

// VolumeUser names a sandbox that has the volume's content in use: its VM is alive on it, even
// after it was told to stop, or memory saved of it is still there and a start could wake it.
// While there is one, the content may not be replaced or removed.
func VolumeUser(s State, w World, volume string) (ID, bool) {
	if volume == "" {
		return "", false
	}
	for _, id := range sortedIDs(s) { // a live VM first: it is the one to pause for a copy
		if s[id].Spec.Volume == volume && w[id].Alive {
			return id, true
		}
	}
	for _, id := range sortedIDs(s) {
		if r := s[id]; r.Spec.Volume == volume && r.Desired != Gone && w[id].SnapRun != 0 {
			return id, true
		}
	}
	return "", false
}

// Sleep suspends a running persistent sandbox: its memory is saved and its VM ended, and the
// next Start resumes it where it was. Where the host cannot save memory, for a disposable
// sandbox, and for one with shares (saved memory would hold their connections to the host,
// which do not survive it), Sleep is Stop.
func Sleep(s State, lim Limits, id ID) (State, error) {
	r, ok := s[id]
	if !ok {
		return s, ErrNotFound
	}
	if !lim.Suspend || r.Spec.Lifetime == Disposable || r.Spec.Shares != "" {
		return Stop(s, id)
	}
	if r.Desired != Running {
		return s, nil // already asleep, stopped or going away
	}
	n := clone(s)
	r.Desired = Asleep
	n[id] = r
	return n, nil
}

// Stop halts a persistent sandbox and destroys a disposable one.
func Stop(s State, id ID) (State, error) {
	r, ok := s[id]
	if !ok {
		return s, ErrNotFound
	}
	want := Stopped
	if r.Spec.Lifetime == Disposable {
		want = Gone
	}
	if r.Desired == Gone || r.Desired == want {
		return s, nil
	}
	n := clone(s)
	r.Desired = want
	n[id] = r
	return n, nil
}

// Destroy asks for a sandbox and its disk to be removed. An unknown ID is already destroyed.
func Destroy(s State, id ID) State {
	r, ok := s[id]
	if !ok || r.Desired == Gone {
		return s
	}
	n := clone(s)
	r.Desired = Gone
	n[id] = r
	return n
}

// Expire destroys disposable sandboxes whose time is up.
func Expire(s State, now int64) State {
	n := s
	for _, id := range sortedIDs(s) {
		r := s[id]
		if r.Spec.Lifetime == Disposable && r.Spec.TTLSeconds > 0 && r.Desired != Gone && now-r.CreatedAt >= r.Spec.TTLSeconds {
			n = Destroy(n, id)
		}
	}
	return n
}

// Seen is what the host reports about one sandbox. Run is the run the live VM was started for.
// SnapRun is the run of the VM whose memory is saved beside the disk, or zero when none is.
// Supervised says the sandbox's supervisor is up and may answer on its socket.
type Seen struct {
	Disk       bool
	Alive      bool
	Run        int
	SnapRun    int
	Supervised bool
}

// World is one observation of every sandbox in the State.
type World map[ID]Seen

type Kind uint8

const (
	Halt Kind = iota
	RemoveDisk
	MakeDisk
	Boot
	// Suspend saves the live VM's memory, labelled with its run, and ends the VM.
	Suspend
	// Resume starts a VM from the saved memory and uses the saved memory up.
	Resume
	DropSnapshot
	// Supervise gives a running VM that lost its supervisor a new one. Boot and Resume start
	// the supervisor of the VM they launch.
	Supervise
	// Unsupervise ends the supervisor of a VM that is gone, and returns once it answers no more.
	Unsupervise
)

func (k Kind) String() string {
	return [...]string{"halt", "remove-disk", "make-disk", "boot", "suspend", "resume", "drop-snapshot", "supervise", "unsupervise"}[k]
}

type Action struct {
	Kind Kind
	ID   ID
	Run  int
}

// Step is the reconciler. Given what is wanted and what was seen, it returns the next state
// and the actions to attempt, in order: halts, suspends and the ends of supervisors, removals,
// disk creations, supervisors given back, boots and resumes. The caller must store the
// returned state before attempting any action; that is what makes a boot happen at most once
// per Start even across a crash.
//
// Saved memory is only ever resumed onto the disk it was saved with. Each snapshot carries the
// run of the VM it came from, and exactly one is valid at a time: that of the current run
// while the sandbox is asleep, or of the previous run while a Start has not launched yet.
// Launching is journaled before the resume is attempted, so from then on that snapshot is
// invalid, and every invalid snapshot is dropped. No snapshot is therefore resumed twice, or
// after another VM has written the disk.
//
// A supervisor lives no longer than its VM: once the VM is seen gone, its supervisor is ended
// before anything else, and no VM is launched, and no disk removed, until it is. A stop or a
// sleep that reached a fixed point has therefore left nothing that answers for the sandbox.
//
// Step is deterministic, and a fixed point (same state, no actions) is reached in a bounded
// number of rounds once actions succeed.
func Step(s State, lim Limits, w World) (State, []Action) {
	n := clone(s)
	ids := sortedIDs(s)
	live := 0
	for _, id := range ids {
		if w[id].Alive {
			live += s[id].Spec.MemMiB
		}
	}
	// inUse reports whether another sandbox has the volume: in a live VM, or in saved memory
	// that a VM writing the volume would make stale.
	inUse := func(volume string, but ID) bool {
		for _, id := range ids {
			if volume != "" && id != but && s[id].Spec.Volume == volume && (w[id].Alive || w[id].SnapRun != 0) {
				return true
			}
		}
		return false
	}
	var first, removes, makes, starts []Action
	type start struct {
		id   ID
		kind Kind
	}
	var waiting []start
	for _, id := range ids {
		r, o := n[id], w[id]
		current := o.Alive && o.Run == r.Run
		switch {
		case r.Desired == Running && !current && r.Launched == r.Run:
			// The run that was authorised is over: the VM exited, was killed, or never came up.
			// Nothing restarts on its own.
			if r.Spec.Lifetime == Disposable {
				r.Desired = Gone
			} else {
				r.Desired = Stopped
			}
		case r.Desired == Asleep && !current && o.SnapRun != r.Run:
			// The VM is gone and its memory was not saved: what is left is a stopped sandbox.
			r.Desired = Stopped
		}
		// Asleep here, a snapshot is this run's: the case above took the others, and a live VM
		// never coexists with a snapshot of another run (a stale one blocks every start).
		valid := o.SnapRun != 0 && (r.Desired == Asleep ||
			(r.Desired == Running && r.Launched != r.Run && o.SnapRun == r.Run-1))
		stale := o.SnapRun != 0 && !valid
		if o.Supervised && !o.Alive {
			first = append(first, Action{Unsupervise, id, 0})
		}
		switch r.Desired {
		case Gone:
			switch {
			case o.Alive:
				first = append(first, Action{Halt, id, o.Run})
			case o.Supervised: // its mark is on the disk: removed first, the supervisor would be lost
			case o.Disk: // removing the disk removes memory saved beside it
				removes = append(removes, Action{RemoveDisk, id, 0})
			default:
				delete(n, id)
				continue
			}
		case Stopped:
			switch {
			case o.Alive:
				first = append(first, Action{Halt, id, o.Run})
			case stale:
				removes = append(removes, Action{DropSnapshot, id, 0})
			case !o.Disk:
				makes = append(makes, Action{MakeDisk, id, 0})
			}
		case Asleep:
			switch {
			case stale:
				removes = append(removes, Action{DropSnapshot, id, 0})
			case current && !valid:
				first = append(first, Action{Suspend, id, o.Run})
			case o.Alive: // its memory is saved; the VM itself is still to end
				first = append(first, Action{Halt, id, o.Run})
			}
		case Running:
			switch {
			case stale:
				removes = append(removes, Action{DropSnapshot, id, 0})
			case current && !o.Supervised:
				starts = append(starts, Action{Supervise, id, o.Run})
			case current:
			case o.Alive:
				first = append(first, Action{Halt, id, o.Run})
			case !o.Disk:
				makes = append(makes, Action{MakeDisk, id, 0})
			case valid:
				waiting = append(waiting, start{id, Resume})
			default:
				waiting = append(waiting, start{id, Boot})
			}
		}
		n[id] = r
	}
	for _, next := range waiting {
		r := n[next.id]
		if live+r.Spec.MemMiB > lim.MemMiB {
			continue // a VM still being halted holds the memory; the next round retries
		}
		if inUse(r.Spec.Volume, next.id) {
			continue // the VM that had the volume is still being halted, or its memory dropped
		}
		if w[next.id].Supervised {
			continue // the last VM's supervisor is still being ended
		}
		live += r.Spec.MemMiB
		r.Launched = r.Run
		n[next.id] = r
		starts = append(starts, Action{next.kind, next.id, r.Run})
	}
	acts := append(append(append(first, removes...), makes...), starts...)
	return n, acts
}

// Phase is the one-word status shown to callers.
func Phase(r Record, o Seen) string {
	switch {
	case r.Desired == Gone:
		return "destroying"
	case r.Desired == Running && o.Alive && o.Run == r.Run:
		return "running"
	case r.Desired == Running:
		return "starting"
	case r.Desired == Asleep && (o.Alive || o.Supervised):
		return "suspending"
	case r.Desired == Asleep:
		return "asleep"
	case o.Alive || o.Supervised:
		return "stopping"
	}
	return "stopped"
}

// Equal reports whether two states hold the same records.
func Equal(a, b State) bool {
	if len(a) != len(b) {
		return false
	}
	for id, r := range a {
		if o, ok := b[id]; !ok || o != r {
			return false
		}
	}
	return true
}
