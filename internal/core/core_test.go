package core

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

var lim = Limits{MemMiB: 512, Slots: 2, MaxVCPUs: 2, MaxMemMiB: 512}

func must(t *testing.T) func(State, error) State {
	return func(s State, err error) State {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func TestCreate(t *testing.T) {
	p := Spec{Image: "base", VCPUs: 1, MemMiB: 256}
	s := must(t)(Create(State{}, lim, "a", p, 10))
	if again := must(t)(Create(s, lim, "a", p, 99)); !Equal(again, s) {
		t.Fatal("repeating Create changed the state")
	}
	other := p
	other.MemMiB = 128
	if _, err := Create(s, lim, "a", other, 10); !errors.Is(err, ErrConflict) {
		t.Fatalf("different spec: %v", err)
	}
	s = must(t)(Create(s, lim, "b", p, 10))
	if s["a"].Slot == s["b"].Slot {
		t.Fatal("two sandboxes share a slot")
	}
	if _, err := Create(s, lim, "c", p, 10); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("third sandbox on two slots: %v", err)
	}
	if _, err := Create(Destroy(s, "a"), lim, "a", p, 10); !errors.Is(err, ErrBusy) {
		t.Fatalf("create during destruction: %v", err)
	}
	for _, bad := range []struct {
		id   ID
		spec Spec
	}{
		{"", p}, {"../x", p}, {"A", p}, {"-a", p},
		{"x", Spec{Image: "base", VCPUs: 0, MemMiB: 256}},
		{"x", Spec{Image: "base", VCPUs: 1, MemMiB: 32}},
		{"x", Spec{Image: "base", VCPUs: 1, MemMiB: 1024}},
		{"x", Spec{Image: "../etc", VCPUs: 1, MemMiB: 256}},
		{"x", Spec{Image: "base", VCPUs: 1, MemMiB: 256, TTLSeconds: 5}},
		{"x", Spec{Image: "base", VCPUs: 1, MemMiB: 256, Env: strings.Repeat("x", MaxEnvBytes+1)}},
		{"x", Spec{Image: "base", VCPUs: 1, MemMiB: 256, Workload: strings.Repeat("x", MaxWorkloadBytes+1)}},
	} {
		if _, err := Create(State{}, lim, bad.id, bad.spec, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("Create(%q, %+v) = %v, want invalid", bad.id, bad.spec, err)
		}
	}
}

func TestStartRespectsBudget(t *testing.T) {
	p := Spec{Image: "base", VCPUs: 1, MemMiB: 300}
	s := must(t)(Create(State{}, lim, "a", p, 0))
	s = must(t)(Create(s, lim, "b", p, 0))
	s = must(t)(Start(s, lim, "a"))
	if _, err := Start(s, lim, "b"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("second start over budget: %v", err)
	}
	s = must(t)(Stop(s, "a"))
	must(t)(Start(s, lim, "b"))
}

func TestDisposableRunsOnce(t *testing.T) {
	d := Spec{Image: "base", VCPUs: 1, MemMiB: 128, Lifetime: Disposable, TTLSeconds: 30}
	s := must(t)(Create(State{}, lim, "d", d, 100))
	s = must(t)(Start(s, lim, "d"))
	s, acts := Step(s, lim, World{"d": {Disk: true}})
	if len(acts) != 1 || acts[0].Kind != Boot {
		t.Fatalf("plan %v", acts)
	}
	// The VM is not there on the next look: the one authorised boot is spent.
	s, acts = Step(s, lim, World{"d": {Disk: true}})
	if s["d"].Desired != Gone || len(acts) != 1 || acts[0].Kind != RemoveDisk {
		t.Fatalf("after exit: %+v %v", s["d"], acts)
	}
	// No guard in Start says "a disposable runs once": one that has run is always on its way
	// out (invariant I6), so Start already answers that it is being destroyed.
	if _, err := Start(s, lim, "d"); !errors.Is(err, ErrBusy) {
		t.Fatalf("start of a spent disposable: %v", err)
	}
	s, _ = Step(s, lim, World{})
	if len(s) != 0 {
		t.Fatalf("record survives: %+v", s)
	}
	fresh := must(t)(Create(State{}, lim, "d", d, 100))
	if got := Expire(fresh, 129); got["d"].Desired != Stopped {
		t.Fatal("expired early")
	}
	if got := Expire(fresh, 130); got["d"].Desired != Gone {
		t.Fatal("did not expire")
	}
}

func TestPersistentDoesNotRestartOnItsOwn(t *testing.T) {
	p := Spec{Image: "base", VCPUs: 1, MemMiB: 128}
	s := must(t)(Create(State{}, lim, "p", p, 0))
	s = must(t)(Start(s, lim, "p"))
	s, _ = Step(s, lim, World{"p": {Disk: true}})
	s, acts := Step(s, lim, World{"p": {Disk: true}}) // died
	if s["p"].Desired != Stopped || len(acts) != 0 {
		t.Fatalf("after death: %+v %v", s["p"], acts)
	}
	s = must(t)(Start(s, lim, "p"))
	if _, acts = Step(s, lim, World{"p": {Disk: true}}); len(acts) != 1 || acts[0].Run != 2 {
		t.Fatalf("second start: %v", acts)
	}
}

func TestSpecBoundsAreInclusive(t *testing.T) {
	full := Spec{Image: "base", VCPUs: 1, MemMiB: 256, Env: strings.Repeat("x", MaxEnvBytes), Workload: strings.Repeat("x", MaxWorkloadBytes)}
	if _, err := Create(State{}, lim, "x", full, 0); err != nil {
		t.Fatalf("an env and a workload of exactly the most allowed: %v", err)
	}
}

func TestTerminalRequest(t *testing.T) {
	r, err := TerminalRequest{Argv: []string{"sh"}}.Normalize()
	if err != nil || r.Term != "xterm-256color" || r.Rows != 24 || r.Cols != 80 {
		t.Fatalf("%+v %v", r, err)
	}
	if r, _ := (TerminalRequest{Argv: []string{"sh"}, Term: "vt100", Rows: 50, Cols: 200}).Normalize(); r.Term != "vt100" || r.Rows != 50 || r.Cols != 200 {
		t.Fatalf("what was asked for is kept: %+v", r)
	}
	for _, bad := range []TerminalRequest{{}, {Argv: []string{""}}} {
		if _, err := bad.Normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestExecRequest(t *testing.T) {
	r, err := ExecRequest{Argv: []string{"true"}}.Normalize()
	if err != nil || r.TimeoutSeconds != DefaultExecSeconds {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = ExecRequest{Argv: []string{"true"}, Root: true}.Normalize()
	if err != nil || !r.Root {
		t.Fatalf("root is kept: %+v %v", r, err)
	}
	for _, bad := range []ExecRequest{{}, {Argv: []string{""}}, {Argv: []string{"x"}, TimeoutSeconds: 601}, {Argv: []string{"x"}, Cwd: "rel"}} {
		if _, err := bad.Normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestSleep(t *testing.T) {
	lim := Limits{MemMiB: 256, Slots: 4, MaxVCPUs: 2, MaxMemMiB: 256, Suspend: true}
	spec := Spec{Image: "base", VCPUs: 1, MemMiB: 256}
	s := must(t)(Start(must(t)(Create(State{}, lim, "a", spec, 0)), lim, "a"))
	s, _ = Step(s, lim, World{"a": {Disk: true}})
	up := World{"a": {Disk: true, Alive: true, Run: 1}}
	s = must(t)(Sleep(s, lim, "a"))
	if _, acts := Step(s, lim, up); fmt.Sprint(acts) != "[{suspend a 1}]" {
		t.Fatalf("a sleeping sandbox with a live VM: %v", acts)
	}
	asleep := World{"a": {Disk: true, SnapRun: 1}}
	if next, acts := Step(s, lim, asleep); len(acts) != 0 || next["a"].Desired != Asleep {
		t.Fatalf("asleep is not a fixed point: %v %+v", acts, next["a"])
	}
	// Asleep, it holds none of the budget: another sandbox of the full size can start.
	s = must(t)(Create(s, lim, "b", spec, 0))
	if _, err := Start(s, lim, "b"); err != nil {
		t.Fatalf("start beside a sleeping sandbox: %v", err)
	}
	// Waking resumes the saved memory, once.
	s = must(t)(Start(s, lim, "a"))
	next, acts := Step(s, lim, World{"a": {Disk: true, SnapRun: 1}, "b": {Disk: true}})
	if fmt.Sprint(acts) != "[{resume a 2}]" {
		t.Fatalf("waking: %v", acts)
	}
	if _, acts = Step(next, lim, World{"a": {Disk: true, SnapRun: 1}, "b": {Disk: true}}); fmt.Sprint(acts) != "[{drop-snapshot a 0}]" {
		t.Fatalf("after a resume that produced no VM, the memory must go: %v", acts)
	}
	// Where the host cannot save memory, sleeping is stopping.
	plain := lim
	plain.Suspend = false
	p := must(t)(Start(must(t)(Create(State{}, plain, "a", spec, 0)), plain, "a"))
	if must(t)(Sleep(p, plain, "a"))["a"].Desired != Stopped {
		t.Fatal("sleep without suspend support did not stop")
	}
}

func TestVolume(t *testing.T) {
	lim := Limits{MemMiB: 512, Slots: 4, MaxVCPUs: 1, MaxMemMiB: 256, Suspend: true}
	spec := Spec{Image: "base", VCPUs: 1, MemMiB: 128, Volume: "notes", VolumeMiB: 64}
	s := State{}
	var err error
	for _, id := range []ID{"a", "b"} {
		if s, err = Create(s, lim, id, spec, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []Spec{{Image: "base", VCPUs: 1, MemMiB: 128, VolumeMiB: 64}, {Image: "base", VCPUs: 1, MemMiB: 128, Volume: "notes"}, {Image: "base", VCPUs: 1, MemMiB: 128, Volume: "../x", VolumeMiB: 64}} {
		if _, err := Create(s, lim, "c", bad, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if s, err = Start(s, lim, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(s, lim, "b"); !errors.Is(err, ErrVolumeBusy) {
		t.Fatalf("a second sandbox on a volume in use: %v", err)
	}
	// Asleep, a sandbox still has its volume: its saved memory has it mounted.
	if s, err = Sleep(s, lim, "a"); err != nil || s["a"].Desired != Asleep {
		t.Fatal(err)
	}
	if _, err := Start(s, lim, "b"); !errors.Is(err, ErrVolumeBusy) {
		t.Fatalf("a second sandbox on the volume of a sleeping one: %v", err)
	}
	if holder, held := VolumeHolder(s, "notes"); !held || holder != "a" {
		t.Fatalf("the sleeping sandbox holds its volume: %q %v", holder, held)
	}
	if s, err = Stop(s, "a"); err != nil {
		t.Fatal(err)
	}
	if _, held := VolumeHolder(s, "notes"); held {
		t.Fatal("a stopped sandbox holds no volume")
	}
	if _, held := VolumeHolder(must(t)(Start(must(t)(Create(State{}, lim, "plain", Spec{Image: "base", VCPUs: 1, MemMiB: 128}, 0)), lim, "plain")), ""); held {
		t.Fatal("a sandbox without a volume holds one")
	}
	if _, err := Start(s, lim, "b"); err != nil {
		t.Fatalf("after the first stopped: %v", err)
	}
}

// A spec grants only the shares the host offers, each once, normalized.
func TestShares(t *testing.T) {
	lim := lim
	lim.Shares = "slop,tools"
	spec := Spec{Image: "base", VCPUs: 1, MemMiB: 256, Shares: "slop:rw,tools:ro"}
	if _, err := Create(State{}, lim, "a", spec, 0); err != nil {
		t.Fatalf("offered shares: %v", err)
	}
	for _, shares := range []string{"vault:ro", "slop:rw,vault:ro", "slop", "slop:rx", "slop:rw,slop:ro", "tools:ro,slop:rw", "slop:rw,", ",slop:rw", " slop:rw", "Slop:rw"} {
		bad := spec
		bad.Shares = shares
		if _, err := Create(State{}, lim, "a", bad, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("shares %q: %v, want invalid", shares, err)
		}
	}
	if _, err := Create(State{}, Limits{MemMiB: 512, Slots: 2, MaxVCPUs: 2, MaxMemMiB: 512}, "a", spec, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("shares on a host that offers none: %v", err)
	}
	// A sandbox with shares cannot sleep: its saved memory would hold connections to the host.
	lim.Suspend = true
	s := must(t)(Start(must(t)(Create(State{}, lim, "a", spec, 0)), lim, "a"))
	if s = must(t)(Sleep(s, lim, "a")); s["a"].Desired != Stopped {
		t.Fatalf("sleep of a sandbox with shares: %v", s["a"].Desired)
	}
}
