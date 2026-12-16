package core

import (
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// The model checker explores every state the real core can reach in a small universe:
// two IDs, three specs, a memory budget of two units and two slots. The environment is
// adversarial: any action may fail, any VM may die at any moment, and commands arrive in
// any order. A command that dies midway is the case "every remaining action fails". A failed action
// may also fail badly: a suspend may kill the VM without saving it, or save it and leave it
// alive; a resume may use the saved memory up and still not produce a VM; a boot or a resume may
// leave a supervisor up without its VM. A supervisor may die at any moment, and outlives a VM
// that dies until something ends it.
//
// Run numbers grow without bound, so states are compared modulo the only facts the core
// reads about them: Run == 0, Launched == Run, and whether the live VM belongs to Run.
// TestRunNumbersOnlyMatterByEquality checks that this quotient is sound.

const unit = 128

var (
	mLimits = Limits{MemMiB: 2 * unit, Slots: 2, MaxVCPUs: 2, MaxMemMiB: 2 * unit, Suspend: true, Shares: "s"}
	mIDs    = []ID{"a", "b"}
	mSpecs  = []Spec{
		// Two sandboxes of the first or the last spec fit the budget together and share a
		// volume: the volume is then all that keeps them apart.
		// It is read-only too: no decision may depend on that.
		{Image: "base", ReadOnly: true, VCPUs: 1, MemMiB: unit, Lifetime: Persistent, Volume: "v", VolumeMiB: 16},
		// Persistent, but with a share: it must never sleep, its memory would hold the
		// share's connection.
		{Image: "base", VCPUs: 1, MemMiB: 2 * unit, Lifetime: Persistent, Shares: "s:rw"},
		{Image: "base", VCPUs: 1, MemMiB: unit, Lifetime: Disposable, TTLSeconds: 1, Volume: "v", VolumeMiB: 16},
	}
)

type node struct {
	s     State
	w     World
	ghost map[ID]ghost
	trace string
}

// ghost is history the core does not keep, used only to state properties.
type ghost struct {
	run, count int  // starts authorised for the latest run that had any
	fresh      bool // no VM was authorised to start since the saved memory was taken
}

func (n node) key() string {
	var b strings.Builder
	for _, id := range mIDs {
		r, ok := n.s[id]
		o := n.w[id]
		if !ok {
			fmt.Fprintf(&b, "%s:-/%v%v%v%v|", id, o.Disk, o.Alive, o.SnapRun != 0, o.Supervised)
			continue
		}
		fmt.Fprintf(&b, "%s:%d%d%v/%d/%d/%v/%v/%v%v%v%v/%v%v%v%v/%d|", id, r.Spec.MemMiB, r.Spec.Lifetime, r.Spec.TTLSeconds > 0, r.Slot, r.Desired,
			r.Run == 0, r.Launched == r.Run, o.Disk, o.Alive, o.Alive && o.Run == r.Run, o.Supervised,
			o.SnapRun != 0, o.SnapRun == r.Run, o.SnapRun == r.Run-1, o.SnapRun != 0 && n.ghost[id].fresh, n.startsThisRun(id))
	}
	return b.String()
}

func copyWorld(w World) World {
	n := World{}
	for id, o := range w {
		n[id] = o
	}
	return n
}

func (n node) startsThisRun(id ID) int {
	if g := n.ghost[id]; g.run == n.s[id].Run {
		return g.count
	}
	return 0
}

func copyGhost(m map[ID]ghost) map[ID]ghost {
	n := map[ID]ghost{}
	for id, g := range m {
		n[id] = g
	}
	return n
}

// resumed counts resumes that worked, to show the model reaches them.
var resumed int

// Outcomes of one attempted action.
const (
	fails = iota // nothing happened
	works
	failsBadly // suspend: the VM died unsaved; resume: the saved memory was used up for nothing
	halfWorks  // suspend: the memory was saved and the VM is still alive
	strands    // boot, resume: the VM is not up and its supervisor is (a resume's memory is used up)
)

func outcomesOf(k Kind) []int {
	switch k {
	case Suspend:
		return []int{fails, works, failsBadly, halfWorks}
	case Resume:
		return []int{fails, works, failsBadly, strands}
	case Boot:
		return []int{fails, works, strands}
	}
	return []int{fails, works}
}

// round applies one Step and executes its actions; outcome says how action i ends.
func round(t *testing.T, n node, outcome func(i int) int) (node, int) {
	s, acts := Step(n.s, mLimits, n.w)
	w, gh := copyWorld(n.w), copyGhost(n.ghost)
	for id := range n.s {
		if _, kept := s[id]; !kept {
			if o := n.w[id]; o.Alive || o.Disk || o.SnapRun != 0 || o.Supervised {
				t.Fatalf("forgot %s while its VM, disk, saved memory or supervisor still exists\n%s", id, n.trace)
			}
			delete(w, id)
			delete(gh, id)
		}
	}
	for i, a := range acts {
		o, g := w[a.ID], gh[a.ID]
		r := n.s[a.ID]
		switch {
		case (a.Kind == Boot || a.Kind == Resume) && o.Supervised:
			t.Fatalf("I15 %s launches a VM while the last VM's supervisor is still up: the new VM would be answered for by the old\n%s", a.ID, n.trace)
		case a.Kind == Supervise && (r.Desired != Running || !o.Alive || o.Run != r.Run):
			t.Fatalf("I16 %s is given a supervisor while it is not a running sandbox's VM: something happened on its own\n%s", a.ID, n.trace)
		case a.Kind == Unsupervise && o.Alive:
			t.Fatalf("I17 %s has its supervisor ended while its VM lives\n%s", a.ID, n.trace)
		case a.Kind == RemoveDisk && o.Supervised:
			t.Fatalf("I18 %s has its disk, and with it its supervisor's mark, removed while the supervisor is up\n%s", a.ID, n.trace)
		}
		if a.Kind == Boot || a.Kind == Resume { // counted when authorised, whether or not it succeeds
			if a.Kind == Resume && (o.SnapRun == 0 || !g.fresh) {
				t.Fatalf("I11 %s resumes memory that is missing, or saved before another VM used its disk\n%s", a.ID, n.trace)
			}
			if g.run != a.Run {
				g.run, g.count = a.Run, 0
			}
			g.count++
			g.fresh = false                          // a VM may now write the disk
			if v := n.s[a.ID].Spec.Volume; v != "" { // and the volume, under any memory saved with it
				for other, r := range n.s {
					if og := gh[other]; other != a.ID && r.Spec.Volume == v && og.fresh {
						og.fresh = false
						gh[other] = og
					}
				}
			}
		}
		switch result := outcome(i); {
		case result == fails:
		case a.Kind == Halt:
			o.Alive = false
		case a.Kind == RemoveDisk:
			o.Disk, o.SnapRun = false, 0
		case a.Kind == DropSnapshot:
			o.SnapRun = 0
		case a.Kind == MakeDisk:
			o.Disk = true
		case a.Kind == Boot && result == strands:
			o.Supervised = true
		case a.Kind == Boot:
			o.Alive, o.Run, o.Supervised = true, a.Run, true
		case a.Kind == Supervise:
			o.Supervised = true
		case a.Kind == Unsupervise:
			o.Supervised = false
		case a.Kind == Suspend && result == failsBadly:
			o.Alive = false
		case a.Kind == Suspend:
			o.SnapRun, g.fresh = a.Run, true
			o.Alive = result == halfWorks
		case a.Kind == Resume && result == failsBadly:
			o.SnapRun = 0
		case a.Kind == Resume && result == strands:
			o.SnapRun, o.Supervised = 0, true
		case a.Kind == Resume:
			o.Alive, o.Run, o.SnapRun, o.Supervised = true, a.Run, 0, true
			resumed++
		}
		w[a.ID], gh[a.ID] = o, g
	}
	return node{s: s, w: w, ghost: gh}, len(acts)
}

func checkInvariants(t *testing.T, n node) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Fatalf(format+"\ntrace: %s\nstate: %+v\nworld: %+v", append(args, n.trace, n.s, n.w)...)
	}
	live, wanted := 0, 0
	slots := map[int]ID{}
	holders := map[string]ID{}
	for _, id := range sortedIDs(n.s) {
		r := n.s[id]
		if v := r.Spec.Volume; v != "" && (n.w[id].Alive || (r.Desired == Asleep && n.w[id].SnapRun == r.Run)) {
			if other, held := holders[v]; held {
				fail("I13 volume %s is held by %s and %s, each a live VM or saved memory", v, other, id)
			}
			holders[v] = id
		}
	}
	for id, r := range n.s {
		if n.w[id].Alive {
			live += r.Spec.MemMiB
		}
		if r.Desired == Running {
			wanted += r.Spec.MemMiB
		}
		if other, taken := slots[r.Slot]; taken {
			fail("I2 slot %d held by %s and %s", r.Slot, other, id)
		}
		if r.Slot < 0 || r.Slot >= mLimits.Slots {
			fail("I2 slot %d out of range", r.Slot)
		}
		slots[r.Slot] = id
		if c := n.startsThisRun(id); c > 1 {
			fail("I7 %s was authorised to start %d times for one Start", id, c)
		}
		if r.Desired == Asleep && (r.Spec.Lifetime == Disposable || r.Spec.Shares != "") {
			fail("I12 %s is asleep and is not a persistent sandbox without shares", id)
		}
		if r.Spec.Lifetime == Disposable {
			if r.Run > 1 {
				fail("I3 disposable %s was started %d times", id, r.Run)
			}
			if r.Run > 0 && r.Desired == Stopped {
				fail("I6 disposable %s has run and is merely stopped", id)
			}
		}
	}
	if live > mLimits.MemMiB {
		fail("I1 live VMs hold %d MiB of a %d MiB budget", live, mLimits.MemMiB)
	}
	if wanted > mLimits.MemMiB {
		fail("I5 %d MiB wanted running of a %d MiB budget", wanted, mLimits.MemMiB)
	}
	for id, o := range n.w {
		if _, known := n.s[id]; !known && (o.Alive || o.Disk || o.SnapRun != 0 || o.Supervised) {
			fail("I4 %s has a VM, disk, saved memory or supervisor and no record", id)
		}
	}
	_, acts := Step(n.s, mLimits, n.w)
	ending := map[ID]bool{}
	for _, a := range acts {
		if a.Kind == Unsupervise {
			ending[a.ID] = true
		}
	}
	for id, o := range n.w {
		if o.Supervised && !o.Alive && !ending[id] {
			fail("I19 the supervisor of %s outlives its VM: the next round does not end it", id)
		}
	}
	for id, r := range n.s {
		if o := n.w[id]; (Phase(r, o) == "stopped" || Phase(r, o) == "asleep") && (o.Alive || o.Supervised) {
			fail("I21 %s reads as %s while its VM or its supervisor is up", id, Phase(r, o))
		}
	}
}

// checkConvergence runs the reconciler with a faithful host from n and requires a fixed point
// within a fixed number of rounds, where reality matches what is wanted.
func checkConvergence(t *testing.T, n node) {
	t.Helper()
	const bound = 4 // a destroy of a live sandbox: halt, end its supervisor, remove its disk, forget it, then nothing
	cur := n
	for i := 0; ; i++ {
		next, acts := round(t, cur, func(int) int { return works })
		if acts == 0 && Equal(next.s, cur.s) {
			break
		}
		if i == bound {
			t.Fatalf("no fixed point after %d faithful rounds\ntrace: %s", bound, n.trace)
		}
		cur = next
	}
	// With a faithful host, what was wanted and possible at n is what there is at the end: a
	// sleep of a healthy VM ends asleep, and a start that had not launched ends running.
	for id, r := range n.s {
		o, end := n.w[id], cur.s[id]
		if r.Desired == Asleep && (o.Alive && o.Run == r.Run || o.SnapRun == r.Run && !o.Alive) && end.Desired != Asleep {
			t.Fatalf("%s was going to sleep with nothing wrong, and ended %d\ntrace: %s", id, end.Desired, n.trace)
		}
		if r.Desired == Running && r.Launched != r.Run && end.Desired != Running {
			t.Fatalf("%s was to start with nothing wrong, and ended %d\ntrace: %s", id, end.Desired, n.trace)
		}
		if r.Desired == Running && r.Launched != r.Run && o.SnapRun == r.Run-1 && o.SnapRun != 0 && n.ghost[id].fresh && !o.Alive && !n.wokeFromMemory(t, id) {
			t.Fatalf("%s had its memory saved and was started cold\ntrace: %s", id, n.trace)
		}
	}
	for id, r := range cur.s {
		o := cur.w[id]
		switch r.Desired {
		case Running:
			if !o.Alive || o.Run != r.Run || o.SnapRun != 0 || !o.Supervised {
				t.Fatalf("fixed point leaves %s wanted running and not running, unsupervised, or with saved memory\ntrace: %s", id, n.trace)
			}
		case Stopped:
			if o.Alive || o.Supervised || !o.Disk || o.SnapRun != 0 {
				t.Fatalf("fixed point leaves stopped %s alive, supervised, without disk or with saved memory\ntrace: %s", id, n.trace)
			}
		case Asleep:
			if o.Alive || o.Supervised || !o.Disk || o.SnapRun != r.Run {
				t.Fatalf("fixed point leaves sleeping %s alive, supervised, or without its disk and memory\ntrace: %s", id, n.trace)
			}
		case Gone:
			t.Fatalf("fixed point still holds destroyed %s\ntrace: %s", id, n.trace)
		}
	}
}

// wokeFromMemory reports whether the first start a faithful host is asked for, for id, is a resume.
func (n node) wokeFromMemory(t *testing.T, id ID) bool {
	cur := n
	for i := 0; i < 8; i++ {
		_, acts := Step(cur.s, mLimits, cur.w)
		for _, a := range acts {
			if a.ID == id && (a.Kind == Boot || a.Kind == Resume) {
				return a.Kind == Resume
			}
		}
		cur, _ = round(t, cur, func(int) int { return works })
	}
	return false
}

func successors(t *testing.T, n node) []node {
	var out []node
	add := func(label string, m node) {
		m.trace = n.trace + " > " + label
		out = append(out, m)
	}
	same := func(s State) node { return node{s: s, w: n.w, ghost: n.ghost} }
	// The operator replaces the volume's content whenever the core says nobody uses it.
	if _, used := VolumeUser(n.s, n.w, "v"); !used {
		gh, changed := copyGhost(n.ghost), false
		for id, r := range n.s {
			if r.Spec.Volume != "v" {
				continue
			}
			if n.w[id].Alive {
				t.Fatalf("I14 volume v is replaced under the live VM of %s\ntrace: %s", id, n.trace)
			}
			if g := gh[id]; g.fresh { // memory saved of the old content must never wake on the new (I11)
				g.fresh, changed = false, true
				gh[id] = g
			}
		}
		if changed {
			add("replace v", node{s: n.s, w: n.w, ghost: gh})
		}
	}
	for _, id := range mIDs {
		for i, spec := range mSpecs {
			if s, err := Create(n.s, mLimits, id, spec, 0); err == nil && !Equal(s, n.s) {
				add(fmt.Sprintf("create %s spec%d", id, i), same(s))
			}
		}
		s, err := Start(n.s, mLimits, id)
		if err == nil && !Equal(s, n.s) {
			add("start "+string(id), same(s))
		}
		if errors.Is(err, ErrVolumeBusy) && !volumeWanted(n.s, id) {
			t.Fatalf("I10 start %s refused for a volume no other sandbox wants\ntrace: %s", id, n.trace)
		}
		if errors.Is(err, ErrCapacity) && wantedMem(n.s)+n.s[id].Spec.MemMiB <= mLimits.MemMiB {
			t.Fatalf("I9 start %s refused though it fits the budget\ntrace: %s", id, n.trace)
		}
		if s, err := Sleep(n.s, mLimits, id); err == nil && !Equal(s, n.s) {
			if again, _ := Sleep(s, mLimits, id); !Equal(again, s) {
				t.Fatalf("I20 a second sleep of %s changes what the first left\ntrace: %s", id, n.trace)
			}
			add("sleep "+string(id), same(s))
		}
		if s, err := Stop(n.s, id); err == nil && !Equal(s, n.s) {
			if again, _ := Stop(s, id); !Equal(again, s) {
				t.Fatalf("I20 a second stop of %s changes what the first left\ntrace: %s", id, n.trace)
			}
			add("stop "+string(id), same(s))
		}
		if s := Destroy(n.s, id); !Equal(s, n.s) {
			add("destroy "+string(id), same(s))
		}
		if n.w[id].Alive {
			w := copyWorld(n.w)
			o := w[id]
			o.Alive = false
			w[id] = o
			add("die "+string(id), node{s: n.s, w: w, ghost: n.ghost})
		}
		if n.w[id].Supervised {
			w := copyWorld(n.w)
			o := w[id]
			o.Supervised = false
			w[id] = o
			add("supervisor of "+string(id)+" dies", node{s: n.s, w: w, ghost: n.ghost})
		}
	}
	if s := Expire(n.s, 1); !Equal(s, n.s) {
		add("expire", same(s))
	}
	// Every combination of outcomes of the round's actions.
	_, acts := Step(n.s, mLimits, n.w)
	choice := make([]int, len(acts))
	for {
		picked := append([]int(nil), choice...)
		m, _ := round(t, n, func(i int) int { return outcomesOf(acts[i].Kind)[picked[i]] })
		add(fmt.Sprint("round ", picked), m)
		i := 0
		for ; i < len(acts); i++ {
			if choice[i]++; choice[i] < len(outcomesOf(acts[i].Kind)) {
				break
			}
			choice[i] = 0
		}
		if i == len(acts) {
			break
		}
	}
	return out
}

// volumeWanted reports whether another sandbox is wanted running or asleep on id's volume.
func volumeWanted(s State, id ID) bool {
	for other, o := range s {
		if other != id && s[id].Spec.Volume != "" && o.Spec.Volume == s[id].Spec.Volume && (o.Desired == Running || o.Desired == Asleep) {
			return true
		}
	}
	return false
}

func wantedMem(s State) int {
	total := 0
	for _, r := range s {
		if r.Desired == Running {
			total += r.Spec.MemMiB
		}
	}
	return total
}

func TestModel(t *testing.T) {
	start := node{s: State{}, w: World{}, ghost: map[ID]ghost{}, trace: "init"}
	seen := map[string]bool{start.key(): true}
	queue := []node{start}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		checkInvariants(t, n)
		checkConvergence(t, n)
		for _, m := range successors(t, n) {
			if k := m.key(); !seen[k] {
				seen[k] = true
				queue = append(queue, m)
			}
		}
	}
	t.Logf("explored %d states", len(seen))
	if resumed == 0 {
		t.Fatal("no sandbox was ever resumed from saved memory: the model does not reach it")
	}
	if len(seen) < 22000 {
		t.Fatalf("explored only %d states: the model is not exercising the core", len(seen))
	}
}

// shift adds k to every run number of sandboxes that have been started.
func shift(s State, w World, k int) (State, World) {
	ns, nw := State{}, World{}
	for id, r := range s {
		if r.Run > 0 {
			o := w[id]
			r.Launched += k
			r.Run += k
			if o.Alive {
				o.Run += k
			}
			if o.SnapRun != 0 {
				o.SnapRun += k
			}
			nw[id] = o
		} else {
			nw[id] = w[id]
		}
		ns[id] = r
	}
	return ns, nw
}

func describe(s State, acts []Action) string {
	var parts []string
	for id, r := range s {
		parts = append(parts, fmt.Sprintf("%s:%d/%v/%v", id, r.Desired, r.Run == 0, r.Launched == r.Run))
	}
	sort.Strings(parts)
	for _, a := range acts {
		parts = append(parts, fmt.Sprintf("%s(%s)", a.Kind, a.ID))
	}
	return strings.Join(parts, " ")
}

// The quotient used by TestModel is sound only if the core reads run numbers through equality
// alone. This walks random histories and checks Step gives the same decisions after every run
// number is shifted.
func TestRunNumbersOnlyMatterByEquality(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for walk := 0; walk < 400; walk++ {
		n := node{s: State{}, w: World{}, ghost: map[ID]ghost{}}
		for step := 0; step < 40; step++ {
			next := successors(t, n)
			if len(next) == 0 {
				break
			}
			n = next[rng.Intn(len(next))]
			s1, a1 := Step(n.s, mLimits, n.w)
			ss, sw := shift(n.s, n.w, 7)
			s2, a2 := Step(ss, mLimits, sw)
			if d1, d2 := describe(s1, a1), describe(s2, a2); d1 != d2 {
				t.Fatalf("shifting run numbers changed the decision:\n  %s\n  %s", d1, d2)
			}
		}
	}
}

func TestStepIsDeterministic(t *testing.T) {
	s := State{}
	var err error
	for _, id := range []ID{"c", "a", "b"} {
		if s, err = Create(s, Limits{MemMiB: 1024, Slots: 8, MaxVCPUs: 2, MaxMemMiB: 512}, id, mSpecs[0], 0); err != nil {
			t.Fatal(err)
		}
	}
	_, first := Step(s, mLimits, World{})
	for i := 0; i < 50; i++ {
		if _, again := Step(s, mLimits, World{}); fmt.Sprint(again) != fmt.Sprint(first) {
			t.Fatalf("Step order varies: %v vs %v", first, again)
		}
	}
	if fmt.Sprint(first) != "[{make-disk a 0} {make-disk b 0} {make-disk c 0}]" {
		t.Fatalf("unexpected plan %v", first)
	}
}
