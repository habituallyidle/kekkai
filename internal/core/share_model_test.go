package core

import (
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// The share table's model checker. A guest drives the table the way the host's share server
// does for each FUSE request, against a small folder. The guest is adversarial: it names any
// node, including ones it was never given, any handle, any name, and asks for any operation in
// any order. Every state reachable in that universe is explored breadth first, and each is
// checked against the invariants below. Explored apart: the table called directly with any
// path in any order (rawSuccessors), as when someone else on the host (another sandbox, a
// person) changes the folder without the table being told.
//
// The universe: paths a, ab, a/a and ab/a (ab, so that one name begins another); a table of at
// most three nodes (the root and two others) and one handle, so the limits are reached; lookups
// of a node counted up to two, so giving back some and giving back all differ; one node number
// and one handle number the table never issued. Read-only and read-write shares are explored.

var shareNames = []string{"a", "ab"}

const (
	modelMaxNodes   = 3
	modelMaxHandles = 1
	modelMaxLookups = 2
	unknownID       = 1 << 40 // never issued in the universe
)

type entry struct {
	inode int
	dir   bool
}

// world is the folder: path to entry.
type world map[string]entry

func (w world) clone() world {
	n := world{}
	for p, e := range w {
		n[p] = e
	}
	return n
}

// below is the checker's own: whether path is dir or inside it. (The table has one too; using it
// here would let a bug in it hide itself.)
func below(path, dir string) bool {
	return path == dir || (len(path) > len(dir) && path[:len(dir)] == dir && path[len(dir)] == '/')
}

func depth(path string) int { return strings.Count(path, "/") + 1 }

func parentOf(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[:i]
	}
	return "."
}

func (w world) dirExists(path string) bool {
	if path == "." {
		return true
	}
	e, ok := w[path]
	return ok && e.dir
}

func (w world) empty(path string) bool {
	for p := range w {
		if strings.HasPrefix(p, path+"/") {
			return false
		}
	}
	return true
}

// shareGhost is what the checker knows of a node beyond the table: the file it was looked up
// as. It is kept only while the guest is alone with the folder.
type shareGhost struct{ inode int }

type shareNodeState struct {
	t       *ShareTable[struct{}]
	w       world
	ghosts  map[uint64]shareGhost
	inodes  int  // the last inode number handed out
	changed bool // the guest changed the folder
	raw     bool // the table is called with any path, as if someone else changed the folder
	trace   string
}

func (s shareNodeState) clone() shareNodeState {
	t := &ShareTable[struct{}]{
		readOnly: s.t.readOnly, maxNodes: s.t.maxNodes, maxHandles: s.t.maxHandles,
		nodes: map[uint64]shareNode{}, byPath: map[string]uint64{}, handles: map[uint64]shareHandle[struct{}]{},
		nextNode: s.t.nextNode, nextHandle: s.t.nextHandle,
	}
	for k, v := range s.t.nodes {
		t.nodes[k] = v
	}
	for k, v := range s.t.byPath {
		t.byPath[k] = v
	}
	for k, v := range s.t.handles {
		t.handles[k] = v
	}
	g := map[uint64]shareGhost{}
	for k, v := range s.ghosts {
		g[k] = v
	}
	return shareNodeState{t: t, w: s.w.clone(), ghosts: g, inodes: s.inodes, changed: s.changed, raw: s.raw, trace: s.trace}
}

// key holds every fact the table's future decisions or an invariant depend on. Node, handle
// and inode numbers are replaced by their rank: the table only compares them and hands out
// ever larger ones (TestShareNumbersOnlyMatterByEquality checks that this is sound).
func (s shareNodeState) key() string {
	ids := make([]uint64, 0, len(s.t.nodes))
	for id := range s.t.nodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	inodeRank := map[int]int{}
	var inodes []int
	for _, e := range s.w {
		inodes = append(inodes, e.inode)
	}
	for _, g := range s.ghosts {
		inodes = append(inodes, g.inode)
	}
	sort.Ints(inodes)
	for _, i := range inodes {
		if _, ok := inodeRank[i]; !ok {
			inodeRank[i] = len(inodeRank)
		}
	}
	var b strings.Builder
	for _, id := range ids {
		n, g := s.t.nodes[id], s.ghosts[id]
		fmt.Fprintf(&b, "n(%q,%d,%d)", n.path, n.lookups, inodeRank[g.inode])
	}
	hs := make([]uint64, 0, len(s.t.handles))
	for h := range s.t.handles {
		hs = append(hs, h)
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
	for _, h := range hs {
		fmt.Fprintf(&b, "h(%v)", s.t.handles[h].write)
	}
	paths := make([]string, 0, len(s.w))
	for p := range s.w {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		rank := inodeRank[s.w[p].inode]
		fmt.Fprintf(&b, "w(%s,%d,%v)", p, rank, s.w[p].dir)
	}
	fmt.Fprintf(&b, "c%v", s.changed)
	return b.String()
}

// The guest's operations, each as the share server carries it out: ask the table, act on the
// folder, tell the table what happened.

func (s *shareNodeState) remember(t *testing.T, path string) {
	before := s.t.nextNode
	held, had := s.t.byPath[path]
	node, err := s.t.Remember(path)
	if err != nil {
		return
	}
	// S8 a path already held gets its node again; any other a number never issued before.
	if (had && node != held) || (!had && node != before) {
		t.Fatalf("S8 Remember(%q) gave node %d (held %d %v, next %d)\n%s", path, node, held, had, before, s.trace)
	}
	// S9 the node remembered names the path.
	if got, _ := s.t.Path(node); got != path {
		t.Fatalf("S9 Remember(%q) gave node %d, which names %q\n%s", path, node, got, s.trace)
	}
	if !had && !s.raw { // S7 is checked only while the guest is alone with the folder
		s.ghosts[node] = shareGhost{inode: s.w[path].inode}
	}
}

// forget gives back lookups. S11: a node the guest still holds lookups of is kept, with the
// rest; one whose last lookup was given back is gone; the root stays whatever is given back.
func (s *shareNodeState) forget(t *testing.T, node, lookups uint64) {
	before, had := s.t.nodes[node]
	s.t.Forget(node, lookups)
	after, kept := s.t.nodes[node]
	switch {
	case node == ShareRoot:
		if !kept || after != before {
			t.Fatalf("S11 forgetting the root changed it\n%s", s.trace)
		}
	case had && before.lookups > lookups && (!kept || after.lookups != before.lookups-lookups || after.path != before.path):
		t.Fatalf("S11 node %d held %d lookups, %d given back, and is now %+v %v\n%s", node, before.lookups, lookups, after, kept, s.trace)
	case had && before.lookups <= lookups && kept:
		t.Fatalf("S11 node %d was given back every lookup and is kept\n%s", node, s.trace)
	}
	if !kept {
		delete(s.ghosts, node)
	}
}

// release takes a handle back. S13: a released handle is gone, and holds nothing after.
func (s *shareNodeState) release(t *testing.T, handle uint64) {
	_, held := s.t.handles[handle]
	_, err := s.t.Release(handle)
	if (err == nil) != held {
		t.Fatalf("S13 releasing handle %d (held %v) gave %v\n%s", handle, held, err, s.trace)
	}
	if _, err := s.t.Handle(handle, false); !errors.Is(err, ErrStale) {
		t.Fatalf("S13 handle %d still holds a file after its release\n%s", handle, s.trace)
	}
}

func (s *shareNodeState) lookup(t *testing.T, parent uint64, name string) {
	path, err := s.t.Child(parent, name)
	if err != nil {
		return
	}
	if _, ok := s.w[path]; !ok {
		return // ENOENT
	}
	if n, ok := s.t.nodes[s.t.byPath[path]]; ok && n.lookups >= modelMaxLookups {
		return // the universe counts lookups up to two
	}
	s.remember(t, path)
}

func (s *shareNodeState) make(t *testing.T, parent uint64, name string, dir bool) {
	if s.t.Writable() != nil {
		return
	}
	path, err := s.t.Child(parent, name)
	if err != nil || !inUniverse(path) || !s.w.dirExists(parentOf(path)) {
		return
	}
	if _, ok := s.w[path]; ok {
		return // EEXIST
	}
	s.inodes++
	s.w[path] = entry{inode: s.inodes, dir: dir}
	s.changed = true
	if n, ok := s.t.nodes[s.t.byPath[path]]; ok && n.lookups >= modelMaxLookups {
		return
	}
	s.remember(t, path)
}

func (s *shareNodeState) remove(parent uint64, name string, dir bool) {
	if s.t.Writable() != nil {
		return
	}
	path, err := s.t.Child(parent, name)
	if err != nil {
		return
	}
	e, ok := s.w[path]
	if !ok || e.dir != dir || (dir && !s.w.empty(path)) {
		return // ENOENT, EISDIR, ENOTDIR, ENOTEMPTY
	}
	delete(s.w, path)
	s.changed = true
	s.t.Removed(path)
}

// renameWorld renames as the host's file system does, and reports whether it did.
func (w world) rename(from, to string) bool {
	src, ok := w[from]
	if !ok || from == to || below(to, from) || !w.dirExists(parentOf(to)) || !inUniverse(to) {
		return false
	}
	if dst, exists := w[to]; exists {
		if src.dir != dst.dir || (dst.dir && !w.empty(to)) {
			return false
		}
		delete(w, to)
	}
	moved := map[string]entry{}
	for p, e := range w {
		if below(p, from) {
			delete(w, p)
			moved[to+strings.TrimPrefix(p, from)] = e
		}
	}
	for p, e := range moved {
		if !inUniverse(p) {
			return false // the universe has no such path
		}
		w[p] = e
	}
	return true
}

func (s *shareNodeState) rename(p1 uint64, n1 string, p2 uint64, n2 string) {
	if s.t.Writable() != nil {
		return
	}
	from, err1 := s.t.Child(p1, n1)
	to, err2 := s.t.Child(p2, n2)
	if err1 != nil || err2 != nil {
		return
	}
	w := s.w.clone()
	if !w.rename(from, to) {
		return
	}
	s.w = w
	s.changed = true
	s.t.Moved(from, to)
}

func (s *shareNodeState) open(t *testing.T, node uint64, write bool) {
	path, err := s.t.Path(node)
	if err != nil {
		return
	}
	if e, ok := s.w[path]; !ok || e.dir {
		return
	}
	if write && s.t.Writable() != nil {
		return
	}
	handle, err := s.t.Hold(struct{}{}, write)
	if err == nil && write && s.t.readOnly {
		t.Fatalf("S4 a read-only share gave handle %d for writing\n%s", handle, s.trace)
	}
}

func (s *shareNodeState) write(t *testing.T, handle uint64) {
	if _, err := s.t.Handle(handle, true); err != nil {
		return
	}
	if !s.t.handles[handle].write {
		t.Fatalf("S4 handle %d, opened for reading, was let write\n%s", handle, s.trace)
	}
	if s.t.readOnly {
		t.Fatalf("S4 a read-only share let handle %d write\n%s", handle, s.trace)
	}
	s.changed = true
}

// allPaths is the folder's universe: a, ab, and one name in each of them, enough for a folder
// to be moved with something in it, and for one name to begin another.
func allPaths() []string { return []string{"a", "a/a", "ab", "ab/a"} }

func inUniverse(path string) bool {
	for _, p := range allPaths() {
		if p == path {
			return true
		}
	}
	return false
}

// successors lists every state one guest request leads to.
func (s shareNodeState) successors(t *testing.T) []shareNodeState {
	var nodes []uint64
	for id := range s.t.nodes {
		nodes = append(nodes, id)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i] < nodes[j] })
	nodes = append(nodes, unknownID)
	var handles []uint64
	for h := range s.t.handles {
		handles = append(handles, h)
	}
	sort.Slice(handles, func(i, j int) bool { return handles[i] < handles[j] })
	handles = append(handles, unknownID)
	names := append([]string{".."}, shareNames...)
	if s.raw {
		return s.rawSuccessors(t)
	}

	var out []shareNodeState
	try := func(label string, op func(n *shareNodeState)) {
		n := s.clone()
		n.trace = s.trace + " " + label
		op(&n)
		out = append(out, n)
	}
	for _, p := range nodes {
		for _, name := range names {
			try(fmt.Sprintf("lookup(%d,%q)", p, name), func(n *shareNodeState) { n.lookup(t, p, name) })
			try(fmt.Sprintf("mkdir(%d,%q)", p, name), func(n *shareNodeState) { n.make(t, p, name, true) })
			try(fmt.Sprintf("create(%d,%q)", p, name), func(n *shareNodeState) { n.make(t, p, name, false) })
			try(fmt.Sprintf("unlink(%d,%q)", p, name), func(n *shareNodeState) { n.remove(p, name, false) })
			try(fmt.Sprintf("rmdir(%d,%q)", p, name), func(n *shareNodeState) { n.remove(p, name, true) })
			for _, p2 := range nodes {
				for _, name2 := range shareNames {
					try(fmt.Sprintf("rename(%d,%q,%d,%q)", p, name, p2, name2), func(n *shareNodeState) { n.rename(p, name, p2, name2) })
				}
			}
		}
		for _, lookups := range []uint64{1, modelMaxLookups} {
			try(fmt.Sprintf("forget(%d,%d)", p, lookups), func(n *shareNodeState) { n.forget(t, p, lookups) })
		}
		for _, write := range []bool{false, true} {
			try(fmt.Sprintf("open(%d,%v)", p, write), func(n *shareNodeState) { n.open(t, p, write) })
		}
	}
	for _, h := range handles {
		try(fmt.Sprintf("write(%d)", h), func(n *shareNodeState) { n.write(t, h) })
		try(fmt.Sprintf("release(%d)", h), func(n *shareNodeState) { n.release(t, h) })
	}
	return out
}

// rawSuccessors calls the table directly with any path of the universe, in any order, as the
// share server would if the folder changed under it in any way: someone else renaming, removing
// or creating files there, which the table is never told about. Whatever the folder does, the
// table must keep its own promises (S1 to S6, S10).
func (s shareNodeState) rawSuccessors(t *testing.T) []shareNodeState {
	ids := []uint64{unknownID}
	for id := range s.t.nodes {
		ids = append(ids, id)
	}
	handles := []uint64{unknownID}
	for h := range s.t.handles {
		handles = append(handles, h)
	}
	paths := append([]string{"."}, allPaths()...)
	var out []shareNodeState
	try := func(label string, op func(n *shareNodeState)) {
		n := s.clone()
		n.trace = s.trace + " " + label
		op(&n)
		out = append(out, n)
	}
	for _, p := range paths {
		if n, ok := s.t.nodes[s.t.byPath[p]]; !ok || n.lookups < modelMaxLookups {
			try("remember("+p+")", func(n *shareNodeState) { n.remember(t, p) })
		}
		try("removed("+p+")", func(n *shareNodeState) { n.t.Removed(p) })
		for _, q := range paths {
			n := s.clone()
			n.t.Moved(p, q)
			// S12 a rename the host refuses moves nothing: onto itself, of the root, onto the
			// root, or into itself.
			if (p == q || p == "." || q == "." || below(q, p)) && n.key() != s.key() {
				t.Fatalf("S12 moved(%s,%s), which the host refuses, changed the table\n%s", p, q, s.trace)
			}
			deep := false
			for path := range n.t.byPath {
				deep = deep || depth(path) > 3
			}
			if !deep { // a universe with no deeper paths: moving a moved folder again nests it further
				n.trace = s.trace + " moved(" + p + "," + q + ")"
				out = append(out, n)
			}
		}
	}
	for _, id := range ids {
		for _, lookups := range []uint64{1, modelMaxLookups} {
			try(fmt.Sprintf("forget(%d,%d)", id, lookups), func(n *shareNodeState) { n.forget(t, id, lookups) })
		}
	}
	for _, write := range []bool{false, true} {
		try(fmt.Sprintf("hold(%v)", write), func(n *shareNodeState) {
			if _, err := n.t.Hold(struct{}{}, write); err == nil && write && n.t.readOnly {
				t.Fatalf("S4 a read-only share gave a handle for writing\n%s", n.trace)
			}
		})
	}
	for _, h := range handles {
		try(fmt.Sprintf("write(%d)", h), func(n *shareNodeState) { n.write(t, h) })
		try(fmt.Sprintf("release(%d)", h), func(n *shareNodeState) { n.release(t, h) })
	}
	return out
}

// checkShareInvariants holds in every reachable state.
func checkShareInvariants(t *testing.T, s shareNodeState) {
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\ntrace:%s\nnodes: %v\nworld: %v", append(args, s.trace, s.t.nodes, s.w)...)
	}
	// S1 every path the table holds is one the folder can have: "." for the root alone, else
	// names joined by slashes, none empty, "." or "..". So no request ever reaches outside.
	for id, n := range s.t.nodes {
		if n.path == "" {
			continue
		}
		if (id == ShareRoot) != (n.path == ".") {
			fail("S1 node %d names %q", id, n.path)
		}
		if n.path != "." {
			for _, part := range strings.Split(n.path, "/") {
				if part == "" || part == "." || part == ".." || strings.ContainsRune(part, 0) {
					fail("S1 node %d names %q, which leaves the folder or is not a path", id, n.path)
				}
			}
		}
	}
	// S2 byPath is exactly the nodes that name a path: one node per path, one path per node.
	named := 0
	for id, n := range s.t.nodes {
		if n.path != "" {
			named++
			if s.t.byPath[n.path] != id {
				fail("S2 node %d names %q, which byPath gives to %d", id, n.path, s.t.byPath[n.path])
			}
		}
	}
	if named != len(s.t.byPath) {
		fail("S2 byPath has %d paths for %d named nodes", len(s.t.byPath), named)
	}
	// S3 the table never holds more than its limits.
	if len(s.t.nodes) > modelMaxNodes || len(s.t.handles) > modelMaxHandles {
		fail("S3 %d nodes and %d handles, limits %d and %d", len(s.t.nodes), len(s.t.handles), modelMaxNodes, modelMaxHandles)
	}
	// S4 a read-only share is never changed by the guest, and holds no handle for writing.
	if s.t.readOnly {
		if s.changed {
			fail("S4 a read-only share was changed by the guest")
		}
		for h, handle := range s.t.handles {
			if handle.write {
				fail("S4 a read-only share holds handle %d for writing", h)
			}
		}
	}
	// S5 the root is always there and names the folder.
	if n, ok := s.t.nodes[ShareRoot]; !ok || n.path != "." {
		fail("S5 the root is missing or names %q", n.path)
	}
	// S6 a node other than the root is held by at least one lookup the guest has not given back.
	for id, n := range s.t.nodes {
		if id != ShareRoot && n.lookups == 0 {
			fail("S6 node %d is kept with no lookups", id)
		}
	}
	// S7 while nobody else has changed the folder, every node names exactly the file it was
	// looked up as: where that file is now, or nothing once it is gone.
	for id, n := range s.t.nodes {
		g, known := s.ghosts[id]
		if id == ShareRoot || !known {
			continue
		}
		where := ""
		for p, e := range s.w {
			if e.inode == g.inode {
				where = p
			}
		}
		if n.path != where {
			fail("S7 node %d names %q, but the file it was looked up as is at %q", id, n.path, where)
		}
	}
}

// drain gives back everything the guest holds, as its kernel does when it unmounts: what is left
// must be the root alone.
func checkShareDrains(t *testing.T, s shareNodeState) {
	n := s.clone()
	for id, node := range n.t.nodes {
		n.t.Forget(id, node.lookups)
	}
	held := len(n.t.handles)
	if files := n.t.Files(); len(files) != held || len(n.t.handles) != 0 {
		t.Fatalf("S10 Files gave back %d of %d handles and kept %d\ntrace:%s", len(files), held, len(n.t.handles), s.trace)
	}
	if len(n.t.nodes) != 1 || len(n.t.byPath) != 1 || len(n.t.handles) != 0 || n.t.byPath["."] != ShareRoot {
		t.Fatalf("S10 after every lookup and handle is given back the table still holds %v %v %v\ntrace:%s", n.t.nodes, n.t.byPath, n.t.handles, s.trace)
	}
}

func exploreShare(t *testing.T, readOnly, raw bool) int {
	start := shareNodeState{t: NewShareTable[struct{}](readOnly, modelMaxNodes, modelMaxHandles), w: world{}, ghosts: map[uint64]shareGhost{}, raw: raw}
	if readOnly && !raw { // a read-only share starts with something in it to try to change
		start.w = world{"a": {inode: 1, dir: true}, "a/a": {inode: 2}, "ab": {inode: 3}}
		start.inodes = 3
	}
	seen := map[string]bool{start.key(): true}
	queue := []shareNodeState{start}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		checkShareInvariants(t, s)
		checkShareDrains(t, s)
		for _, next := range s.successors(t) {
			if k := next.key(); !seen[k] {
				seen[k] = true
				queue = append(queue, next)
			}
		}
	}
	return len(seen)
}

func TestShareModel(t *testing.T) {
	counts := map[string]int{}
	for _, c := range []struct {
		name          string
		readOnly, raw bool
	}{{"guest", false, false}, {"guest read-only", true, false}, {"raw", false, true}, {"raw read-only", true, true}} {
		counts[c.name] = exploreShare(t, c.readOnly, c.raw)
	}
	t.Logf("explored %v", counts)
	// Floors, about half of a healthy run, so a model that stops exploring cannot pass.
	for name, floor := range map[string]int{"guest": 13000, "guest read-only": 27, "raw": 500, "raw read-only": 170} {
		if counts[name] < floor {
			t.Fatalf("%s: only %d states, the model is not exploring", name, counts[name])
		}
	}
}

// TestShareNumbersOnlyMatterByEquality checks the key's quotient: a table whose numbers start
// elsewhere makes the same decisions on the same requests, up to renaming its numbers.
func TestShareNumbersOnlyMatterByEquality(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 200; round++ {
		a := NewShareTable[struct{}](false, 4, 2)
		b := NewShareTable[struct{}](false, 4, 2)
		b.nextNode, b.nextHandle = 1000, 5000
		toB := map[uint64]uint64{ShareRoot: ShareRoot}
		hToB := map[uint64]uint64{}
		var nodes, handles []uint64
		nodes = append(nodes, ShareRoot)
		paths := append([]string{}, allPaths()...)
		for step := 0; step < 30; step++ {
			switch rng.Intn(6) {
			case 0:
				p := paths[rng.Intn(len(paths))]
				na, ea := a.Remember(p)
				nb, eb := b.Remember(p)
				if (ea == nil) != (eb == nil) {
					t.Fatalf("Remember(%q) differs: %v %v", p, ea, eb)
				}
				if ea == nil {
					if m, ok := toB[na]; ok && m != nb {
						t.Fatalf("Remember(%q) gave %d and %d, mapped %d", p, na, nb, m)
					}
					toB[na] = nb
					nodes = append(nodes, na)
				}
			case 1:
				id := nodes[rng.Intn(len(nodes))]
				k := uint64(rng.Intn(3))
				a.Forget(id, k)
				b.Forget(toB[id], k)
			case 2:
				from, to := paths[rng.Intn(len(paths))], paths[rng.Intn(len(paths))]
				a.Moved(from, to)
				b.Moved(from, to)
			case 3:
				p := paths[rng.Intn(len(paths))]
				a.Removed(p)
				b.Removed(p)
			case 4:
				w := rng.Intn(2) == 0
				ha, ea := a.Hold(struct{}{}, w)
				hb, eb := b.Hold(struct{}{}, w)
				if (ea == nil) != (eb == nil) {
					t.Fatalf("Hold differs: %v %v", ea, eb)
				}
				if ea == nil {
					hToB[ha] = hb
					handles = append(handles, ha)
				}
			case 5:
				if len(handles) > 0 {
					h := handles[rng.Intn(len(handles))]
					_, ea := a.Release(h)
					_, eb := b.Release(hToB[h])
					if (ea == nil) != (eb == nil) {
						t.Fatalf("Release differs: %v %v", ea, eb)
					}
				}
			}
			for id, n := range a.nodes {
				m, ok := b.nodes[toB[id]]
				if !ok || m != n {
					t.Fatalf("round %d step %d: node %d is %+v in a and %+v in b", round, step, id, n, m)
				}
			}
			if len(a.nodes) != len(b.nodes) || len(a.handles) != len(b.handles) {
				t.Fatalf("round %d step %d: sizes differ", round, step)
			}
		}
	}
}

// TestShareChild: a name is one component of a path, and a path is bounded.
func TestShareChild(t *testing.T) {
	tab := NewShareTable[struct{}](false, 4, 1)
	for _, name := range []string{"", ".", "..", "a/b", "/a", "a\x00b", strings.Repeat("x", MaxSharePath+1)} {
		if p, err := tab.Child(ShareRoot, name); err == nil {
			t.Errorf("Child(root, %q) = %q, want refused", name, p)
		}
	}
	if _, err := tab.Child(ShareRoot, strings.Repeat("x", MaxSharePath+1)); !errors.Is(err, ErrTooLong) {
		t.Errorf("a path over the longest: %v, want ErrTooLong", err)
	}
	if p, err := tab.Child(ShareRoot, "a"); err != nil || p != "a" {
		t.Fatalf("Child(root, a) = %q, %v", p, err)
	}
	node, _ := tab.Remember("a")
	if p, err := tab.Child(node, "b"); err != nil || p != "a/b" {
		t.Fatalf("Child(a, b) = %q, %v", p, err)
	}
	if _, err := tab.Child(unknownID, "b"); !errors.Is(err, ErrStale) {
		t.Fatalf("Child of an unknown node: %v", err)
	}
}

// TestSharesGranted reads grants back as names and whether each may be written.
func TestSharesGranted(t *testing.T) {
	got := SharesGranted("a:ro,b:rw")
	if len(got) != 2 || got["a"] || !got["b"] {
		t.Fatalf("SharesGranted = %v", got)
	}
	for _, grants := range [][]string{{"a:ro", "a:rw"}, {"a:rw", "a:rw"}, {"a"}, {"a:rx"}, {"A:ro"}} {
		if got, err := NormalizeShares(grants); err == nil {
			t.Errorf("NormalizeShares(%q) = %q, want refused", grants, got)
		}
	}
	if len(SharesGranted("")) != 0 {
		t.Fatal("no grants grant something")
	}
}

// TestShareMovedKeepsPathsBounded: a rename that would make a held path longer than the longest
// orphans that node, so renames over and over cannot grow the table (the universe of the model
// is too short to reach the bound). The rest of the move is made.
func TestShareMovedKeepsPathsBounded(t *testing.T) {
	tab := NewShareTable[struct{}](false, 8, 1)
	long := strings.Repeat("x", MaxSharePath-2)
	deep, _ := tab.Remember("d/" + long) // at the bound; one byte over it once d is dd
	near, _ := tab.Remember("d/f")
	tab.Moved("d", "dd")
	if p, err := tab.Path(deep); !errors.Is(err, ErrStale) {
		t.Fatalf("a path of %d bytes is kept: %v", len(p), err)
	}
	if p, err := tab.Path(near); err != nil || p != "dd/f" {
		t.Fatalf("the rest of the move: %q, %v", p, err)
	}
	for p, node := range tab.byPath {
		if len(p) > MaxSharePath || tab.nodes[node].path != p {
			t.Fatalf("the table holds %q for %d", p, node)
		}
	}
	tab.Forget(deep, 1)
	if _, held := tab.nodes[deep]; held {
		t.Fatal("the orphan is not forgotten with its last lookup")
	}
}
