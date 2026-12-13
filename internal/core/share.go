package core

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// A share is a folder of the host that its operator offers to sandboxes by name (kekkai init
// -share NAME=PATH). A sandbox's spec grants it some of them, each read-only or read-write, and
// the guest mounts each at /shares/NAME. The guest's kernel asks for files through FUSE, over
// vsock, and the host answers from the folder. Nothing in the guest is trusted: what may be
// written, how much the host keeps, and which paths can be reached are decided on the host.
//
// A share's grants are written NAME:ro or NAME:rw, and a spec's are normalized: sorted by name,
// one per name, joined by commas.

// NormalizeShares validates grants and returns them sorted by name, joined by commas.
func NormalizeShares(grants []string) (string, error) {
	seen := map[string]bool{}
	var out []string
	for _, grant := range grants {
		grant = strings.TrimSpace(grant)
		if grant == "" {
			continue
		}
		name, mode, _ := strings.Cut(grant, ":")
		if !validName(name) || (mode != "ro" && mode != "rw") {
			return "", fmt.Errorf("%w: share %q is not NAME:ro or NAME:rw", ErrInvalid, grant)
		}
		if seen[name] {
			return "", fmt.Errorf("%w: share %q is granted twice", ErrInvalid, name)
		}
		seen[name] = true
		out = append(out, name+":"+mode)
	}
	sort.Strings(out)
	return strings.Join(out, ","), nil
}

// ValidShareName reports whether an operator's share name is one a grant can name.
func ValidShareName(name string) bool { return validName(name) }

// SharesGranted lists the names a normalized list of grants grants, and whether each is writable.
func SharesGranted(shares string) map[string]bool {
	granted := map[string]bool{}
	for _, grant := range strings.Split(shares, ",") {
		if name, mode, ok := strings.Cut(grant, ":"); ok {
			granted[name] = mode == "rw"
		}
	}
	return granted
}

// What a share's table refuses. The host answers each with an error number of its own.
var (
	// ErrStale: the guest named a file the host does not know, or one that was removed or
	// replaced since the guest looked it up.
	ErrStale = errors.New("no such file in the share")
	// ErrReadOnly: the share was granted read-only.
	ErrReadOnly = errors.New("the share is read-only")
	// ErrTooMany: the guest holds as many files or open handles as the host keeps for it.
	ErrTooMany = errors.New("the share's table is full")
	// ErrName: a name is not one file name of the share.
	ErrName = errors.New("not a file name of the share")
	// ErrTooLong is a path longer than the table keeps.
	ErrTooLong = errors.New("a path longer than the share's longest")
)

// ShareRoot is the share's folder itself, the node the guest's kernel knows from the start.
const ShareRoot uint64 = 1

// MaxSharePath bounds the length of a path in a share, so the table's size is bounded by its
// number of entries.
const MaxSharePath = 1024

// ShareTable is what the host keeps of one guest's view of one share: the files the guest's
// kernel holds by node number, each with the path it names in the share's folder, and the
// handles of the files the guest has open. Paths are relative to the share's folder ("." is the
// folder), made only of names ShareTable checked, so none leads outside it.
//
// The guest's kernel counts its lookups of a node and gives them back with forget; a node lives
// until all are given back. A node whose file was removed or replaced by the guest is orphaned:
// it names no path, and every request for it is refused with ErrStale, but its number stays
// taken until it is forgotten. Node and handle numbers are never used twice.
//
// It does no I/O: the host does the file operations and tells the table what they did. F is
// what the host keeps for an open handle, its open file.
type ShareTable[F any] struct {
	readOnly   bool
	maxNodes   int
	maxHandles int
	nodes      map[uint64]shareNode
	byPath     map[string]uint64
	handles    map[uint64]shareHandle[F]
	nextNode   uint64
	nextHandle uint64
}

type shareNode struct {
	path    string // "" when orphaned
	lookups uint64
}

type shareHandle[F any] struct {
	file  F
	write bool
}

// NewShareTable is the table of a guest that has just mounted the share: it knows the root.
func NewShareTable[F any](readOnly bool, maxNodes, maxHandles int) *ShareTable[F] {
	return &ShareTable[F]{
		readOnly: readOnly, maxNodes: maxNodes, maxHandles: maxHandles,
		nodes:    map[uint64]shareNode{ShareRoot: {path: "."}},
		byPath:   map[string]uint64{".": ShareRoot},
		handles:  map[uint64]shareHandle[F]{},
		nextNode: ShareRoot + 1, nextHandle: 1,
	}
}

// Path is the path a node names.
func (t *ShareTable[F]) Path(node uint64) (string, error) {
	n, ok := t.nodes[node]
	if !ok || n.path == "" {
		return "", ErrStale
	}
	return n.path, nil
}

// Child is the path of a name in the folder a node names. A name is one component: not empty,
// not "." or "..", without a slash or a NUL byte.
func (t *ShareTable[F]) Child(parent uint64, name string) (string, error) {
	dir, err := t.Path(parent)
	if err != nil {
		return "", err
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", ErrName
	}
	path := name
	if dir != "." {
		path = dir + "/" + name
	}
	if len(path) > MaxSharePath {
		return "", ErrTooLong
	}
	return path, nil
}

// Remember records one lookup of a path that the host found: the guest's kernel now holds the
// node, which is the one the path already had, if it has one.
func (t *ShareTable[F]) Remember(path string) (uint64, error) {
	if node, ok := t.byPath[path]; ok {
		n := t.nodes[node]
		if node != ShareRoot {
			n.lookups++
		}
		t.nodes[node] = n
		return node, nil
	}
	if len(t.nodes) >= t.maxNodes {
		return 0, ErrTooMany
	}
	node := t.nextNode
	t.nextNode++
	t.nodes[node] = shareNode{path: path, lookups: 1}
	t.byPath[path] = node
	return node, nil
}

// Forget gives back lookups of a node. The root is never forgotten.
func (t *ShareTable[F]) Forget(node, lookups uint64) {
	n, ok := t.nodes[node]
	if !ok || node == ShareRoot {
		return
	}
	if lookups < n.lookups {
		n.lookups -= lookups
		t.nodes[node] = n
		return
	}
	delete(t.nodes, node)
	if n.path != "" {
		delete(t.byPath, n.path)
	}
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// orphan takes their paths from the nodes at path and below it.
func (t *ShareTable[F]) orphan(path string) {
	for p, node := range t.byPath {
		if within(p, path) && node != ShareRoot {
			delete(t.byPath, p)
			t.nodes[node] = shareNode{lookups: t.nodes[node].lookups}
		}
	}
}

// Removed records that the host removed the file at path.
func (t *ShareTable[F]) Removed(path string) { t.orphan(path) }

// Moved records that the host renamed from to to: what was at to is gone, and the nodes at from
// and below it now name the same files under to. A node whose path the rename makes longer than
// MaxSharePath is orphaned instead, as Child would never have made it: so renames cannot grow
// the table's paths, and with them its memory, without end.
func (t *ShareTable[F]) Moved(from, to string) {
	if from == to || from == "." || to == "." || within(to, from) {
		return // the host refuses such a rename; nothing moved
	}
	t.orphan(to)
	moved := map[uint64]string{}
	for p, node := range t.byPath {
		if within(p, from) {
			delete(t.byPath, p)
			moved[node] = to + strings.TrimPrefix(p, from)
		}
	}
	for node, p := range moved {
		if len(p) > MaxSharePath {
			p = ""
		} else {
			t.byPath[p] = node
		}
		t.nodes[node] = shareNode{path: p, lookups: t.nodes[node].lookups}
	}
}

// Writable refuses a change to the share's files when the share is read-only.
func (t *ShareTable[F]) Writable() error {
	if t.readOnly {
		return ErrReadOnly
	}
	return nil
}

// Hold keeps a file the host opened for the guest, and returns its handle.
func (t *ShareTable[F]) Hold(file F, write bool) (uint64, error) {
	if write && t.readOnly {
		return 0, ErrReadOnly
	}
	if len(t.handles) >= t.maxHandles {
		return 0, ErrTooMany
	}
	handle := t.nextHandle
	t.nextHandle++
	t.handles[handle] = shareHandle[F]{file: file, write: write}
	return handle, nil
}

// Handle is the file a handle holds. With write, a handle opened only for reading is refused.
func (t *ShareTable[F]) Handle(handle uint64, write bool) (F, error) {
	h, ok := t.handles[handle]
	if !ok || (write && !h.write) {
		var none F
		if ok {
			return none, ErrReadOnly
		}
		return none, ErrStale
	}
	return h.file, nil
}

// Release takes a handle back and returns its file, for the host to close.
func (t *ShareTable[F]) Release(handle uint64) (F, error) {
	h, ok := t.handles[handle]
	if !ok {
		var none F
		return none, ErrStale
	}
	delete(t.handles, handle)
	return h.file, nil
}

// Files returns every file still held, and forgets them: the guest is gone.
func (t *ShareTable[F]) Files() []F {
	ids := make([]uint64, 0, len(t.handles))
	for id := range t.handles {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	files := make([]F, 0, len(ids))
	for _, id := range ids {
		files = append(files, t.handles[id].file)
	}
	t.handles = map[uint64]shareHandle[F]{}
	return files
}
