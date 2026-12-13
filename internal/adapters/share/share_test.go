package share

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
)

// pipeListener hands Serve the server ends of in-memory connections.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

func (l *pipeListener) dial(t *testing.T, hello string) *kernel {
	client, server := net.Pipe()
	l.conns <- server
	t.Cleanup(func() { _ = client.Close() })
	k := newKernel(t, client)
	if _, err := client.Write([]byte(hello)); err != nil {
		t.Fatal(err)
	}
	return k
}

// kernel plays the guest's kernel: it writes request frames and reads the replies.
type kernel struct {
	t       *testing.T
	conn    net.Conn
	unique  uint64
	replies chan []byte // closed when the host ends the connection
}

const testUID, testGID = 1000, 1001

func newKernel(t *testing.T, conn net.Conn) *kernel {
	k := &kernel{t: t, conn: conn, replies: make(chan []byte, 64)}
	go func() {
		defer close(k.replies)
		for {
			var size [4]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			n := le.Uint32(size[:])
			if n < outHeaderSize || n > outHeaderSize+maxIO {
				t.Errorf("reply of %d bytes", n)
				return
			}
			b := make([]byte, n)
			copy(b, size[:])
			if _, err := io.ReadFull(conn, b[4:]); err != nil {
				return
			}
			k.replies <- b
		}
	}()
	return k
}

// enc encodes a request body: numbers little-endian, strings NUL-terminated, bytes as they are.
func enc(values ...any) []byte {
	var b []byte
	for _, v := range values {
		switch v := v.(type) {
		case uint32:
			b = le.AppendUint32(b, v)
		case uint64:
			b = le.AppendUint64(b, v)
		case string:
			b = append(append(b, v...), 0)
		case []byte:
			b = append(b, v...)
		default:
			panic("enc: unknown type")
		}
	}
	return b
}

func frame(op uint32, unique, node uint64, body []byte) []byte {
	b := le.AppendUint32(nil, uint32(inHeaderSize+len(body)))
	b = le.AppendUint32(b, op)
	b = le.AppendUint64(b, unique)
	b = le.AppendUint64(b, node)
	b = le.AppendUint32(b, testUID)
	b = le.AppendUint32(b, testGID)
	b = le.AppendUint64(b, 0) // pid, total_extlen, padding
	return append(b, body...)
}

func (k *kernel) send(raw []byte) {
	k.t.Helper()
	if _, err := k.conn.Write(raw); err != nil {
		k.t.Fatalf("write: %v", err)
	}
}

// call sends one request and waits for its reply: the error number and the payload.
func (k *kernel) call(op uint32, node uint64, body []byte) (errno, []byte) {
	k.t.Helper()
	k.unique++
	k.send(frame(op, k.unique, node, body))
	select {
	case b, ok := <-k.replies:
		if !ok {
			k.t.Fatalf("op %d: the host closed the connection", op)
		}
		if got := le.Uint64(b[8:]); got != k.unique {
			k.t.Fatalf("op %d: reply to %d, want %d", op, got, k.unique)
		}
		return errno(-int32(le.Uint32(b[4:]))), b[outHeaderSize:]
	case <-time.After(5 * time.Second):
		k.t.Fatalf("op %d: no reply", op)
	}
	return 0, nil
}

func (k *kernel) ok(op uint32, node uint64, body []byte) []byte {
	k.t.Helper()
	e, out := k.call(op, node, body)
	if e != 0 {
		k.t.Fatalf("op %d: errno %d", op, e)
	}
	return out
}

func (k *kernel) fails(want errno, op uint32, node uint64, body []byte) {
	k.t.Helper()
	if e, _ := k.call(op, node, body); e != want {
		k.t.Fatalf("op %d: errno %d, want %d", op, e, want)
	}
}

// closed waits for the host to end the connection.
func (k *kernel) closed() {
	k.t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-k.replies:
			if !ok {
				return
			}
		case <-timeout:
			k.t.Fatal("the host kept the connection")
		}
	}
}

func initBody(minor uint32) []byte {
	flags := uint32(initAsyncRead | initBigWrites | initParallelDirops | 1<<1 | 1<<16) // and locks, writeback cache
	return enc(uint32(7), minor, uint32(1<<20), flags, make([]byte, 48))
}

func (k *kernel) init() []byte {
	k.t.Helper()
	return k.ok(opInit, 0, initBody(39))
}

// mount serves a share named "s" of a new folder, and returns a kernel that has mounted it.
func mount(t *testing.T, writable bool) (*kernel, string) {
	dir := filepath.Join(t.TempDir(), "share")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l := newPipeListener()
	go Serve(l, map[string]Folder{"s": {Path: dir, Writable: writable}})
	t.Cleanup(func() { _ = l.Close() })
	k := l.dial(t, "s\n")
	k.init()
	return k, dir
}

type entry struct {
	node, ino, size uint64
	mode, uid, gid  uint32
}

func parseAttr(b []byte) entry {
	return entry{ino: le.Uint64(b), size: le.Uint64(b[8:]), mode: le.Uint32(b[60:]), uid: le.Uint32(b[68:]), gid: le.Uint32(b[72:])}
}

func parseEntry(b []byte) entry {
	e := parseAttr(b[40:])
	e.node = le.Uint64(b)
	return e
}

func (k *kernel) lookup(parent uint64, name string) entry {
	k.t.Helper()
	return parseEntry(k.ok(opLookup, parent, enc(name)))
}

func (k *kernel) create(parent uint64, name string, flags uint32) (entry, uint64) {
	k.t.Helper()
	out := k.ok(opCreate, parent, enc(flags|linuxCreat, uint32(0o644), uint32(0), uint32(0), name))
	return parseEntry(out), le.Uint64(out[128:])
}

func (k *kernel) open(node uint64, flags uint32) uint64 {
	k.t.Helper()
	return le.Uint64(k.ok(opOpen, node, enc(flags, uint32(0))))
}

func (k *kernel) write(fh, offset uint64, data string) {
	k.t.Helper()
	out := k.ok(opWrite, 1, enc(fh, offset, uint32(len(data)), uint32(0), uint64(0), uint32(0), uint32(0), []byte(data)))
	if n := le.Uint32(out); n != uint32(len(data)) {
		k.t.Fatalf("wrote %d of %d", n, len(data))
	}
}

func readBody(fh, offset uint64, size uint32) []byte {
	return enc(fh, offset, size, uint32(0), uint64(0), uint32(0), uint32(0))
}

func (k *kernel) read(fh, offset uint64, size uint32) string {
	k.t.Helper()
	return string(k.ok(opRead, 1, readBody(fh, offset, size)))
}

func setattrBody(valid uint32, fh, size uint64, mode uint32) []byte {
	return enc(valid, uint32(0), fh, size, uint64(0), uint64(0), uint64(0), uint64(0),
		uint32(0), uint32(0), uint32(0), mode, uint32(0), uint32(0), uint32(0), uint32(0))
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInit(t *testing.T) {
	dir := t.TempDir()
	l := newPipeListener()
	// One name per connection: a share stays taken a moment after its connection is closed.
	folders := map[string]Folder{}
	for _, name := range []string{"s", "a", "b", "c", "d", "e"} {
		folders[name] = Folder{Path: dir}
	}
	go Serve(l, folders)
	defer func() { _ = l.Close() }()

	k := l.dial(t, "s\n")
	out := k.init()
	if len(out) != 64 {
		t.Fatalf("init reply of %d bytes", len(out))
	}
	major, minor, readahead, flags := le.Uint32(out), le.Uint32(out[4:]), le.Uint32(out[8:]), le.Uint32(out[12:])
	if major != 7 || minor != 31 || readahead != 1<<20 || le.Uint32(out[20:]) != 128<<10 || le.Uint32(out[24:]) != 1 {
		t.Fatalf("init reply %d.%d readahead %d max_write %d time_gran %d", major, minor, readahead, le.Uint32(out[20:]), le.Uint32(out[24:]))
	}
	if flags != initAsyncRead|initBigWrites|initParallelDirops {
		t.Fatalf("flags %#x", flags)
	}
	k.fails(eINVAL, opInit, 0, initBody(39)) // a second INIT
	k.ok(opGetattr, 1, enc(uint32(0), uint32(0), uint64(0)))
	k.ok(opDestroy, 0, nil)
	_ = k.conn.Close()

	// An older kernel gets its own minor; one too old, or another major, is refused.
	k = l.dial(t, "a\n")
	if minor := le.Uint32(k.ok(opInit, 0, initBody(28))[4:]); minor != 28 {
		t.Fatalf("minor %d for a 7.28 kernel", minor)
	}
	_ = k.conn.Close()
	for i, body := range [][]byte{initBody(22), enc(uint32(8), uint32(0), uint32(0), uint32(0)), enc(uint32(7))} {
		k = l.dial(t, string(rune('b'+i))+"\n")
		k.send(frame(opInit, 1, 0, body))
		k.closed()
	}

	// Anything before INIT ends the connection.
	k = l.dial(t, "e\n")
	k.send(frame(opGetattr, 1, 1, enc(uint32(0), uint32(0), uint64(0))))
	k.closed()
}

func TestLookupGetattr(t *testing.T) {
	k, dir := mount(t, false)
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("12345"), 0o640); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(dir, "f"), &st); err != nil {
		t.Fatal(err)
	}
	e := k.lookup(1, "f")
	if e.node <= 1 || e.ino != st.Ino || e.size != 5 || e.mode != syscall.S_IFREG|0o640 || e.uid != testUID || e.gid != testGID {
		t.Fatalf("entry %+v", e)
	}
	if again := k.lookup(1, "f"); again.node != e.node {
		t.Fatalf("a second lookup gave node %d, want %d", again.node, e.node)
	}
	a := parseAttr(k.ok(opGetattr, e.node, enc(uint32(0), uint32(0), uint64(0)))[16:])
	if a.size != 5 || a.ino != st.Ino {
		t.Fatalf("getattr %+v", a)
	}
	if root := parseAttr(k.ok(opGetattr, 1, enc(uint32(0), uint32(0), uint64(0)))[16:]); root.mode&modeType != syscall.S_IFDIR {
		t.Fatalf("root mode %o", root.mode)
	}
	k.fails(eNOENT, opLookup, 1, enc("missing"))
	k.fails(eSTALE, opGetattr, 99, enc(uint32(0), uint32(0), uint64(0)))
	for _, name := range []string{"..", ".", "a/b", ""} {
		k.fails(eINVAL, opLookup, 1, enc(name))
	}
	if b := k.ok(opStatfs, 1, nil); len(b) != 80 || le.Uint32(b[40:]) == 0 {
		t.Fatalf("statfs %x", b)
	}
	k.fails(eNOSYS, 22, e.node, enc(uint32(64), uint32(0), "user.x")) // GETXATTR
	k.fails(eNOSYS, 9999, 1, nil)
}

const eNOENT errno = 2

func TestCreateWriteRead(t *testing.T) {
	k, dir := mount(t, true)
	e, fh := k.create(1, "f", linuxRdwr)
	k.write(fh, 0, "hello")
	k.write(fh, 5, " world")
	if got := k.read(fh, 0, 4096); got != "hello world" {
		t.Fatalf("read %q", got)
	}
	if got := k.read(fh, 6, 3); got != "wor" {
		t.Fatalf("read %q", got)
	}
	if got := k.read(fh, 100, 10); got != "" {
		t.Fatalf("read past the end %q", got)
	}
	k.ok(opFlush, e.node, enc(fh, uint32(0), uint32(0), uint64(0)))
	k.ok(opFsync, e.node, enc(fh, uint32(0), uint32(0)))
	k.ok(opRelease, e.node, enc(fh, uint32(0), uint32(0), uint64(0)))
	k.fails(eSTALE, opRead, 1, readBody(fh, 0, 10))
	if got := mustRead(t, filepath.Join(dir, "f")); got != "hello world" {
		t.Fatalf("on disk %q", got)
	}

	ro := k.open(e.node, 0)
	if got := k.read(ro, 0, 5); got != "hello" {
		t.Fatalf("read %q", got)
	}
	k.fails(eROFS, opWrite, 1, enc(ro, uint64(0), uint32(1), uint32(0), uint64(0), uint32(0), uint32(0), []byte("x")))

	app := k.open(e.node, linuxWronly|linuxAppend)
	k.write(app, 0, "!")
	if got := mustRead(t, filepath.Join(dir, "f")); got != "hello world!" {
		t.Fatalf("after an append %q", got)
	}
	k.fails(eEXIST, opCreate, 1, enc(uint32(linuxWronly|linuxCreat|linuxExcl), uint32(0o644), uint32(0), uint32(0), "f"))
	k.fails(eINVAL, opOpen, e.node, enc(uint32(3), uint32(0)))
}

const eEXIST errno = 17

func TestReaddir(t *testing.T) {
	k, dir := mount(t, true)
	d := parseEntry(k.ok(opMkdir, 1, enc(uint32(0o755), uint32(0), "d")))
	if fi, err := os.Stat(filepath.Join(dir, "d")); err != nil || !fi.IsDir() {
		t.Fatalf("mkdir: %v", err)
	}
	var want []string
	for i := range 40 {
		name := "file-with-a-longish-name-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		want = append(want, name)
		_, fh := k.create(d.node, name, linuxWronly)
		k.ok(opRelease, 1, enc(fh, uint32(0), uint32(0), uint64(0)))
	}
	fh := le.Uint64(k.ok(opOpendir, d.node, enc(uint32(0), uint32(0))))
	var got []string
	replies := 0
	for offset := uint64(0); ; replies++ {
		b := k.ok(opReaddir, d.node, readBody(fh, offset, 300))
		if len(b) == 0 {
			break
		}
		if len(b) > 300 {
			t.Fatalf("readdir gave %d bytes for 300", len(b))
		}
		for len(b) > 0 {
			namelen := le.Uint32(b[16:])
			if typ := le.Uint32(b[20:]); typ != syscall.S_IFREG>>12 || le.Uint64(b) == 0 {
				t.Fatalf("dirent type %d ino %d", typ, le.Uint64(b))
			}
			got = append(got, string(b[24:24+namelen]))
			offset = le.Uint64(b[8:])
			b = b[(24+namelen+7)&^7:]
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || replies < 5 {
		t.Fatalf("readdir in %d replies: %q", replies, got)
	}
	k.fails(eNOTDIR, opReaddir, 1, readBody(k.open(k.lookup(d.node, want[0]).node, 0), 0, 300))
	k.fails(eISDIR, opRead, 1, readBody(fh, 0, 10))
	k.fails(eISDIR, opOpen, d.node, enc(uint32(0), uint32(0)))
	k.ok(opFsyncdir, d.node, enc(fh, uint32(0), uint32(0)))
	k.ok(opReleasedir, d.node, enc(fh, uint32(0), uint32(0), uint64(0)))
}

func TestRename(t *testing.T) {
	k, dir := mount(t, true)
	a := parseEntry(k.ok(opMkdir, 1, enc(uint32(0o755), uint32(0), "a")))
	f, fh := k.create(a.node, "f", linuxWronly)
	k.write(fh, 0, "inside")
	k.ok(opRelease, 1, enc(fh, uint32(0), uint32(0), uint64(0)))

	k.ok(opRename, 1, enc(uint64(1), "a", "b"))
	if _, err := os.Stat(filepath.Join(dir, "b", "f")); err != nil {
		t.Fatal(err)
	}
	// The child's node, looked up before, now names b/f.
	fh = k.open(f.node, linuxWronly|linuxAppend)
	k.write(fh, 0, "+")
	if got := mustRead(t, filepath.Join(dir, "b", "f")); got != "inside+" {
		t.Fatalf("b/f holds %q", got)
	}
	if again := k.lookup(1, "b"); again.node != a.node {
		t.Fatalf("b is node %d, want %d", again.node, a.node)
	}
	k.fails(eNOENT, opLookup, 1, enc("a"))

	// A rename over a file orphans the node of the file replaced.
	_, g := k.create(1, "g", linuxWronly)
	k.ok(opRelease, 1, enc(g, uint32(0), uint32(0), uint64(0)))
	gone := k.lookup(1, "g")
	k.ok(opRename, a.node, enc(uint64(1), "f", "g"))
	if again := k.lookup(1, "g"); again.node != f.node {
		t.Fatalf("g is node %d, want %d", again.node, f.node)
	}
	k.fails(eSTALE, opGetattr, gone.node, enc(uint32(0), uint32(0), uint64(0)))
}

func TestRemove(t *testing.T) {
	k, dir := mount(t, true)
	f, fh := k.create(1, "f", linuxWronly)
	k.ok(opRelease, 1, enc(fh, uint32(0), uint32(0), uint64(0)))
	d := parseEntry(k.ok(opMkdir, 1, enc(uint32(0o755), uint32(0), "d")))

	k.fails(eISDIR, opUnlink, 1, enc("d"))
	k.fails(eNOTDIR, opRmdir, 1, enc("f"))
	k.ok(opUnlink, 1, enc("f"))
	k.ok(opRmdir, 1, enc("d"))
	for _, name := range []string{"f", "d"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is still there: %v", name, err)
		}
	}
	for _, node := range []uint64{f.node, d.node} {
		k.fails(eSTALE, opGetattr, node, enc(uint32(0), uint32(0), uint64(0)))
		k.fails(eSTALE, opOpen, node, enc(uint32(0), uint32(0)))
		k.fails(eSTALE, opLookup, node, enc("x"))
	}
	// A file removed while open is still reached through its handle, but no longer by a path.
	open, fh := k.create(1, "open", linuxRdwr)
	k.write(fh, 0, "data")
	k.ok(opUnlink, 1, enc("open"))
	if a := parseAttr(k.ok(opGetattr, open.node, enc(uint32(getattrFH), uint32(0), fh))[16:]); a.size != 4 {
		t.Fatalf("size %d through the handle", a.size)
	}
	k.ok(opSetattr, open.node, setattrBody(attrSize|attrFH, fh, 1, 0))
	k.fails(eSTALE, opSetattr, open.node, setattrBody(attrMode|attrFH, fh, 0, 0o700))
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("the share's folder: %v %v", fi.Mode(), err)
	}
	// The kernel forgets them; nothing answers a FORGET, and the next request is answered.
	k.send(frame(opForget, 0, f.node, enc(uint64(1))))
	k.send(frame(opBatchForget, 0, 0, enc(uint32(1), uint32(0), d.node, uint64(1))))
	k.ok(opGetattr, 1, enc(uint32(0), uint32(0), uint64(0)))
}

func TestReadOnly(t *testing.T) {
	k, dir := mount(t, false)
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := k.lookup(1, "f")
	d := k.lookup(1, "d")
	ro := k.open(f.node, 0)

	k.fails(eROFS, opSetattr, f.node, setattrBody(attrMode, 0, 0, 0o777))
	k.fails(eROFS, opSetattr, f.node, setattrBody(attrSize, 0, 0, 0))
	k.fails(eROFS, opSetattr, f.node, setattrBody(attrSize|attrFH, ro, 0, 0))
	k.fails(eROFS, opMkdir, 1, enc(uint32(0o755), uint32(0), "new"))
	k.fails(eROFS, opCreate, 1, enc(uint32(linuxWronly|linuxCreat), uint32(0o644), uint32(0), uint32(0), "new"))
	for _, flags := range []uint32{linuxWronly, linuxRdwr, linuxTrunc, linuxWronly | linuxTrunc} {
		k.fails(eROFS, opOpen, f.node, enc(flags, uint32(0)))
	}
	k.fails(eROFS, opWrite, 1, enc(ro, uint64(0), uint32(1), uint32(0), uint64(0), uint32(0), uint32(0), []byte("x")))
	k.fails(eROFS, opUnlink, 1, enc("f"))
	k.fails(eROFS, opRmdir, 1, enc("d"))
	k.fails(eROFS, opRename, 1, enc(uint64(1), "f", "g"))
	k.fails(eROFS, opAccess, f.node, enc(uint32(accessWrite), uint32(0)))
	k.ok(opAccess, f.node, enc(uint32(4), uint32(0)))
	k.fails(ePERM, opSymlink, 1, enc("g", "f"))
	if got := k.read(ro, 0, 10); got != "data" {
		t.Fatalf("read %q", got)
	}
	k.ok(opGetattr, d.node, enc(uint32(0), uint32(0), uint64(0)))

	entries, _ := os.ReadDir(dir)
	fi, _ := os.Stat(filepath.Join(dir, "f"))
	if len(entries) != 2 || fi.Mode().Perm() != 0o644 || mustRead(t, filepath.Join(dir, "f")) != "data" {
		t.Fatalf("the folder changed: %d entries, f %v", len(entries), fi.Mode())
	}
}

func TestEscapes(t *testing.T) {
	k, dir := mount(t, true)
	outside := filepath.Join(filepath.Dir(dir), "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"rel": "../outside/secret", "abs": filepath.Join(outside, "secret"), "dir": "../outside", "absdir": outside,
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"rel", "abs"} {
		e := k.lookup(1, name)
		if e.mode&modeType != syscall.S_IFLNK {
			t.Fatalf("%s mode %o", name, e.mode)
		}
		for _, flags := range []uint32{0, linuxRdwr, linuxWronly | linuxTrunc} {
			if code, _ := k.call(opOpen, e.node, enc(flags, uint32(0))); code == 0 {
				t.Fatalf("%s opened with flags %o", name, flags)
			}
		}
		if code, _ := k.call(opCreate, 1, enc(uint32(linuxWronly|linuxCreat|linuxTrunc), uint32(0o644), uint32(0), uint32(0), name)); code == 0 {
			t.Fatalf("%s created through", name)
		}
		if code, _ := k.call(opSetattr, e.node, setattrBody(attrSize, 0, 0, 0)); code == 0 {
			t.Fatalf("%s truncated", name)
		}
		if code, _ := k.call(opSetattr, e.node, setattrBody(attrMode, 0, 0, 0o600)); code == 0 {
			t.Fatalf("%s chmodded", name)
		}
	}
	for _, name := range []string{"dir", "absdir"} {
		e := k.lookup(1, name)
		k.fails(eACCES, opLookup, e.node, enc("secret"))
		k.fails(eACCES, opOpendir, e.node, enc(uint32(0), uint32(0)))
		if code, _ := k.call(opCreate, e.node, enc(uint32(linuxWronly|linuxCreat), uint32(0o644), uint32(0), uint32(0), "planted")); code == 0 {
			t.Fatalf("created through %s", name)
		}
		if code, _ := k.call(opMkdir, e.node, enc(uint32(0o755), uint32(0), "planted")); code == 0 {
			t.Fatalf("made a directory through %s", name)
		}
	}
	k.fails(ePERM, opSymlink, 1, enc("link", "/etc/passwd"))
	k.fails(ePERM, opLink, 1, enc(uint64(1), "hard"))
	k.fails(ePERM, opMknod, 1, enc(uint32(syscall.S_IFIFO|0o644), uint32(0), uint32(0), uint32(0), "fifo"))

	entries, _ := os.ReadDir(outside)
	if len(entries) != 1 || mustRead(t, filepath.Join(outside, "secret")) != "secret" {
		t.Fatalf("the outside changed: %v", entries)
	}
	fi, _ := os.Stat(filepath.Join(outside, "secret"))
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("secret's mode %v", fi.Mode())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 4 {
		t.Fatalf("the share holds %d entries", len(entries))
	}
}

func TestSpecialFiles(t *testing.T) {
	k, dir := mount(t, true)
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o666); err != nil {
		t.Fatal(err)
	}
	e := k.lookup(1, "fifo")
	if e.mode&modeType != syscall.S_IFIFO {
		t.Fatalf("fifo mode %o", e.mode)
	}
	for _, flags := range []uint32{0, linuxWronly, linuxRdwr} {
		k.fails(eACCES, opOpen, e.node, enc(flags, uint32(0)))
	}
	k.fails(eACCES, opCreate, 1, enc(uint32(linuxWronly|linuxCreat), uint32(0o644), uint32(0), uint32(0), "fifo"))
	k.fails(eACCES, opSetattr, e.node, setattrBody(attrSize, 0, 0, 0))
	k.fails(eNOTDIR, opOpendir, e.node, enc(uint32(0), uint32(0)))
}

func TestSetattr(t *testing.T) {
	k, dir := mount(t, true)
	path := filepath.Join(dir, "f")
	e, fh := k.create(1, "f", linuxRdwr)
	k.write(fh, 0, "0123456789")

	a := parseAttr(k.ok(opSetattr, e.node, setattrBody(attrMode, 0, 0, syscall.S_IFREG|0o4755|0o2000|0o1000))[16:])
	fi, _ := os.Stat(path)
	if fi.Mode() != 0o755 || a.mode != syscall.S_IFREG|0o755 {
		t.Fatalf("mode %v on disk, %o replied", fi.Mode(), a.mode)
	}
	k.fails(ePERM, opSetattr, e.node, setattrBody(attrUID, 0, 0, 0))
	k.fails(ePERM, opSetattr, e.node, setattrBody(attrGID|attrMode, 0, 0, 0o700))
	if fi, _ := os.Stat(path); fi.Mode() != 0o755 {
		t.Fatalf("a refused setattr changed the mode to %v", fi.Mode())
	}

	if a := parseAttr(k.ok(opSetattr, e.node, setattrBody(attrSize|attrFH, fh, 4, 0))[16:]); a.size != 4 {
		t.Fatalf("size %d", a.size)
	}
	k.ok(opSetattr, e.node, setattrBody(attrSize, 0, 2, 0))
	if got := mustRead(t, path); got != "01" {
		t.Fatalf("after truncating %q", got)
	}

	mtime := uint64(1_000_000_000)
	k.ok(opSetattr, e.node, enc(uint32(attrMtime), uint32(0), uint64(0), uint64(0), uint64(0), uint64(0), mtime, uint64(0),
		uint32(0), uint32(7), uint32(0), uint32(0), uint32(0), uint32(0), uint32(0), uint32(0)))
	if fi, _ := os.Stat(path); fi.ModTime().Unix() != int64(mtime) {
		t.Fatalf("mtime %v", fi.ModTime())
	}
	k.ok(opSetattr, e.node, setattrBody(attrAtime|attrAtimeNow|attrMtime|attrMtimeNow, 0, 0, 0))
	if fi, _ := os.Stat(path); time.Since(fi.ModTime()) > time.Minute {
		t.Fatalf("mtime %v is not now", fi.ModTime())
	}
	k.fails(eINVAL, opSetattr, e.node, setattrBody(attrSize, 0, 1<<63, 0))
}

func TestMalformed(t *testing.T) {
	header := frame(opGetattr, 1, 1, nil)[4:]
	for name, raw := range map[string][]byte{
		"shorter than its header": append(le.AppendUint32(nil, inHeaderSize-1), make([]byte, inHeaderSize-5)...),
		"empty":                   le.AppendUint32(nil, 0),
		"overlong":                append(le.AppendUint32(nil, maxFrame+1), header...),
		"huge":                    append(le.AppendUint32(nil, 0xFFFFFFFF), header...),
	} {
		t.Run(name, func(t *testing.T) {
			k, _ := mount(t, true)
			k.send(raw)
			k.closed()
		})
	}

	t.Run("a length longer than what comes", func(t *testing.T) {
		k, _ := mount(t, true)
		raw := frame(opGetattr, 1, 1, enc(uint32(0), uint32(0), uint64(0)))
		le.PutUint32(raw, uint32(len(raw)+100))
		k.send(raw)
		select {
		case <-k.replies:
			t.Fatal("answered a frame before it was whole")
		case <-time.After(50 * time.Millisecond):
		}
		_ = k.conn.Close()
		k.closed()
	})

	k, _ := mount(t, true)
	_, fh := k.create(1, "f", linuxRdwr)
	k.write(fh, 0, "abc")
	for _, c := range []struct {
		op   uint32
		node uint64
		body []byte
	}{
		{opLookup, 1, []byte("unterminated")},
		{opMkdir, 1, enc(uint32(0o755), uint32(0), []byte("no-nul"))},
		{opRename, 1, enc(uint64(1), "f", []byte("g"))},
		{opRename, 1, []byte{1, 2}},
		{opGetattr, 1, []byte{1, 2}},
		{opSetattr, 1, enc(uint32(attrMode))},
		{opOpen, 2, enc(uint32(0))},
		{opRead, 1, readBody(fh, 0, 8)[:20]},
		{opRead, 1, readBody(fh, 1<<63, 8)},
		{opWrite, 1, enc(fh, uint64(0), uint32(10), uint32(0), uint64(0), uint32(0), uint32(0), []byte("abc"))},
		{opWrite, 1, enc(fh, uint64(0), uint32(0xFFFFFFFF), uint32(0), uint64(0), uint32(0), uint32(0), []byte("abc"))},
		{opWrite, 1, enc(fh, uint64(0), uint32(1))},
		{opCreate, 1, enc(uint32(linuxRdwr|linuxCreat), uint32(0o644))},
		{opAccess, 1, nil},
		{opRelease, 1, nil},
		{opFsync, 1, nil},
	} {
		if code, _ := k.call(c.op, c.node, c.body); code != eINVAL {
			t.Errorf("op %d with %x: errno %d, want EINVAL", c.op, c.body, code)
		}
	}
	// A READ asking for 4 GiB gets at most what the host moves at once.
	big := make([]byte, maxIO+10)
	k.write(fh, 0, string(big))
	if got := k.read(fh, 0, 0xFFFFFFFF); len(got) != maxIO {
		t.Fatalf("read %d bytes", len(got))
	}
	// A BATCH_FORGET counting more than it carries, and an INTERRUPT, are not answered.
	k.send(frame(opBatchForget, 0, 0, enc(uint32(0xFFFFFFFF), uint32(0), uint64(2), uint64(1))))
	k.send(frame(opInterrupt, 0, 0, enc(uint64(1))))
	k.send(frame(opForget, 0, 2, nil))
	k.ok(opGetattr, 1, enc(uint32(0), uint32(0), uint64(0)))
	if got := k.read(fh, 0, 3); got != "\x00\x00\x00" {
		t.Fatalf("read %q", got)
	}
}

func TestConnections(t *testing.T) {
	dir := t.TempDir()
	l := newPipeListener()
	go Serve(l, map[string]Folder{"s": {Path: dir}, "gone": {Path: filepath.Join(dir, "missing")}})
	defer func() { _ = l.Close() }()

	first := l.dial(t, "s\n")
	first.init()
	l.dial(t, "s\n").closed() // a second connection to the same share
	first.ok(opGetattr, 1, enc(uint32(0), uint32(0), uint64(0)))

	for _, hello := range []string{"nope\n", "gone\n", "\n", string(bytes.Repeat([]byte("s"), 64)) + "\n"} {
		l.dial(t, hello).closed()
	}

	// Once the first ends, the share may be mounted again.
	_ = first.conn.Close()
	if !l.servedAgain(t) {
		t.Fatal("the share stayed taken after its connection ended")
	}
}

// servedAgain dials share s until it is served, for up to 5 seconds. A connection the host
// closes at once, while it still counts the ones that went before, is tried again.
func (l *pipeListener) servedAgain(t *testing.T) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		client, server := net.Pipe()
		l.conns <- server
		k := newKernel(t, client)
		_, err := client.Write(append([]byte("s\n"), frame(opInit, 1, 0, initBody(39))...))
		b, ok := <-k.replies
		_ = client.Close()
		if err == nil && ok && le.Uint32(b[4:]) == 0 {
			return true
		}
	}
	return false
}

// TestGreetingBound: connections that have not named their share are few; one more is closed
// at once, and a named share is served again once they go.
func TestGreetingBound(t *testing.T) {
	l := newPipeListener()
	go Serve(l, map[string]Folder{"s": {Path: t.TempDir()}})
	defer func() { _ = l.Close() }()
	var silent []*kernel
	for range maxGreeting {
		silent = append(silent, l.dial(t, ""))
	}
	client, server := net.Pipe()
	l.conns <- server
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("one connection too many was kept: %v", err)
	}
	_ = client.Close()
	for _, k := range silent {
		_ = k.conn.Close()
	}
	if !l.servedAgain(t) {
		t.Fatal("the share is not served after the silent connections went")
	}
}

// hello's deadline: a guest that says nothing is dropped. Kept short by running hello alone.
func TestHelloTimeout(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	start := time.Now()
	if _, ok := hello(server, bufio.NewReader(server)); ok || time.Since(start) < helloTimeout-time.Second {
		t.Fatalf("hello ended after %v", time.Since(start))
	}
}

func TestFilesClosedAtEnd(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := newSession(Folder{Path: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { s.serve(server, server); close(done) }()
	k := newKernel(t, client)
	k.init()
	fh := k.open(k.lookup(1, "f").node, linuxRdwr)
	s.mu.Lock()
	h, err := s.table.Handle(fh, false)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not end")
	}
	if _, err := h.file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("the file is still open: %v", err)
	}
	if _, err := s.root.Stat("f"); err == nil {
		t.Fatal("the root is still open")
	}
}

func FuzzServe(f *testing.F) {
	create := enc(uint32(linuxRdwr|linuxCreat), uint32(0o644), uint32(0), uint32(0), "x")
	f.Add(frame(opLookup, 1, 1, enc("rel")))
	f.Add(slices.Concat(frame(opCreate, 1, 1, create), frame(opWrite, 2, 1, enc(uint64(1), uint64(0), uint32(2), uint32(0), uint64(0), uint32(0), uint32(0), []byte("hi")))))
	f.Add(slices.Concat(frame(opLookup, 1, 1, enc("dir")), frame(opCreate, 2, 2, create), frame(opMkdir, 3, 2, enc(uint32(0o755), uint32(0), "m"))))
	f.Add(slices.Concat(frame(opLookup, 1, 1, enc("f")), frame(opRename, 2, 1, enc(uint64(2), "f", "y")), frame(opSetattr, 3, 2, setattrBody(attrMode|attrSize, 0, 0, 0o7777))))
	f.Add(frame(opBatchForget, 1, 0, enc(uint32(3), uint32(0), uint64(1), uint64(1))))
	f.Fuzz(func(t *testing.T, data []byte) {
		base := t.TempDir()
		share, outside := filepath.Join(base, "share"), filepath.Join(base, "outside")
		for _, d := range []string{share, outside} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { unlock(share) })
		secret := filepath.Join(outside, "secret")
		if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(share, "f"), []byte("f"), 0o644); err != nil {
			t.Fatal(err)
		}
		for name, target := range map[string]string{"rel": "../outside/secret", "dir": outside} {
			if err := os.Symlink(target, filepath.Join(share, name)); err != nil {
				t.Fatal(err)
			}
		}
		s, err := newSession(Folder{Path: share, Writable: true})
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() { s.serve(server, server); close(done) }()
		go func() { _, _ = io.Copy(io.Discard, client) }()
		_, _ = client.Write(frame(opInit, 1, 0, initBody(39)))
		_, _ = client.Write(data)
		_ = client.Close()
		<-done

		entries, _ := os.ReadDir(base)
		inside, _ := os.ReadDir(outside)
		fi, err := os.Stat(secret)
		if len(entries) != 2 || len(inside) != 1 || err != nil || fi.Mode() != 0o644 || mustRead(t, secret) != "secret" {
			t.Fatalf("the outside changed: %d entries beside the share, %d in outside, secret %v", len(entries), len(inside), fi)
		}
	})
}

// unlock gives back the permissions a guest took from its folders, so the test can remove them.
func unlock(dir string) {
	_ = os.Chmod(dir, 0o755)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			unlock(filepath.Join(dir, e.Name()))
		}
	}
}
