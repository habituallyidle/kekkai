package share

import (
	"errors"
	"io"
	"math"
	"os"
	"syscall"
	"time"
)

// errNoReply marks a request the kernel expects no answer to.
var errNoReply = errors.New("no reply")

// handle answers one request: the reply's payload, or why it failed.
func (s *session) handle(r request) ([]byte, error) {
	d := &decoder{b: r.body}
	switch r.op {
	case opLookup:
		return s.lookup(r, d)
	case opForget:
		n := d.u64()
		if !d.bad {
			s.mu.Lock()
			s.table.Forget(r.node, n)
			s.mu.Unlock()
		}
		return nil, errNoReply
	case opBatchForget:
		count, _ := d.u32(), d.u32()
		s.mu.Lock()
		for i := uint32(0); i < count; i++ {
			node, n := d.u64(), d.u64()
			if d.bad {
				break
			}
			s.table.Forget(node, n)
		}
		s.mu.Unlock()
		return nil, errNoReply
	case opInterrupt:
		return nil, errNoReply
	case opGetattr:
		return s.getattr(r, d)
	case opSetattr:
		return s.setattr(r, d)
	case opReadlink:
		path, err := s.path(r.node)
		if err != nil {
			return nil, err
		}
		target, err := s.root.Readlink(path)
		return []byte(target), err
	case opMkdir:
		return s.mkdir(r, d)
	case opCreate:
		return s.create(r, d)
	case opOpen:
		return s.open(r, d)
	case opRead:
		return s.read(d)
	case opWrite:
		return s.write(d)
	case opFsync:
		h, err := s.file(d.u64(), false, d)
		if err != nil {
			return nil, err
		}
		return nil, h.Sync()
	case opRelease, opReleasedir:
		fh := d.u64()
		if d.bad {
			return nil, eINVAL
		}
		s.mu.Lock()
		h, err := s.table.Release(fh)
		if err == nil {
			s.listed -= h.size
		}
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		h.close()
		return nil, nil
	case opOpendir:
		return s.opendir(r)
	case opReaddir:
		return s.readdir(d)
	case opStatfs:
		return s.statfs()
	case opAccess:
		return nil, s.access(r, d)
	case opUnlink, opRmdir:
		return nil, s.remove(r, d)
	case opRename:
		return nil, s.rename(r, d)
	case opFlush, opFsyncdir, opDestroy:
		return nil, nil
	case opInit:
		return nil, eINVAL
	case opSymlink, opLink, opMknod:
		return nil, ePERM // a guest plants no links or special files in a host folder
	}
	return nil, eNOSYS
}

func (s *session) path(node uint64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.table.Path(node)
}

// file is the open file a handle holds, refusing a directory's handle.
func (s *session) file(fh uint64, write bool, d *decoder) (*os.File, error) {
	if d.bad {
		return nil, eINVAL
	}
	s.mu.Lock()
	h, err := s.table.Handle(fh, write)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if h.file == nil {
		return nil, eISDIR
	}
	return h.file, nil
}

// child is the path of the name a request carries, in the folder its node names. The caller
// holds s.mu.
func (s *session) child(r request, d *decoder) (string, error) {
	name := d.name()
	if d.bad {
		return "", eINVAL
	}
	return s.table.Child(r.node, name)
}

// remember tells the table the kernel now holds path, and answers with its entry. The caller
// holds s.mu.
func (s *session) remember(r request, path string, fi os.FileInfo) ([]byte, error) {
	node, err := s.table.Remember(path)
	if err != nil {
		return nil, err
	}
	return entryOut(node, fi, r), nil
}

// lookup holds the table from making the path to remembering it, so a rename between cannot
// leave the node naming a path the file has left.
func (s *session) lookup(r request, d *decoder) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.child(r, d)
	if err != nil {
		return nil, err
	}
	fi, err := s.root.Lstat(path)
	if err != nil {
		return nil, err
	}
	return s.remember(r, path, fi)
}

func (s *session) getattr(r request, d *decoder) ([]byte, error) {
	flags, _, fh := d.u32(), d.u32(), d.u64()
	if d.bad {
		return nil, eINVAL
	}
	// An open file is asked through its handle: it may have been removed since it was opened.
	if flags&getattrFH != 0 {
		if f, err := s.file(fh, false, d); err == nil {
			fi, err := f.Stat()
			if err != nil {
				return nil, err
			}
			return attrOut(fi, r), nil
		}
	}
	path, err := s.path(r.node)
	if err != nil {
		return nil, err
	}
	fi, err := s.root.Lstat(path)
	if err != nil {
		return nil, err
	}
	return attrOut(fi, r), nil
}

func (s *session) setattr(r request, d *decoder) ([]byte, error) {
	valid, _, fh, size, _ := d.u32(), d.u32(), d.u64(), d.u64(), d.u64()
	atime, mtime, _ := d.u64(), d.u64(), d.u64()
	atimensec, mtimensec, _, mode := d.u32(), d.u32(), d.u32(), d.u32()
	switch {
	case d.bad || size > math.MaxInt64 || atime > math.MaxInt64 || mtime > math.MaxInt64:
		return nil, eINVAL
	case valid&(attrUID|attrGID) != 0:
		return nil, ePERM // the guest's owners are not the host's
	}
	s.mu.Lock()
	err := s.table.Writable()
	path, pathErr := s.table.Path(r.node)
	var f *os.File
	if err == nil && valid&attrFH != 0 {
		var h *handle
		if h, err = s.table.Handle(fh, valid&attrSize != 0); err == nil {
			f = h.file
		}
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// Only a size can be set through a handle alone; the rest needs the file's path.
	if pathErr != nil && (f == nil || valid&(attrMode|attrAtime|attrMtime|attrAtimeNow|attrMtimeNow) != 0) {
		return nil, pathErr
	}
	if valid&attrMode != 0 {
		if err := s.root.Chmod(path, os.FileMode(mode&0o777)); err != nil {
			return nil, err
		}
	}
	if valid&attrSize != 0 {
		if err := s.truncate(f, path, int64(size)); err != nil {
			return nil, err
		}
	}
	if valid&(attrAtime|attrMtime|attrAtimeNow|attrMtimeNow) != 0 {
		var at, mt time.Time // a zero time leaves the file's unchanged
		if valid&(attrAtime|attrAtimeNow) != 0 {
			at = when(valid&attrAtimeNow != 0, atime, atimensec)
		}
		if valid&(attrMtime|attrMtimeNow) != 0 {
			mt = when(valid&attrMtimeNow != 0, mtime, mtimensec)
		}
		if err := s.root.Chtimes(path, at, mt); err != nil {
			return nil, err
		}
	}
	var fi os.FileInfo
	if f != nil {
		fi, err = f.Stat()
	} else {
		fi, err = s.root.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	return attrOut(fi, r), nil
}

func when(now bool, sec uint64, nsec uint32) time.Time {
	if now {
		return time.Now()
	}
	return time.Unix(int64(sec), int64(nsec))
}

// truncate sets a file's size, through its handle when the kernel named one.
func (s *session) truncate(f *os.File, path string, size int64) error {
	if f != nil {
		return f.Truncate(size)
	}
	f, err := s.openRegular(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Truncate(size)
}

// openRegular opens a regular file and refuses anything else. A FIFO, socket or device could
// block the host or do something on open, so the name is checked before opening it, without
// waiting, and the file opened is checked again in case the name changed between.
func (s *session) openRegular(path string, flags int, perm os.FileMode) (*os.File, error) {
	if fi, err := s.root.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, notRegular(fi)
	} else if err != nil && flags&os.O_CREATE == 0 {
		return nil, err
	}
	f, err := s.root.OpenFile(path, flags|syscall.O_NONBLOCK, perm)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = notRegular(fi)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func notRegular(fi os.FileInfo) error {
	if fi.IsDir() {
		return eISDIR
	}
	return eACCES
}

// openFlags turns the guest's open flags into the host's, keeping only an access mode, O_TRUNC
// and O_APPEND (and O_CREAT and O_EXCL for create). Truncating counts as writing.
func openFlags(linux uint32, create bool) (host int, write, appending bool, err error) {
	switch linux & linuxAccmode {
	case 0:
		host = os.O_RDONLY
	case linuxWronly:
		host = os.O_WRONLY
	case linuxRdwr:
		host = os.O_RDWR
	default:
		return 0, false, false, eINVAL
	}
	write = host != os.O_RDONLY || linux&linuxTrunc != 0
	if linux&linuxTrunc != 0 {
		host |= os.O_TRUNC
	}
	if appending = linux&linuxAppend != 0; appending {
		host |= os.O_APPEND
	}
	if create {
		host |= os.O_CREATE
		if linux&linuxExcl != 0 {
			host |= os.O_EXCL
		}
	}
	return host, write, appending, nil
}

func (s *session) mkdir(r request, d *decoder) ([]byte, error) {
	mode, _ := d.u32(), d.u32()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.table.Writable(); err != nil {
		return nil, err
	}
	path, err := s.child(r, d)
	if err != nil {
		return nil, err
	}
	if err := s.root.Mkdir(path, os.FileMode(mode&0o777)); err != nil {
		return nil, err
	}
	fi, err := s.root.Lstat(path)
	if err != nil {
		return nil, err
	}
	return s.remember(r, path, fi)
}

func (s *session) create(r request, d *decoder) ([]byte, error) {
	flags, mode, _, _ := d.u32(), d.u32(), d.u32(), d.u32()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.table.Writable(); err != nil {
		return nil, err
	}
	path, err := s.child(r, d)
	if err != nil {
		return nil, err
	}
	host, _, appending, err := openFlags(flags, true)
	if err != nil {
		return nil, err
	}
	f, err := s.openRegular(path, host, os.FileMode(mode&0o777))
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	var fh uint64
	if err == nil {
		fh, err = s.table.Hold(&handle{file: f, append: appending}, host&(os.O_WRONLY|os.O_RDWR) != 0)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	entry, err := s.remember(r, path, fi)
	if err != nil {
		_, _ = s.table.Release(fh)
		_ = f.Close()
		return nil, err
	}
	return append(entry, openOut(fh)...), nil
}

func (s *session) open(r request, d *decoder) ([]byte, error) {
	flags, _ := d.u32(), d.u32()
	if d.bad {
		return nil, eINVAL
	}
	host, write, appending, err := openFlags(flags&^(linuxCreat|linuxExcl), false)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	path, err := s.table.Path(r.node)
	if err == nil && write {
		err = s.table.Writable()
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	f, err := s.openRegular(path, host, 0)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	fh, err := s.table.Hold(&handle{file: f, append: appending}, host&(os.O_WRONLY|os.O_RDWR) != 0)
	s.mu.Unlock()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return openOut(fh), nil
}

// readIn reads a struct fuse_read_in, which READ and READDIR share: the handle, where to start
// and how much the guest takes, at most maxIO.
func readIn(d *decoder) (fh uint64, offset uint64, size int) {
	fh, offset, n := d.u64(), d.u64(), d.u32()
	d.take(20) // read_flags, lock_owner, flags, padding
	return fh, offset, int(min(n, maxIO))
}

func (s *session) read(d *decoder) ([]byte, error) {
	fh, offset, size := readIn(d)
	if offset > math.MaxInt64 {
		return nil, eINVAL
	}
	f, err := s.file(fh, false, d)
	if err != nil {
		return nil, err
	}
	b := make([]byte, size)
	n, err := f.ReadAt(b, int64(offset))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b[:n], nil
}

func (s *session) write(d *decoder) ([]byte, error) {
	fh, offset, size := d.u64(), d.u64(), d.u32()
	d.take(20) // write_flags, lock_owner, flags, padding
	if d.bad || uint64(len(d.b)) != uint64(size) || offset > math.MaxInt64 {
		return nil, eINVAL
	}
	s.mu.Lock()
	h, err := s.table.Handle(fh, true)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if h.file == nil {
		return nil, eISDIR
	}
	var n int
	if h.append {
		n, err = h.file.Write(d.b) // O_APPEND puts it at the end, wherever the guest thinks that is
	} else {
		n, err = h.file.WriteAt(d.b, int64(offset))
	}
	if err != nil {
		return nil, err
	}
	return le.AppendUint32(le.AppendUint32(nil, uint32(n)), 0), nil // struct fuse_write_out
}

// opendir reads the directory's listing once; READDIR then answers from it.
func (s *session) opendir(r request) ([]byte, error) {
	path, err := s.path(r.node)
	if err != nil {
		return nil, err
	}
	f, err := s.root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := &handle{}
	for {
		entries, err := f.ReadDir(256)
		if err == io.EOF {
			break
		} else if err != nil {
			s.unlist(h.size)
			return nil, err
		}
		size := 0
		for _, e := range entries {
			size += direntSize + len(e.Name())
		}
		if !s.list(size) {
			s.unlist(h.size)
			return nil, eNOMEM
		}
		h.size += size
		for _, e := range entries {
			fi, err := e.Info()
			if err != nil {
				continue // gone since it was listed
			}
			a := attrOf(fi)
			h.dir = append(h.dir, dirent{name: e.Name(), ino: a.ino, typ: (a.mode & modeType) >> 12})
		}
	}
	s.mu.Lock()
	fh, err := s.table.Hold(h, false)
	if err != nil {
		s.listed -= h.size
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return openOut(fh), nil
}

// list counts size bytes of listings against maxListing, if they fit.
func (s *session) list(size int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listed+size > maxListing {
		return false
	}
	s.listed += size
	return true
}

func (s *session) unlist(size int) {
	s.mu.Lock()
	s.listed -= size
	s.mu.Unlock()
}

// readdir answers from a directory's listing, from the entry the offset counts to, as many
// entries as fit. Each entry's offset is the next one's index.
func (s *session) readdir(d *decoder) ([]byte, error) {
	fh, offset, size := readIn(d)
	if d.bad {
		return nil, eINVAL
	}
	s.mu.Lock()
	h, err := s.table.Handle(fh, false)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if h.file != nil {
		return nil, eNOTDIR
	}
	var b []byte
	for i := offset; i < uint64(len(h.dir)); i++ {
		e := h.dir[i]
		n := (direntSize + len(e.name) + 7) &^ 7
		if len(b)+n > size {
			break
		}
		b = le.AppendUint64(b, e.ino)
		b = le.AppendUint64(b, i+1)
		b = le.AppendUint32(b, uint32(len(e.name)))
		b = le.AppendUint32(b, e.typ)
		b = append(b, e.name...)
		b = append(b, make([]byte, n-direntSize-len(e.name))...)
	}
	return b, nil
}

func (s *session) statfs() ([]byte, error) {
	f, err := s.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := statfs(f)
	if err != nil {
		return nil, err
	}
	return st.out(), nil
}

// kstatfs is a struct fuse_kstatfs.
type kstatfs struct {
	blocks, bfree, bavail, files, ffree uint64
	bsize, namelen, frsize              uint32
}

func (k kstatfs) out() []byte {
	b := make([]byte, 0, 80)
	for _, v := range []uint64{k.blocks, k.bfree, k.bavail, k.files, k.ffree} {
		b = le.AppendUint64(b, v)
	}
	for _, v := range []uint32{k.bsize, k.namelen, k.frsize} {
		b = le.AppendUint32(b, v)
	}
	return append(b, make([]byte, 80-len(b))...)
}

// access allows what the host would; the host decides each request when it comes. Only writing
// to a read-only share is refused up front.
func (s *session) access(r request, d *decoder) error {
	mask, _ := d.u32(), d.u32()
	if d.bad {
		return eINVAL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.table.Path(r.node); err != nil {
		return err
	}
	if mask&accessWrite != 0 {
		return s.table.Writable()
	}
	return nil
}

// remove answers UNLINK, which removes anything but a directory, and RMDIR, which removes only
// a directory.
func (s *session) remove(r request, d *decoder) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.table.Writable(); err != nil {
		return err
	}
	path, err := s.child(r, d)
	if err != nil {
		return err
	}
	fi, err := s.root.Lstat(path)
	switch {
	case err != nil:
		return err
	case r.op == opUnlink && fi.IsDir():
		return eISDIR
	case r.op == opRmdir && !fi.IsDir():
		return eNOTDIR
	}
	if err := s.root.Remove(path); err != nil {
		return err
	}
	s.table.Removed(path)
	return nil
}

func (s *session) rename(r request, d *decoder) error {
	newdir := d.u64()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.table.Writable(); err != nil {
		return err
	}
	from, err := s.child(r, d)
	if err != nil {
		return err
	}
	to, err := s.child(request{node: newdir}, d)
	if err != nil {
		return err
	}
	if err := s.root.Rename(from, to); err != nil {
		return err
	}
	s.table.Moved(from, to)
	return nil
}
