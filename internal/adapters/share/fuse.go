package share

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"syscall"

	"github.com/habituallyidle/kekkai/internal/core"
)

// The FUSE protocol as the guest's kernel speaks it (include/uapi/linux/fuse.h, protocol 7.39).
// Every number here is Linux's, whatever the host is: open flags, error numbers and file types
// are the guest's, and the host's own are converted to them.

var le = binary.LittleEndian

const (
	opLookup      = 1
	opForget      = 2
	opGetattr     = 3
	opSetattr     = 4
	opReadlink    = 5
	opSymlink     = 6
	opMknod       = 8
	opMkdir       = 9
	opUnlink      = 10
	opRmdir       = 11
	opRename      = 12
	opLink        = 13
	opOpen        = 14
	opRead        = 15
	opWrite       = 16
	opStatfs      = 17
	opRelease     = 18
	opFsync       = 20
	opFlush       = 25
	opInit        = 26
	opOpendir     = 27
	opReaddir     = 28
	opReleasedir  = 29
	opFsyncdir    = 30
	opAccess      = 34
	opCreate      = 35
	opInterrupt   = 36
	opDestroy     = 38
	opBatchForget = 42
)

const (
	inHeaderSize  = 40 // struct fuse_in_header
	outHeaderSize = 16 // struct fuse_out_header
	direntSize    = 24 // struct fuse_dirent, without its name

	// The protocol this host speaks: 7.31 has everything it uses, and from 7.23 on every struct
	// it reads or writes has the layout it expects.
	kernelMajor = 7
	oldestMinor = 23
	newestMinor = 31

	initAsyncRead      = 1 << 0
	initBigWrites      = 1 << 5
	initParallelDirops = 1 << 18

	getattrFH = 1 << 0 // FUSE_GETATTR_FH

	attrMode     = 1 << 0 // FATTR_*
	attrUID      = 1 << 1
	attrGID      = 1 << 2
	attrSize     = 1 << 3
	attrAtime    = 1 << 4
	attrMtime    = 1 << 5
	attrFH       = 1 << 6
	attrAtimeNow = 1 << 7
	attrMtimeNow = 1 << 8

	linuxAccmode = 0o3 // open(2) flags on Linux
	linuxWronly  = 0o1
	linuxRdwr    = 0o2
	linuxCreat   = 0o100
	linuxExcl    = 0o200
	linuxTrunc   = 0o1000
	linuxAppend  = 0o2000

	accessWrite = 2 // W_OK

	modeType = 0o170000 // S_IFMT, the same on Linux and the hosts this builds for
)

// errno is an error number of Linux, as a reply carries it.
type errno int32

func (e errno) Error() string { return "errno " + strconv.Itoa(int(e)) }

const (
	ePERM        errno = 1
	eIO          errno = 5
	eBADF        errno = 9
	eAGAIN       errno = 11
	eNOMEM       errno = 12
	eACCES       errno = 13
	eNOTDIR      errno = 20
	eISDIR       errno = 21
	eINVAL       errno = 22
	eNFILE       errno = 23
	eROFS        errno = 30
	eDEADLK      errno = 35
	eNAMETOOLONG errno = 36
	eNOSYS       errno = 38
	eNOTEMPTY    errno = 39
	eLOOP        errno = 40
	eOVERFLOW    errno = 75
	eOPNOTSUPP   errno = 95
	eSTALE       errno = 116
	eDQUOT       errno = 122
)

// errnoOf is the error number a reply carries for err. It never says more than the number: no
// host path and no message reaches the guest.
func errnoOf(err error) errno {
	var e errno
	var host syscall.Errno
	var path *os.PathError
	switch {
	case errors.As(err, &e):
		return e
	case errors.Is(err, core.ErrStale):
		return eSTALE
	case errors.Is(err, core.ErrReadOnly):
		return eROFS
	case errors.Is(err, core.ErrTooMany):
		return eNFILE
	case errors.Is(err, core.ErrName):
		return eINVAL
	case errors.Is(err, core.ErrTooLong):
		return eNAMETOOLONG
	case errors.As(err, &host):
		return hostErrno(host)
	case errors.Is(err, os.ErrClosed):
		return eBADF
	case errors.As(err, &path):
		return eACCES // os.Root refused a path that leads out of the folder
	}
	return eIO
}

// request is one frame from the guest's kernel.
type request struct {
	op       uint32
	unique   uint64
	node     uint64
	uid, gid uint32
	body     []byte
}

// decoder reads a request's body. A read past its end marks it bad and reads zeros, so an op
// reads all its fields and checks once.
type decoder struct {
	b   []byte
	bad bool
}

func (d *decoder) take(n int) []byte {
	if d.bad || len(d.b) < n {
		d.bad = true
		return make([]byte, n)
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}

func (d *decoder) u32() uint32 { return le.Uint32(d.take(4)) }
func (d *decoder) u64() uint64 { return le.Uint64(d.take(8)) }

// name reads a NUL-terminated name.
func (d *decoder) name() string {
	i := bytes.IndexByte(d.b, 0)
	if d.bad || i < 0 {
		d.bad = true
		return ""
	}
	name := string(d.b[:i])
	d.b = d.b[i+1:]
	return name
}

// attr is what a reply tells of a file; its owner is whoever asks.
type attr struct {
	ino, size, blocks               uint64
	atime, mtime, ctime             int64
	atimensec, mtimensec, ctimensec uint32
	mode, nlink, blksize            uint32
}

// appendAttr appends a struct fuse_attr. Only the type and permission bits of the mode are
// shown: a setuid or setgid bit of the host means nothing in the guest.
func appendAttr(b []byte, a attr, r request) []byte {
	for _, v := range []uint64{a.ino, a.size, a.blocks, uint64(a.atime), uint64(a.mtime), uint64(a.ctime)} {
		b = le.AppendUint64(b, v)
	}
	mode := a.mode & (modeType | 0o777)
	for _, v := range []uint32{a.atimensec, a.mtimensec, a.ctimensec, mode, a.nlink, r.uid, r.gid, 0, a.blksize, 0} {
		b = le.AppendUint32(b, v)
	}
	return b
}

// entryOut is a struct fuse_entry_out. Names and attributes are kept a second: other programs
// on the host may change the folder.
func entryOut(node uint64, fi os.FileInfo, r request) []byte {
	b := make([]byte, 0, 128)
	for _, v := range []uint64{node, 0, 1, 1, 0} { // nodeid, generation, entry_valid, attr_valid, both nsec
		b = le.AppendUint64(b, v)
	}
	return appendAttr(b, attrOf(fi), r)
}

// attrOut is a struct fuse_attr_out.
func attrOut(fi os.FileInfo, r request) []byte {
	b := le.AppendUint64(make([]byte, 0, 104), 1) // attr_valid
	b = le.AppendUint64(b, 0)                     // attr_valid_nsec, dummy
	return appendAttr(b, attrOf(fi), r)
}

// openOut is a struct fuse_open_out without flags, so the guest drops its cached pages on each
// open and sees what others wrote since.
func openOut(handle uint64) []byte {
	return le.AppendUint64(le.AppendUint64(make([]byte, 0, 16), handle), 0)
}
