package share

import (
	"os"
	"syscall"
)

func attrOf(fi os.FileInfo) attr {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return attr{size: uint64(fi.Size())}
	}
	return attr{
		ino: st.Ino, size: uint64(st.Size), blocks: uint64(st.Blocks),
		atime: st.Atimespec.Sec, mtime: st.Mtimespec.Sec, ctime: st.Ctimespec.Sec,
		atimensec: uint32(st.Atimespec.Nsec), mtimensec: uint32(st.Mtimespec.Nsec), ctimensec: uint32(st.Ctimespec.Nsec),
		mode: uint32(st.Mode), nlink: uint32(st.Nlink), blksize: uint32(st.Blksize),
	}
}

func statfs(f *os.File) (kstatfs, error) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return kstatfs{}, err
	}
	return kstatfs{
		blocks: st.Blocks, bfree: st.Bfree, bavail: st.Bavail, files: st.Files, ffree: st.Ffree,
		bsize: st.Bsize, namelen: 255, frsize: st.Bsize,
	}, nil
}

// hostErrno is the host's error number as Linux numbers it. Numbers below 35 are the same on
// both but for 11; the rest that file operations return are listed, and any other is EIO.
func hostErrno(e syscall.Errno) errno {
	switch e {
	case syscall.EDEADLK:
		return eDEADLK
	case syscall.EAGAIN:
		return eAGAIN
	case syscall.ENAMETOOLONG:
		return eNAMETOOLONG
	case syscall.ENOSYS:
		return eNOSYS
	case syscall.ENOTEMPTY:
		return eNOTEMPTY
	case syscall.ELOOP:
		return eLOOP
	case syscall.EOVERFLOW:
		return eOVERFLOW
	case syscall.ENOTSUP, syscall.EOPNOTSUPP:
		return eOPNOTSUPP
	case syscall.ESTALE:
		return eSTALE
	case syscall.EDQUOT:
		return eDQUOT
	}
	if e > 0 && e < 35 {
		return errno(e)
	}
	return eIO
}
