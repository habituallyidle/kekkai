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
		atime: st.Atim.Sec, mtime: st.Mtim.Sec, ctime: st.Ctim.Sec,
		atimensec: uint32(st.Atim.Nsec), mtimensec: uint32(st.Mtim.Nsec), ctimensec: uint32(st.Ctim.Nsec),
		mode: st.Mode, nlink: uint32(st.Nlink), blksize: uint32(st.Blksize),
	}
}

func statfs(f *os.File) (kstatfs, error) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return kstatfs{}, err
	}
	return kstatfs{
		blocks: st.Blocks, bfree: st.Bfree, bavail: st.Bavail, files: st.Files, ffree: st.Ffree,
		bsize: uint32(st.Bsize), namelen: uint32(st.Namelen), frsize: uint32(st.Frsize),
	}, nil
}

// hostErrno is the host's error number as Linux numbers it: the same.
func hostErrno(e syscall.Errno) errno { return errno(e) }
