//go:build linux || darwin

// Package tty is this process's own terminal: its size, and putting it in the state where
// every key goes through untouched, for a program elsewhere to interpret.
package tty

import "golang.org/x/sys/unix"

// Size is the terminal's size, or false when fd is not a terminal.
func Size(fd int) (rows, cols uint16, ok bool) {
	size, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0, false
	}
	return size.Row, size.Col, true
}

// Raw stops the terminal from echoing, editing lines and turning keys into signals. It returns
// what puts the terminal back as it was. When fd is not a terminal, neither does anything.
func Raw(fd int) (restore func()) {
	was, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return func() {}
	}
	raw := *was
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	_ = unix.IoctlSetTermios(fd, setTermios, &raw)
	return func() { _ = unix.IoctlSetTermios(fd, setTermios, was) }
}
