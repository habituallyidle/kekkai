//go:build !linux

// Package jail confines a virtual machine monitor without root. It needs Linux.
package jail

import "errors"

const (
	Binary = "/vmm"
	Kernel = "/vmlinux"
	Run    = "/run"
)

func Enter(string, string, string, []string, []string) error {
	return errors.New("the jail needs Linux")
}
