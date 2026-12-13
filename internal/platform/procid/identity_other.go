//go:build !linux

package procid

import (
	"os/exec"
	"strconv"
	"strings"
)

// identity asks ps for the state and start time. Used on development machines only.
func identity(pid int) (string, bool) {
	out, err := exec.Command("ps", "-o", "stat=,lstart=", "-p", strconv.Itoa(pid)).Output()
	text := strings.TrimSpace(string(out))
	if err != nil || text == "" || strings.HasPrefix(text, "Z") {
		return "", false
	}
	if i := strings.IndexByte(text, ' '); i > 0 {
		return strings.TrimSpace(text[i:]), true
	}
	return "", false
}
