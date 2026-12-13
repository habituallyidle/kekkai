package guest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync"

	"github.com/habituallyidle/kekkai/internal/core"
)

// maxLogBytes bounds what one boot's workload may write to the sandbox's log, which the host
// keeps on its own disk.
const maxLogBytes = 16 << 20

// bounded passes writes through until its allowance is spent, then says so once and drops the rest.
type bounded struct {
	mu   sync.Mutex
	out  io.Writer
	left int
}

func (b *bounded) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.left > len(p):
		b.left -= len(p)
		_, _ = b.out.Write(p)
	case b.left > 0:
		_, _ = b.out.Write(p[:b.left])
		_, _ = io.WriteString(b.out, "\nkekkai: log limit reached, further output dropped\n")
		b.left = 0
	}
	return len(p), nil // never block or fail the workload over its log
}

// workload starts the program this sandbox exists to run. It can be started once per boot. Its
// output goes to the agent's own output, which is the sandbox's log; when it exits the sandbox
// ends.
func (s *server) workload(w http.ResponseWriter, r *http.Request) {
	var load core.Workload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, core.MaxWorkloadBytes)).Decode(&load); err != nil || len(load.Argv) == 0 || load.Argv[0] == "" {
		writeJSON(w, 400, map[string]string{"error": "workload needs argv"})
		return
	}
	s.once.Lock()
	defer s.once.Unlock()
	if s.started {
		writeJSON(w, 409, map[string]string{"error": "the workload was already started"})
		return
	}
	if !s.given {
		writeJSON(w, 409, map[string]string{"error": notGiven})
		return
	}
	log := &bounded{out: os.Stdout, left: maxLogBytes}
	cmd := &exec.Cmd{Path: locate(load.Argv[0], s.cfg), Args: load.Argv, Dir: s.cfg.dir(load.Cwd), Env: environment(s.cfg, s.env, load.Env), Stdout: log, Stderr: log}
	user := s.cfg
	if load.Root {
		user.UID = -1 // the agent's own: root inside the sandbox
	}
	cmd.SysProcAttr = procAttr(user)
	if err := cmd.Start(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "cannot start the workload: " + err.Error()})
		return
	}
	s.started, s.running = true, cmd.Process
	go func() {
		_ = cmd.Wait()
		s.once.Lock()
		s.running = nil
		s.once.Unlock()
		fmt.Printf("kekkai: workload exited: code %d\n", cmd.ProcessState.ExitCode())
		if s.cfg.Shutdown != nil {
			s.cfg.Shutdown()
		}
	}()
	writeJSON(w, 200, map[string]bool{"ok": true})
}
