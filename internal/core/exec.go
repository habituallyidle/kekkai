package core

import "fmt"

// Bounds of one exec call. They are part of the contract with the guest.
const (
	MaxOutputBytes     = 1 << 20
	MaxStdinBytes      = 1 << 20
	MaxFileBytes       = 8 << 20
	DefaultExecSeconds = 60
	MaxExecSeconds     = 600
)

// ExecRequest runs one program. There is no shell: callers pass ["sh","-c",...] themselves.
// Root runs it as the sandbox's root instead of its unprivileged user: for the host that owns
// the sandbox, as the workload's Root is, not for a program inside it.
type ExecRequest struct {
	Argv           []string          `json:"argv"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Stdin          string            `json:"stdin,omitempty"`
	TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
	Root           bool              `json:"root,omitempty"`
}

type ExecResult struct {
	// ExitCode is nil when the program was killed.
	ExitCode  *int   `json:"exitCode"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timedOut"`
}

// Normalize checks a request and fills the default timeout.
func (r ExecRequest) Normalize() (ExecRequest, error) {
	switch {
	case len(r.Argv) == 0 || r.Argv[0] == "":
		return r, fmt.Errorf("%w: argv is empty", ErrInvalid)
	case len(r.Stdin) > MaxStdinBytes:
		return r, fmt.Errorf("%w: stdin is larger than %d bytes", ErrInvalid, MaxStdinBytes)
	case r.TimeoutSeconds < 0 || r.TimeoutSeconds > MaxExecSeconds:
		return r, fmt.Errorf("%w: timeoutSeconds must be 0..%d", ErrInvalid, MaxExecSeconds)
	case r.Cwd != "" && r.Cwd[0] != '/':
		return r, fmt.Errorf("%w: cwd must be absolute", ErrInvalid)
	}
	if r.TimeoutSeconds == 0 {
		r.TimeoutSeconds = DefaultExecSeconds
	}
	return r, nil
}

// Workload is the program a sandbox boots into: the agent it exists to run. It runs as the
// unprivileged user, or as root inside the sandbox when Root is set, with no time limit; its output goes to the sandbox's log; when it exits,
// the sandbox ends.
// WorkloadGraceSeconds is how long a workload has to exit after it is told (SIGTERM) that its
// sandbox is being stopped.
const WorkloadGraceSeconds = 10

type Workload struct {
	Argv []string          `json:"argv"`
	Cwd  string            `json:"cwd,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
	Root bool              `json:"root,omitempty"`
}

// TerminalRequest runs one program on a terminal of its own inside the sandbox, for a person
// (or a program that wants one) on the other end of a stream. It has no time limit and no
// bound on what it prints: it ends when the program does, or when the stream closes, which
// the program hears as a hang-up.
type TerminalRequest struct {
	Argv []string `json:"argv"`
	// Term is the kind of terminal on the other end, the program's TERM.
	Term string `json:"term,omitempty"`
	Rows uint16 `json:"rows,omitempty"`
	Cols uint16 `json:"cols,omitempty"`
}

// Normalize checks a request and fills in a terminal of 24 by 80 that understands the usual.
func (r TerminalRequest) Normalize() (TerminalRequest, error) {
	if len(r.Argv) == 0 || r.Argv[0] == "" {
		return r, fmt.Errorf("%w: argv is empty", ErrInvalid)
	}
	if r.Term == "" {
		r.Term = "xterm-256color"
	}
	if r.Rows == 0 || r.Cols == 0 {
		r.Rows, r.Cols = 24, 80
	}
	return r, nil
}

// A terminal's stream is frames in both directions: one byte of kind, four of length (big
// endian), then that many bytes. Toward the sandbox: TerminalData is what was typed, and
// TerminalResize is the new size, rows then columns, two bytes each. From the sandbox:
// TerminalData is what the program printed, and TerminalExit, the last frame, is its exit code
// in four bytes: 128 plus the signal's number when a signal ended it, as a shell reports it.
const (
	TerminalData   = 0
	TerminalResize = 1
	TerminalExit   = 2
	// MaxTerminalFrame bounds one frame's payload.
	MaxTerminalFrame = 64 << 10
)
