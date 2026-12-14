// kekkai runs sandboxes. There is no daemon: each command takes the data directory's lock,
// reads the journal, does one thing and exits, and each running sandbox has a small supervisor
// process of its own (kekkai supervise) that lives exactly as long as its VM. kekkai mcp serves
// for as long as it is let, taking the lock for each change.
//
//	kekkai -dir DIR init [options]      configure a host (see init -h)
//	kekkai -dir DIR create ID [-env NAME]... [SPEC]
//	                                    SPEC is JSON, or read from standard input; -env adds this
//	                                    command's own variable NAME to the spec's env
//	kekkai -dir DIR start|stop|sleep|destroy|get ID
//	kekkai -dir DIR list
//	kekkai -dir DIR log ID [OFFSET]
//	kekkai -dir DIR exec ID -- PROGRAM [ARGS]
//	kekkai -dir DIR shell ID [-- PROGRAM [ARGS]]   a terminal in the sandbox; PROGRAM defaults to sh
//	kekkai -dir DIR connect ID [-start] [-wait DURATION] PORT   a port of the sandbox's loopback on standard input and output
//	kekkai -dir DIR mcp -policy FILE ...  the sandboxes a policy allows, for agents (see mcp.go)
//	kekkai -dir DIR tick                expire and repair, which every command that changes anything does first
//
// Every command prints JSON. On failure it prints {"error", "code"} and exits 1. DIR defaults
// to $KEKKAI_DIR. shell is the exception once its program runs: what it prints is the program's
// and its exit code is the program's.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/habituallyidle/kekkai/internal/adapters/firecracker"
	"github.com/habituallyidle/kekkai/internal/adapters/fsjournal"
	"github.com/habituallyidle/kekkai/internal/adapters/guestrpc"
	"github.com/habituallyidle/kekkai/internal/adapters/httpapi"
	"github.com/habituallyidle/kekkai/internal/adapters/local"
	"github.com/habituallyidle/kekkai/internal/adapters/share"
	"github.com/habituallyidle/kekkai/internal/app"
	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/platform/filelock"
	"github.com/habituallyidle/kekkai/internal/platform/jail"
	"github.com/habituallyidle/kekkai/internal/platform/procid"
	"github.com/habituallyidle/kekkai/internal/ports"
)

// config is a host, as kekkai init wrote it to DIR/kekkai.json.
type config struct {
	Driver          string            `json:"driver"`
	Kernel          string            `json:"kernel,omitempty"`
	Firecracker     string            `json:"firecracker,omitempty"`
	Guest           string            `json:"guest,omitempty"`
	MemoryMiB       int               `json:"memoryMiB"`
	Slots           int               `json:"slots"`
	MaxSandboxMiB   int               `json:"maxSandboxMiB"`
	MaxSandboxVCPUs int               `json:"maxSandboxVCPUs"`
	Jail            bool              `json:"jail"`
	Limits          string            `json:"limits"` // user, system or off
	Services        map[string]string `json:"services,omitempty"`
	Shares          map[string]string `json:"shares,omitempty"` // name to an absolute directory
}

// host is what a driver provides: disks, machines, and a way to reach each guest.
type host interface {
	ports.Disks
	ports.Machines
	Dial(ctx context.Context, id core.ID) (net.Conn, error)
}

type wallClock struct{}

func (wallClock) Now() int64 { return time.Now().Unix() }

// env is one invocation's view of a host.
type env struct {
	dir    string
	cfg    config
	host   host
	limits core.Limits
}

func (e env) sandbox(id core.ID) string { return filepath.Join(e.dir, "sandboxes", string(id)) }

func (c config) open(dir string) (host, error) {
	switch c.Driver {
	case "firecracker":
		fc := firecracker.Config{Root: filepath.Join(dir, "sandboxes"), Images: filepath.Join(dir, "images"), Volumes: filepath.Join(dir, "volumes"), Kernel: c.Kernel, Binary: c.Firecracker, Services: c.Services}
		if c.Limits != "off" {
			fc.Scope = c.Limits
		}
		if c.Jail {
			self, err := os.Executable()
			if err != nil {
				return nil, err
			}
			fc.Jail = []string{self, "jail"}
		}
		return firecracker.New(fc)
	case "local":
		return local.New(filepath.Join(dir, "sandboxes"), c.Guest)
	}
	return nil, fmt.Errorf("unknown driver %q", c.Driver)
}

func load(dir string) (env, error) {
	data, err := os.ReadFile(filepath.Join(dir, "kekkai.json"))
	if err != nil {
		return env{}, fmt.Errorf("%s is not a configured host: run kekkai init (%w)", dir, err)
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return env{}, fmt.Errorf("kekkai.json: %w", err)
	}
	h, err := cfg.open(dir)
	if err != nil {
		return env{}, err
	}
	names := make([]string, 0, len(cfg.Services))
	for name := range cfg.Services {
		names = append(names, name)
	}
	offered, _ := core.NormalizeServices(names)
	shares := make([]string, 0, len(cfg.Shares))
	for name := range cfg.Shares {
		shares = append(shares, name)
	}
	sort.Strings(shares)
	limits := core.Limits{MemMiB: cfg.MemoryMiB, Slots: cfg.Slots, MaxVCPUs: cfg.MaxSandboxVCPUs, MaxMemMiB: cfg.MaxSandboxMiB, Suspend: cfg.Driver == "firecracker", Services: offered, Shares: strings.Join(shares, ",")}
	return env{dir: dir, cfg: cfg, host: h, limits: limits}, nil
}

// service opens the application over the journal. With write, the caller holds the lock and
// machines are supervised; without, nothing is changed and nothing is started.
func (e env) service(write bool) (*app.Service, error) {
	var machines ports.Machines = e.host
	if write {
		machines = supervised{e.host, e}
	}
	return app.New(e.limits, fsjournal.New(filepath.Join(e.dir, "journal.json")), e.host, machines, guestrpc.New(e.host.Dial), wallClock{})
}

// locked runs one change as the only writer of the data directory.
func (e env) locked(change func(*app.Service) error) error {
	release, err := filelock.Acquire(filepath.Join(e.dir, "lock"))
	if err != nil {
		return err
	}
	defer release()
	// A command interrupted midway would leave a VM half set up; let it finish instead. The
	// signals are caught, not ignored: ignoring is inherited, and a VM must still die when told.
	// They are let go after the change, for a process that does more than one (kekkai mcp).
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(caught)
	svc, err := e.service(true)
	if err != nil {
		return err
	}
	return change(svc)
}

// supervised gives every VM that starts its supervisor, and gives one back to a VM found
// without (it was killed, or the machine that started it logged out).
type supervised struct {
	host
	env env
}

func (s supervised) Boot(ctx context.Context, id core.ID, run int, spec core.Spec, slot int) error {
	if err := s.host.Boot(ctx, id, run, spec, slot); err != nil {
		return err
	}
	return s.supervise(ctx, id)
}

func (s supervised) Resume(ctx context.Context, id core.ID, run int, spec core.Spec, slot int) error {
	if err := s.host.Resume(ctx, id, run, spec, slot); err != nil {
		return err
	}
	return s.supervise(ctx, id)
}

// supervise gives a VM that just started its supervisor. A VM without one is not the sandbox
// that was asked for: it has no way out and nothing to speak for it.
func (s supervised) supervise(ctx context.Context, id core.ID) error {
	err := s.env.supervise(id)
	if err != nil {
		_ = s.Halt(ctx, id)
	}
	return err
}

func (s supervised) Alive(id core.ID) (bool, int, error) {
	alive, run, err := s.host.Alive(id)
	if alive && err == nil {
		if _, up := procid.Read(filepath.Join(s.env.sandbox(id), "supervisor.json")); !up {
			_ = s.env.supervise(id)
		}
	}
	return alive, run, err
}

// supervise starts the sandbox's supervisor and returns once it answers.
func (e env) supervise(id core.ID) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir := e.sandbox(id)
	log, err := os.OpenFile(filepath.Join(dir, "supervisor.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	socket := filepath.Join(dir, "ctl.sock")
	_ = os.Remove(socket)
	cmd := exec.Command(self, "-dir", e.dir, "supervise", string(id))
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlives the command that started it
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	if err := procid.Write(filepath.Join(dir, "supervisor.json"), cmd.Process.Pid, 0); err != nil {
		return err
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if conn, err := net.Dial("unix", socket); err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-exited:
			return errors.New("the sandbox's supervisor did not start; see supervisor.log")
		case <-time.After(5 * time.Millisecond):
		}
	}
	_ = cmd.Process.Kill()
	return errors.New("the sandbox's supervisor did not start in time")
}

// one is a running sandbox, for its supervisor's socket.
type one struct {
	guests *guestrpc.Client
	id     core.ID
}

func (o one) Exec(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	return o.guests.Exec(ctx, o.id, req)
}
func (o one) ReadFile(ctx context.Context, path string) ([]byte, error) {
	return o.guests.ReadFile(ctx, o.id, path)
}
func (o one) WriteFile(ctx context.Context, path string, data []byte, mode uint32) error {
	return o.guests.WriteFile(ctx, o.id, path, data, mode)
}
func (o one) Forward(ctx context.Context, port int) (io.ReadWriteCloser, error) {
	return o.guests.Forward(ctx, o.id, port)
}

// runSupervisor is the process beside one VM. It serves what is addressed to the running
// sandbox on DIR/sandboxes/ID/ctl.sock, runs the sandbox's way out and serves its shares if it
// has them, and when the VM ends or its time is up, has the host catch up (one tick) and exits.
func runSupervisor(e env, id core.ID) error {
	dir := e.sandbox(id)
	vm, alive := procid.Read(filepath.Join(dir, "vm.json"))
	if !alive {
		return errors.New("no VM to supervise")
	}
	state, err := fsjournal.New(filepath.Join(e.dir, "journal.json")).Load()
	if err != nil {
		return err
	}
	record, known := state[id]
	if !known {
		return core.ErrNotFound
	}
	// The way out listens before anything can ask for the sandbox, and a way out that cannot
	// be opened is a supervisor that did not start.
	if out, ok := e.host.(interface {
		ListenEgress(core.ID, core.Spec) (func(), error)
	}); ok {
		serve, err := out.ListenEgress(id, record.Spec)
		if err != nil {
			return err
		}
		if serve != nil {
			go serve()
		}
	}
	// The shares it is granted that the host still offers. One the host no longer offers is
	// not served: the guest's mount of it fails.
	if out, ok := e.host.(interface {
		ListenShares(core.ID, core.Spec) (net.Listener, error)
	}); ok {
		l, err := out.ListenShares(id, record.Spec)
		if err != nil {
			return err
		}
		if l != nil {
			folders := map[string]share.Folder{}
			for name, writable := range core.SharesGranted(record.Spec.Shares) {
				if path, offered := e.cfg.Shares[name]; offered {
					folders[name] = share.Folder{Path: path, Writable: writable}
				}
			}
			go share.Serve(l, folders)
		}
	}
	socket := filepath.Join(dir, "ctl.sock")
	_ = os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	// A supervisor of an earlier boot may end after its successor has taken the path over.
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	server := &http.Server{Handler: httpapi.New(one{guestrpc.New(e.host.Dial), id}), ReadHeaderTimeout: 15 * time.Second}
	go func() { _ = server.Serve(listener) }()
	var deadline int64
	if record.Spec.Lifetime == core.Disposable && record.Spec.TTLSeconds > 0 {
		deadline = record.CreatedAt + record.Spec.TTLSeconds
	}
	for {
		now, up := procid.Read(filepath.Join(dir, "vm.json"))
		if !up || now.PID != vm.PID || now.Start != vm.Start {
			break
		}
		if deadline > 0 && time.Now().Unix() >= deadline {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return e.locked(func(svc *app.Service) error { return svc.Tick(context.Background()) })
}

func initHost(dir string, args []string) (any, error) {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	cfg := config{Services: map[string]string{}, Shares: map[string]string{}}
	flags.StringVar(&cfg.Driver, "driver", "firecracker", "firecracker, or local (processes stand in for VMs: no isolation, for development)")
	flags.StringVar(&cfg.Kernel, "kernel", "", "guest kernel image (firecracker)")
	flags.StringVar(&cfg.Firecracker, "firecracker", "firecracker", "firecracker executable")
	flags.StringVar(&cfg.Guest, "guest", "kekkai-guest", "guest agent executable (local driver)")
	flags.IntVar(&cfg.MemoryMiB, "memory-mib", 4096, "memory budget shared by all running sandboxes")
	flags.IntVar(&cfg.Slots, "slots", 32, "most sandboxes that can exist at once")
	flags.IntVar(&cfg.MaxSandboxMiB, "max-sandbox-mib", 2048, "largest sandbox")
	flags.IntVar(&cfg.MaxSandboxVCPUs, "max-sandbox-vcpus", 4, "most vCPUs per sandbox")
	flags.BoolVar(&cfg.Jail, "jail", true, "confine each VM's monitor in its own namespaces (firecracker); without it a monitor can write whatever the operator can, a shared read-only image included")
	flags.StringVar(&cfg.Limits, "limits", "", "systemd scope with memory, CPU and task limits per VM: user, system or off (default: system as root, else user)")
	flags.Func("service", "give a host name an address for the sandboxes that are granted it, such as api.internal=127.0.0.1:3000: NAME=HOST[:PORT], without a port the one asked for (80 or 443) is kept, or NAME=unix:/PATH for a socket; repeatable", func(value string) error {
		name, address, ok := strings.Cut(value, "=")
		if normal, err := core.NormalizeServices([]string{name}); !ok || err != nil || normal != name {
			return errors.New("want NAME=HOST[:PORT] or NAME=unix:/PATH, the name a lower-case host name such as api.internal")
		}
		if path, unix := strings.CutPrefix(address, "unix:"); unix {
			if !filepath.IsAbs(path) {
				return fmt.Errorf("%q is not unix:/PATH", address)
			}
		} else if address == "" || strings.ContainsAny(address, " /") {
			return fmt.Errorf("%q is not HOST, HOST:PORT or unix:/PATH", address)
		}
		cfg.Services[name] = address
		return nil
	})
	flags.Func("share", "offer a folder of the host to the sandboxes that are granted it, at /shares/NAME in each: NAME=PATH, PATH an existing directory (firecracker); repeatable", func(value string) error {
		name, path, ok := strings.Cut(value, "=")
		if !ok || !core.ValidShareName(name) {
			return errors.New("want NAME=PATH, the name made of a-z, 0-9, '.', '_' and '-', starting with a letter or digit")
		}
		if !filepath.IsAbs(path) {
			return fmt.Errorf("%q is not an absolute path", path)
		}
		path = filepath.Clean(path)
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		cfg.Shares[name] = path
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return nil, fmt.Errorf("%w: %w", core.ErrInvalid, err)
	}
	if len(cfg.Shares) > 0 && cfg.Driver != "firecracker" {
		return nil, fmt.Errorf("%w: -share needs the firecracker driver", core.ErrInvalid)
	}
	switch cfg.Limits {
	case "":
		if cfg.Limits = "user"; os.Getuid() == 0 {
			cfg.Limits = "system"
		}
	case "user", "system", "off":
	default:
		return nil, fmt.Errorf("%w: -limits must be user, system or off", core.ErrInvalid)
	}
	var err error
	for _, path := range []*string{&cfg.Kernel, &cfg.Guest} {
		if *path != "" && strings.ContainsRune(*path, '/') {
			if *path, err = filepath.Abs(*path); err != nil {
				return nil, err
			}
		}
	}
	if cfg.Driver == "firecracker" { // kept absolute: a service or ssh's ProxyCommand runs without the login PATH
		if cfg.Firecracker, err = exec.LookPath(cfg.Firecracker); err != nil {
			return nil, fmt.Errorf("firecracker: %w", err)
		}
		if cfg.Firecracker, err = filepath.Abs(cfg.Firecracker); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	h, err := cfg.open(dir)
	if err != nil {
		return nil, err
	}
	if checked, ok := h.(interface{ Check() error }); ok {
		if err := checked.Check(); err != nil {
			return nil, err
		}
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "kekkai.json"), append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	return cfg, nil
}

func command(dir, name string, args []string) (any, error) {
	if name == "init" {
		return initHost(dir, args)
	}
	e, err := load(dir)
	if err != nil {
		return nil, err
	}
	if name == "volume" {
		usage := fmt.Errorf("%w: volume export NAME FILE, volume import NAME FILE, or volume remove NAME", core.ErrInvalid)
		if len(args) < 2 || !core.ValidID(core.ID(args[1])) {
			return nil, usage
		}
		var act func(*app.Service, string) error
		switch {
		case args[0] == "export" && len(args) == 3:
			act = func(svc *app.Service, file string) error {
				return svc.ExportVolume(context.Background(), args[1], file)
			}
		case args[0] == "import" && len(args) == 3:
			act = func(svc *app.Service, file string) error {
				return svc.ImportVolume(context.Background(), args[1], file)
			}
		case args[0] == "remove" && len(args) == 2:
			act = func(svc *app.Service, _ string) error { return svc.RemoveVolume(context.Background(), args[1]) }
		default:
			return nil, usage
		}
		file, err := filepath.Abs(args[len(args)-1])
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, e.locked(func(svc *app.Service) error { return act(svc, file) })
	}
	if name == "mcp" {
		return mcpCommand(e, args)
	}
	id := core.ID("")
	if name != "list" && name != "tick" {
		if len(args) == 0 {
			return nil, fmt.Errorf("%w: %s needs a sandbox ID", core.ErrInvalid, name)
		}
		if id, args = core.ID(args[0]), args[1:]; !core.ValidID(id) {
			return nil, fmt.Errorf("%w: %q is not a sandbox ID", core.ErrInvalid, id)
		}
	}
	ctx := context.Background()
	ok := map[string]bool{"ok": true}
	switch name {
	case "create":
		// What the host knows and the caller would rather not write down: -env NAME takes the
		// value from this command's own environment, so it is in no argument and no file of
		// the caller's.
		var fromHost []string
		flags := flag.NewFlagSet("create", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.Func("env", "", func(name string) error { fromHost = append(fromHost, name); return nil })
		if err := flags.Parse(args); err != nil {
			return nil, fmt.Errorf("%w: %w", core.ErrInvalid, err)
		}
		if args = flags.Args(); len(args) > 1 {
			return nil, fmt.Errorf("%w: create ID [-env NAME]... [SPEC]: options come before SPEC", core.ErrInvalid)
		}
		env := map[string]string{}
		for _, name := range fromHost {
			value, set := os.LookupEnv(name)
			if !set {
				return nil, fmt.Errorf("%w: -env %s: this command's environment has no such variable", core.ErrInvalid, name)
			}
			env[name] = value
		}
		var data []byte
		if len(args) > 0 && args[0] != "-" {
			data = []byte(args[0])
		} else if data, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20)); err != nil {
			return nil, err
		}
		spec, err := httpapi.ParseSpec(data, env)
		if err != nil {
			return nil, err
		}
		var view app.View
		err = e.locked(func(svc *app.Service) error { view, err = svc.Create(ctx, id, spec); return err })
		return httpapi.Present(view), err
	case "start":
		var view app.View
		err = e.locked(func(svc *app.Service) error { view, err = svc.Start(ctx, id); return err })
		return httpapi.Present(view), err
	case "stop":
		return ok, e.locked(func(svc *app.Service) error { return svc.Stop(ctx, id) })
	case "sleep":
		return ok, e.locked(func(svc *app.Service) error { return svc.Sleep(ctx, id) })
	case "destroy":
		return ok, e.locked(func(svc *app.Service) error { return svc.Destroy(ctx, id) })
	case "tick":
		return ok, e.locked(func(svc *app.Service) error { return svc.Tick(ctx) })
	case "supervise":
		return ok, runSupervisor(e, id)
	case "connect": // it may start the sandbox, under the lock, and then does not hold it
		return connect(e, id, args)
	}
	// What follows changes nothing, so it does not wait for the lock.
	svc, err := e.service(false)
	if err != nil {
		return nil, err
	}
	switch name {
	case "get":
		view, err := svc.Get(id)
		return httpapi.Present(view), err
	case "list":
		views := []httpapi.View{}
		for _, view := range svc.List() {
			views = append(views, httpapi.Present(view))
		}
		return views, nil
	case "log":
		offset := int64(0)
		if len(args) > 0 {
			if offset, err = strconv.ParseInt(args[0], 10, 64); err != nil {
				return nil, fmt.Errorf("%w: offset", core.ErrInvalid)
			}
		}
		data, err := svc.Log(id, offset)
		return map[string]any{"text": string(data), "next": offset + int64(len(data))}, err
	case "exec":
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		req, err := core.ExecRequest{Argv: args}.Normalize()
		if err != nil {
			return nil, err
		}
		if view, err := svc.Get(id); err != nil {
			return nil, err
		} else if view.Phase != "running" {
			return nil, core.ErrNotReady
		}
		return guestrpc.New(e.host.Dial).Exec(ctx, id, req)
	case "shell":
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 0 {
			args = []string{"sh"}
		}
		if view, err := svc.Get(id); err != nil {
			return nil, err
		} else if view.Phase != "running" {
			return nil, core.ErrNotReady
		}
		code, err := shell(e, id, args)
		return exit(code), err
	}
	return nil, fmt.Errorf("%w: unknown command %q", core.ErrInvalid, name)
}

// exit is what shell answers with: no JSON, its program's exit code as this command's.
type exit int

func main() {
	// "kekkai jail <dir> <binary> <kernel> <read-only files> <args...>" is how a VM's monitor
	// is confined: the Firecracker adapter starts this executable that way, inside new namespaces.
	if len(os.Args) >= 2 && os.Args[1] == "acp" { // a client's: it needs no data directory here
		if err := acpClient(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "kekkai acp:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "close" { // a client's, as acp
		if err := closeClient(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "kekkai close:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 6 && os.Args[1] == "jail" {
		fmt.Fprintln(os.Stderr, "kekkai:", jail.Enter(os.Args[2], os.Args[3], os.Args[4], strings.Fields(os.Args[5]), os.Args[6:]))
		os.Exit(1)
	}
	dir := flag.String("dir", os.Getenv("KEKKAI_DIR"), "data directory (default $KEKKAI_DIR)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kekkai [-dir DIR] init|create|start|stop|sleep|destroy|get|list|log|exec|shell|connect|mcp|tick|volume [ID] [...]; kekkai acp [-image IMAGE] [-secret NAME]... MCP...; kekkai close MCP...")
	}
	flag.Parse()
	out := json.NewEncoder(os.Stdout)
	fail := func(err error) {
		_, code := httpapi.Code(err)
		_ = out.Encode(map[string]string{"error": err.Error(), "code": code})
		os.Exit(1)
	}
	if flag.NArg() == 0 || *dir == "" {
		flag.Usage()
		fail(fmt.Errorf("%w: a command and -dir (or $KEKKAI_DIR) are required", core.ErrInvalid))
	}
	absolute, err := filepath.Abs(*dir)
	if err != nil {
		fail(err)
	}
	result, err := command(absolute, flag.Arg(0), flag.Args()[1:])
	if err != nil && flag.Arg(0) == "connect" { // its output is the connection: no answer goes there
		_, code := httpapi.Code(err)
		fmt.Fprintf(os.Stderr, "kekkai connect: %v (%s)\n", err, code)
		os.Exit(1)
	}
	if errors.Is(err, flag.ErrHelp) { // asked for: the flags are printed, nothing failed
		os.Exit(0)
	}
	if err != nil {
		fail(err)
	}
	if code, ok := result.(exit); ok {
		os.Exit(int(code))
	}
	_ = out.Encode(result)
}
