package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/habituallyidle/kekkai/internal/adapters/guestrpc"
	"github.com/habituallyidle/kekkai/internal/adapters/httpapi"
	"github.com/habituallyidle/kekkai/internal/adapters/mcpserver"
	"github.com/habituallyidle/kekkai/internal/app"
	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/policy"
)

const (
	outputChars = 30_000  // of each stream of a command, its end: where the result is
	fileChars   = 200_000 // the most one read_file answers with
)

// mcpCommand is `kekkai mcp`: the sandboxes a policy file allows, for agents and the people
// who run them.
//
//	kekkai mcp -policy FILE                         MCP on standard input and output
//	kekkai mcp -policy FILE -listen ADDR [-path P]  MCP over HTTP, for callers with $KEKKAI_MCP_TOKEN
//	kekkai mcp -policy FILE -ssh ADDR               an ssh gateway: ssh -p PORT NAME@HOST is the sandbox NAME;
//	                                                with -listen too, both
//	kekkai mcp -policy FILE call TOOL               one tool; its arguments, a JSON object, on standard input
//	kekkai mcp -policy FILE connect [-alias [PREFIX]] NAME
//	                                                the sandbox's ssh server on standard input and output,
//	                                                the sandbox started first (ssh's ProxyCommand); with
//	                                                -alias, NAME is the ssh alias PREFIXNAME, kk-NAME by default
//	kekkai mcp -policy FILE acp NAME                the sandbox's ACP agent on standard input and output,
//	                                                the sandbox started first (kekkai acp's way in)
//	kekkai mcp -policy FILE ssh-config [-alias PREFIX] DEST
//	                                                the ssh_config block that makes PREFIXNAME (kk-NAME by
//	                                                default) the sandbox NAME, for a machine that reaches
//	                                                this one as `ssh DEST`; a prefix of its own for each host
//
// The secrets a policy offers are this process's environment variables of the same names.
func mcpCommand(e env, args []string) (any, error) {
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("policy", "", "")
	listen := flags.String("listen", "", "")
	path := flags.String("path", "/mcp", "")
	sshAddr := flags.String("ssh", "", "")
	usage := fmt.Errorf("%w: mcp -policy FILE [-listen ADDR [-path PATH]] [-ssh ADDR] | mcp -policy FILE call TOOL | "+
		"mcp -policy FILE connect [-alias [PREFIX]] NAME | mcp -policy FILE acp NAME | mcp -policy FILE ssh-config [-alias PREFIX] DEST", core.ErrInvalid)
	if err := flags.Parse(args); err != nil || *file == "" {
		return nil, usage
	}
	p, err := loadPolicy(*file)
	if err != nil {
		return nil, err
	}
	a := agents{e: e, policy: p}
	rest := flags.Args()
	switch {
	case len(rest) == 2 && rest[0] == "call":
		arguments, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
		if err != nil {
			return nil, err
		}
		return mcpserver.Call(context.Background(), a, rest[1], arguments)
	case len(rest) == 2 && rest[0] == "acp":
		code, err := a.ACP(rest[1])
		if err != nil { // the output is the agent's: no answer goes there
			fmt.Fprintf(os.Stderr, "kekkai mcp acp: %v\n", err)
			return exit(1), nil
		}
		return code, nil
	case len(rest) == 2 && rest[0] == "ssh-config":
		return sshConfig(e, p, *file, sshAlias, rest[1])
	case len(rest) == 4 && rest[0] == "ssh-config" && rest[1] == "-alias":
		return sshConfig(e, p, *file, rest[2], rest[3])
	case (len(rest) == 2 || len(rest) >= 3 && len(rest) <= 4 && rest[1] == "-alias") && rest[0] == "connect":
		name := rest[len(rest)-1]
		switch len(rest) { // an alias names no sandbox without its prefix: aliased says ""
		case 3:
			name = aliased(sshAlias, name)
		case 4:
			name = aliased(rest[2], name)
		}
		code, err := a.Connect(name)
		if err != nil { // the output is the connection: no answer goes there
			fmt.Fprintf(os.Stderr, "kekkai mcp connect: %v\n", err)
			return exit(1), nil
		}
		return code, nil
	case len(rest) > 0:
		return nil, usage
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var serving chan error // the gateway's end, when there is one
	if *sshAddr != "" {
		gateway, listener, err := a.gateway(*sshAddr)
		if err != nil {
			return nil, err
		}
		serving = make(chan error, 1)
		go func() {
			err := gateway.Serve(ctx, listener)
			stop() // a gateway that failed takes the HTTP server with it
			serving <- err
		}()
		if *listen == "" {
			if err := <-serving; err != nil {
				return nil, err
			}
			return exit(0), nil
		}
	}
	server := mcpserver.New(a, p.Instructions)
	if *listen == "" {
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
			return nil, err
		}
		return exit(0), nil // told to stop: the output is the protocol's, and gets no answer
	}
	token := os.Getenv("KEKKAI_MCP_TOKEN")
	if len(token) < 32 {
		return nil, fmt.Errorf("%w: over HTTP, KEKKAI_MCP_TOKEN must be set (32 or more characters)", core.ErrInvalid)
	}
	httpServer := &http.Server{Addr: *listen, Handler: mcpserver.HTTP(server, *path, token), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		// Calls under way end first, however long a boot takes: one cut short would leave half a VM.
		_ = httpServer.Shutdown(context.Background())
		close(stopped)
	}()
	if err := httpServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return nil, err
	}
	<-stopped
	if serving != nil {
		if err := <-serving; err != nil { // it failed, and took the HTTP server with it
			return nil, err
		}
	}
	return exit(0), nil
}

func loadPolicy(file string) (policy.Policy, error) {
	var p policy.Policy
	meta, err := toml.DecodeFile(file, &p)
	if err != nil {
		return p, fmt.Errorf("%w: %s: %w", core.ErrInvalid, file, err)
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return p, fmt.Errorf("%w: %s: there is no %s in a policy", core.ErrInvalid, file, unknown[0])
	}
	if err := p.Check(); err != nil {
		return p, fmt.Errorf("%w: %s: %w", core.ErrInvalid, file, err)
	}
	return p, nil
}

// agents does what the tools ask, for the sandboxes of one policy.
type agents struct {
	e      env
	policy policy.Policy
}

func (a agents) show(v app.View) map[string]any {
	name, _ := a.policy.Name(v.ID)
	return map[string]any{"name": name, "phase": v.Phase, "image": v.Spec.Image, "mem_mib": v.Spec.MemMiB, "vcpus": v.Spec.VCPUs}
}

// view is one of this policy's sandboxes, by its caller's name.
func (a agents) view(name string) (core.ID, app.View, error) {
	id, err := a.policy.ID(name)
	if err != nil {
		return id, app.View{}, err
	}
	svc, err := a.e.service(false)
	if err != nil {
		return id, app.View{}, err
	}
	view, err := svc.Get(id)
	return id, view, err
}

func (a agents) Offer(context.Context) (any, error) { return a.policy.Offer(), nil }

func (a agents) List(context.Context) (any, error) {
	svc, err := a.e.service(false)
	if err != nil {
		return nil, err
	}
	views := []map[string]any{}
	for _, v := range svc.List() {
		if _, ours := a.policy.Name(v.ID); ours {
			views = append(views, a.show(v))
		}
	}
	return views, nil
}

// server is an image's ssh server, the default image's for ""; nil: none.
func (a agents) server(image string) *policy.SSH {
	if image == "" {
		image = a.policy.DefaultImage
	}
	return a.policy.Images[image].SSH
}

// authorizedKeys is the host's file of keys an image's ssh server lets in.
func (a agents) authorizedKeys(image string) (string, error) {
	ssh := a.server(image)
	if ssh == nil || ssh.AuthorizedKeys == "" {
		return "", nil
	}
	file := ssh.AuthorizedKeys
	if rest, home := strings.CutPrefix(file, "~/"); home {
		dir, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		file = filepath.Join(dir, rest)
	}
	data, err := os.ReadFile(file)
	if err != nil { // a server nobody can log in to is no server
		return "", fmt.Errorf("the keys the ssh server lets in: %w", err)
	}
	return string(data), nil
}

// lifecycle runs one change of a sandbox under the lock, to its end however the call that asked
// for it ends: a stop cut short skips the guest's flush, a boot cut short leaves half a VM.
func (a agents) lifecycle(name string, change func(context.Context, *app.Service, core.ID) error) (map[string]any, error) {
	id, err := a.policy.ID(name)
	if err != nil {
		return nil, err
	}
	if err := a.e.locked(func(svc *app.Service) error { return change(context.Background(), svc, id) }); err != nil {
		return nil, err
	}
	_, view, err := a.view(name)
	if err != nil {
		return nil, err
	}
	return a.show(view), nil
}

func (a agents) Create(_ context.Context, in mcpserver.Create) (any, error) {
	keys, err := a.authorizedKeys(in.Image)
	if err != nil {
		return nil, err
	}
	if a.server(in.Image) != nil { // and the gateway's, so that it reaches every sandbox with a server
		gateway, err := gatewayKey(a.e.dir, "client")
		if err != nil {
			return nil, err
		}
		if keys != "" {
			keys = strings.TrimRight(keys, "\n") + "\n"
		}
		keys += string(ssh.MarshalAuthorizedKey(gateway.PublicKey()))
	}
	held := func(secret string) bool { return os.Getenv(secret) != "" }
	var given []string
	// Counting, making and starting are one change: two callers at once do not both take the
	// last place. One made that could not start stays, stopped, and the same call again starts it.
	answer, err := a.lifecycle(in.Name, func(ctx context.Context, svc *app.Service, _ core.ID) error {
		var existing []core.ID
		for _, v := range svc.List() {
			existing = append(existing, v.ID)
		}
		plan, err := a.policy.Make(existing, held, policy.Request{Name: in.Name, Image: in.Image, MemMiB: in.MemMiB, VCPUs: in.VCPUs, Secrets: in.Secrets}, keys)
		if err != nil {
			return err
		}
		body := map[string]any{"image": plan.Image, "memMiB": plan.MemMiB, "vcpus": plan.VCPUs, "egress": plan.Egress, "services": plan.Services}
		if plan.Workload != nil {
			body["workload"] = map[string]any{"argv": plan.Workload}
		}
		if plan.Env != nil {
			body["env"] = plan.Env
		}
		if plan.Shares != nil {
			body["shares"] = plan.Shares
		}
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		values := map[string]string{} // the secrets' values: from here to Kekkai, in no answer
		for _, secret := range plan.Secrets {
			values[secret] = os.Getenv(secret)
		}
		spec, err := httpapi.ParseSpec(data, values)
		if err != nil {
			return err
		}
		given = append([]string{}, plan.Secrets...)
		_, err = svc.Create(ctx, plan.ID, spec)
		if errors.Is(err, core.ErrConflict) {
			return fmt.Errorf("%w: %s exists with other settings, or the secrets or keys it was given have changed since: "+
				"destroy it and create it again", policy.ErrRefused, in.Name)
		}
		if err != nil {
			return err
		}
		if _, err = svc.Start(ctx, plan.ID); err != nil {
			return fmt.Errorf("%s was made, and is stopped: %w", in.Name, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	answer["given"] = given
	return answer, nil
}

func (a agents) Start(_ context.Context, name string) (any, error) {
	return a.lifecycle(name, func(ctx context.Context, svc *app.Service, id core.ID) error {
		_, err := svc.Start(ctx, id)
		return err
	})
}

func (a agents) Stop(_ context.Context, name string) (any, error) {
	return a.lifecycle(name, func(ctx context.Context, svc *app.Service, id core.ID) error { return svc.Stop(ctx, id) })
}

func (a agents) Sleep(_ context.Context, name string) (any, error) {
	return a.lifecycle(name, func(ctx context.Context, svc *app.Service, id core.ID) error { return svc.Sleep(ctx, id) })
}

func (a agents) Destroy(_ context.Context, name string) (any, error) {
	id, err := a.policy.ID(name)
	if err != nil {
		return nil, err
	}
	if err := a.e.locked(func(svc *app.Service) error { return svc.Destroy(context.Background(), id) }); err != nil {
		return nil, err
	}
	return map[string]any{"name": name, "phase": "gone"}, nil
}

// running is a running sandbox of this policy, or why it is not one.
func (a agents) running(name string) (core.ID, app.View, error) {
	id, view, err := a.view(name)
	if err == nil && view.Phase != "running" {
		err = fmt.Errorf("%w: %s is not running: start it first", policy.ErrRefused, name)
	}
	return id, view, err
}

// inside is a call into a running sandbox; one that ended meanwhile is said to have.
func (a agents) inside(name string, call func(*guestrpc.Client, core.ID) error) error {
	id, _, err := a.running(name)
	if err != nil {
		return err
	}
	if err := call(guestrpc.New(a.e.host.Dial), id); err != nil {
		if _, _, now := a.running(name); now != nil {
			return now
		}
		return err
	}
	return nil
}

func (a agents) exec(ctx context.Context, name string, req core.ExecRequest) (core.ExecResult, error) {
	req, err := req.Normalize()
	if err != nil {
		return core.ExecResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutSeconds+30)*time.Second)
	defer cancel()
	var result core.ExecResult
	err = a.inside(name, func(guest *guestrpc.Client, id core.ID) (err error) {
		result, err = guest.Exec(ctx, id, req)
		return err
	})
	return result, err
}

func tail(text string) string {
	if utf8.RuneCountInString(text) <= outputChars {
		return text
	}
	runes := []rune(text)
	return fmt.Sprintf("[%d characters before this were cut]\n", len(runes)-outputChars) + string(runes[len(runes)-outputChars:])
}

func (a agents) Run(ctx context.Context, in mcpserver.Run) (any, error) {
	timeout := in.TimeoutSeconds
	if timeout == 0 {
		timeout = 60
	}
	result, err := a.exec(ctx, in.Name, core.ExecRequest{Argv: []string{"sh", "-c", in.Command}, Cwd: in.Cwd, Stdin: in.Stdin, TimeoutSeconds: timeout})
	if err != nil {
		return nil, err
	}
	answer := map[string]any{"exit_code": result.ExitCode, "stdout": tail(result.Stdout), "stderr": tail(result.Stderr), "timed_out": result.TimedOut}
	if result.Truncated { // the guest kept each stream's first MiB, so its end is not here
		answer["truncated"] = "the output passed 1 MiB: this is the end of its first MiB, not of all of it. Send it to a file and read the part that matters."
	}
	return answer, nil
}

func (a agents) ReadFile(ctx context.Context, name, path string) (string, error) {
	var data []byte
	if err := a.inside(name, func(guest *guestrpc.Client, id core.ID) (err error) {
		data, err = guest.ReadFile(ctx, id, path)
		return err
	}); err != nil {
		if errors.Is(err, core.ErrNotFound) { // the sandbox is there: what is not is the file
			return "", fmt.Errorf("%w: there is no file %s", policy.ErrRefused, path)
		}
		return "", err
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%w: %s is not text (%d bytes): look at it with run, e.g. `file` or `base64`", policy.ErrRefused, path, len(data))
	}
	if n := utf8.RuneCount(data); n > fileChars {
		return "", fmt.Errorf("%w: %s has %d characters, more than the %d one answer carries: read a part with run, e.g. `sed -n 1,200p`", policy.ErrRefused, path, n, fileChars)
	}
	return string(data), nil
}

func (a agents) WriteFile(ctx context.Context, in mcpserver.WriteFile) (any, error) {
	mode := in.Mode
	if mode == "" {
		mode = "644"
	}
	bits, err := strconv.ParseUint(mode, 8, 32)
	if err != nil || len(mode) != 3 {
		return nil, fmt.Errorf("%w: mode is three octal digits, such as 644", policy.ErrRefused)
	}
	err = a.inside(in.Name, func(guest *guestrpc.Client, id core.ID) error {
		return guest.WriteFile(ctx, id, in.Path, []byte(in.Content), uint32(bits))
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"written": in.Path, "bytes": len(in.Content)}, nil
}

// session runs the image's session program, which keeps the sandbox's one agent session.
func (a agents) session(ctx context.Context, name, stdin string, args ...string) (string, error) {
	_, view, err := a.running(name)
	if err != nil {
		return "", err
	}
	program := a.policy.Images[view.Spec.Image].Session
	if program == "" {
		return "", fmt.Errorf("%w: this sandbox's image has no session", policy.ErrRefused)
	}
	result, err := a.exec(ctx, name, core.ExecRequest{Argv: append([]string{program}, args...), Stdin: stdin, TimeoutSeconds: 30})
	if err != nil {
		return "", err
	}
	if result.ExitCode == nil || *result.ExitCode != 0 {
		said := strings.TrimSpace(result.Stderr)
		if said == "" {
			said = strings.TrimSpace(result.Stdout)
		}
		if said == "" {
			said = "session " + args[0] + " failed"
		}
		return "", fmt.Errorf("%w: %s", policy.ErrRefused, said)
	}
	return result.Stdout, nil
}

func (a agents) SessionStart(ctx context.Context, in mcpserver.SessionStart) (any, error) {
	args := []string{"start"}
	if in.Cwd != "" {
		args = append(args, in.Cwd)
	}
	if _, err := a.session(ctx, in.Name, in.Prompt, args...); err != nil {
		return nil, err
	}
	return map[string]any{"started": in.Name}, nil
}

func (a agents) SessionScreen(ctx context.Context, name string, lines int) (string, error) {
	if lines == 0 {
		lines = 200
	}
	return a.session(ctx, name, "", "screen", strconv.Itoa(max(1, min(lines, 2000))))
}

func (a agents) SessionSend(ctx context.Context, name, text string) (any, error) {
	if _, err := a.session(ctx, name, text, "send"); err != nil {
		return nil, err
	}
	return map[string]any{"sent": utf8.RuneCountInString(text)}, nil
}

// Connect joins this process's input and output to the sandbox's ssh server, starting a
// sandbox that is stopped or asleep first.
func (a agents) Connect(name string) (any, error) {
	conn, _, err := a.Open(name)
	if err != nil {
		return nil, err
	}
	return pipe(conn)
}
