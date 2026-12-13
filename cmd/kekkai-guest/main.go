// kekkai-guest is the agent inside a sandbox. As PID 1 it is also the init: it mounts what a
// bare kernel lacks, starts itself again as the agent, and reaps.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/guest"
)

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

func main() {
	if os.Getpid() == 1 {
		_ = os.Setenv("PATH", defaultPath)
		err := guest.Init(func() []string {
			home := "/work"
			if _, err := os.Stat(home); err != nil { // a read-only image without one
				home = "/tmp"
			}
			args := []string{"-listen", "vsock:9000", "-uid", strconv.Itoa(guest.SandboxUID), "-home", home, "-power-off"}
			// The host says on the kernel command line what this sandbox has.
			raw, _ := os.ReadFile("/proc/cmdline")
			cmdline := " " + strings.TrimSpace(string(raw)) + " "
			if strings.Contains(cmdline, " kekkai.egress=1 ") {
				args = append(args, "-egress")
			}
			if strings.Contains(cmdline, " kekkai.volume=1 ") {
				if err := guest.MountVolume(); err != nil { // a sandbox without its volume is not the one asked for
					fmt.Fprintln(os.Stderr, "kekkai-guest init:", err)
					guest.PowerOff()
				}
			}
			// Nor is one without its shares, or one whose shares cannot be read.
			granted, err := shares(cmdline)
			if err == nil && len(granted) > 0 {
				err = guest.MountShares(granted)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "kekkai-guest init:", err)
				guest.PowerOff()
			}
			return args
		})
		fmt.Fprintln(os.Stderr, "kekkai-guest init:", err)
		guest.PowerOff()
	}
	listen := flag.String("listen", "vsock:9000", "vsock:PORT, unix:PATH or tcp:HOST:PORT")
	root := flag.String("root", "", "resolve paths under this directory (development only)")
	home := flag.String("home", "/", "default working directory and HOME of programs")
	uid := flag.Int("uid", -1, "user and group programs run as; -1 keeps the agent's own")
	tokenFile := flag.String("token-file", "", "bearer token required from callers (TCP)")
	powerOff := flag.Bool("power-off", false, "reset the machine on shutdown instead of exiting")
	egress := flag.Bool("egress", false, "offer programs the host's egress proxy")
	flag.Parse()

	cfg := guest.Config{Root: *root, Home: *home, Path: os.Getenv("PATH"), UID: *uid, GID: *uid, Shutdown: func() { os.Exit(0) }}
	if cfg.Path == "" {
		cfg.Path = defaultPath
	}
	if *egress {
		if err := guest.Forward(guest.ProxyListen, guest.EgressPort); err != nil {
			fmt.Fprintln(os.Stderr, "kekkai-guest: egress:", err)
			os.Exit(1)
		}
		cfg.Proxy = "http://" + guest.ProxyListen
	}
	if *powerOff {
		cfg.Shutdown = guest.PowerOff
	}
	kind, address, _ := strings.Cut(*listen, ":")
	var l net.Listener
	var err error
	switch kind {
	case "vsock":
		var port uint64
		if port, err = strconv.ParseUint(address, 10, 32); err == nil {
			l, err = guest.ListenVsock(uint32(port))
		}
	case "unix":
		_ = os.Remove(address)
		l, err = net.Listen("unix", address)
	case "tcp":
		if *tokenFile == "" {
			err = fmt.Errorf("tcp needs -token-file")
			break
		}
		var token []byte
		if token, err = os.ReadFile(*tokenFile); err == nil {
			if cfg.Token = strings.TrimSpace(string(token)); len(cfg.Token) < 32 {
				err = fmt.Errorf("token must be at least 32 characters")
				break
			}
			l, err = net.Listen("tcp", address)
		}
	default:
		err = fmt.Errorf("unknown listener %q", *listen)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kekkai-guest:", err)
		os.Exit(1)
	}
	fmt.Println("kekkai-guest ready on", *listen)
	if err := guest.Serve(l, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "kekkai-guest:", err)
		os.Exit(1)
	}
}

// shares reads the shares the host granted from the kernel command line, kekkai.shares=GRANTS
// with GRANTS as a spec holds them, and returns each name and whether it is writable.
func shares(cmdline string) (map[string]bool, error) {
	for _, field := range strings.Fields(cmdline) {
		value, ok := strings.CutPrefix(field, "kekkai.shares=")
		if !ok {
			continue
		}
		normal, err := core.NormalizeShares(strings.Split(value, ","))
		if err != nil || normal == "" || normal != value {
			return nil, fmt.Errorf("kekkai.shares=%s is not a list of shares", value)
		}
		return core.SharesGranted(normal), nil
	}
	return nil, nil
}
