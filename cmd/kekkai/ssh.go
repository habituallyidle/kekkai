package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/habituallyidle/kekkai/internal/adapters/sshgateway"
	"github.com/habituallyidle/kekkai/internal/policy"
)

// sshAlias starts the ssh name of a sandbox for ssh-config when nothing else is asked: kk-NAME.
const sshAlias = "kk-"

// aliasPrefix is whether prefix may start the ssh names of one host's sandboxes: lowercase letters
// and digits, then one '-'. So no two hosts' prefixes start one another, and ssh, which takes the
// first Host block that matches, never sends a name to the other host; nor does its final pass,
// which matches the name lowercased for what the first left unset.
func aliasPrefix(prefix string) bool {
	word, ok := strings.CutSuffix(prefix, "-")
	return ok && word != "" && plain(word, "") && strings.ToLower(word) == word
}

// aliased is the sandbox the ssh name alias is on the host whose prefix is prefix, or "" for none.
func aliased(prefix, alias string) string {
	name, ok := strings.CutPrefix(alias, prefix)
	if !ok {
		return ""
	}
	return name
}

// Keys is the keys that may log in to the sandbox name: its image's file, read at each login,
// so a key taken out of it is out at once.
func (a agents) Keys(name string) (string, error) {
	_, view, err := a.view(name)
	if err != nil {
		return "", err
	}
	return a.authorizedKeys(view.Spec.Image) // none for an image with no server: nobody gets in
}

// Open starts the sandbox name, stopped or asleep, and connects to its ssh server.
func (a agents) Open(name string) (net.Conn, string, error) {
	id, view, err := a.view(name)
	if err != nil {
		return nil, "", err
	}
	server, err := a.policy.Login(view.Spec.Image)
	if err != nil {
		return nil, "", err
	}
	// One made before its image had a server never listens, and the wait ends saying so.
	conn, err := reach(a.e, id, true, 60*time.Second, server.Port)
	return conn, server.User, err
}

// gateway is the ssh gateway of this policy's sandboxes, listening on addr.
func (a agents) gateway(addr string) (*sshgateway.Gateway, net.Listener, error) {
	hostKey, err := gatewayKey(a.e.dir, "host")
	if err != nil {
		return nil, nil, err
	}
	clientKey, err := gatewayKey(a.e.dir, "client")
	if err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	return sshgateway.New(a, hostKey, clientKey, os.Stderr), listener, nil
}

// gatewayKey is one of the gateway's keys, DIR/ssh/NAME, made the first time it is asked for:
// host, which clients know the gateway by, and client, which every sandbox's server lets in.
func gatewayKey(dir, name string) (ssh.Signer, error) {
	path := filepath.Join(dir, "ssh", name)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := makeKey(path); err != nil {
			return nil, fmt.Errorf("the ssh gateway's %s key: %w", name, err)
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

// makeKey writes a new key to path, unless another process got there first: then theirs stays.
func makeKey(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(private, "kekkai")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".key-*") // 0600: the key is never readable by others
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if err := errors.Join(pem.Encode(file, block), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Link(file.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// sshConfig is the ssh_config block that makes `ssh PREFIXNAME` the sandbox NAME, for a machine that
// reaches this one as `ssh DEST`: its ProxyCommand runs `kekkai mcp connect` here.
func sshConfig(e env, p policy.Policy, file, prefix, dest string) (any, error) {
	if !aliasPrefix(prefix) {
		return nil, fmt.Errorf("%w: %s: a prefix is lowercase letters and digits, then a -, such as nas-", policy.ErrRefused, prefix)
	}
	if dest == "" || strings.HasPrefix(dest, "-") || !plain(dest, "@.:/_-") {
		return nil, fmt.Errorf("%w: DEST is what `ssh DEST` reaches this host by, such as bub or ssh://me@host:2222", policy.ErrRefused)
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	policyFile, err := filepath.Abs(file)
	if err != nil {
		return nil, err
	}
	dir, err := filepath.Abs(e.dir)
	if err != nil {
		return nil, err
	}
	// Each is a word of a command line read twice, by a shell here and a shell there: plain ones only.
	words := []string{binary, dir, policyFile}
	for _, path := range words {
		if !plain(path, "/._+-") {
			return nil, fmt.Errorf("%w: %s: an ssh_config line carries a path of letters, digits and / . _ + - only", policy.ErrRefused, path)
		}
	}
	users := map[string]bool{}
	for _, image := range p.Images {
		if image.SSH != nil {
			users[image.SSH.User] = true
		}
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("%w: no image of this policy has an ssh server", policy.ErrRefused)
	}
	user := "  # User: the image's account; log in as USER@" + prefix + "NAME\n"
	if len(users) == 1 {
		for each := range users {
			user = "  User " + each + "\n"
		}
	}
	fmt.Printf(`# Written by kekkai mcp ssh-config: %[1]sNAME is the sandbox NAME on %[2]s, which Kekkai starts
# when it is stopped or asleep. Include this file at the top of ~/.ssh/config: ssh takes the
# first value it reads, and a Host * above would set what follows. Needs OpenSSH 9.6 or later,
# which refuses a host name a shell would read as a command.
#
# Its host key is not checked: the way in is ssh to %[2]s, whose key is, then Kekkai's own to that
# sandbox, and the key is the sandbox's to change. Nothing of this machine's is lent to it: the
# sandbox runs code no one has read.
Host %[1]s*
%[3]s  ProxyCommand ssh %[2]s %[4]s -dir %[5]s mcp -policy %[6]s connect -alias %[1]s %%n
  ForwardAgent no
  ForwardX11 no
  ForwardX11Trusted no
  PermitLocalCommand no
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
`, prefix, dest, user, words[0], words[1], words[2])
	return exit(0), nil
}

// plain is whether s is letters, digits and the runes of also.
func plain(s, also string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune(also, r)
	})
}
