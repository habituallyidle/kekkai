<p align="center"><img src="assets/logo.png" width="256" alt=""></p>
<h1 align="center">結界<br><sub>kekkai</sub></h1>

Firecracker microVM sandboxes for AI agents: create, start, exec, move files, sleep, destroy. No daemon; every command prints JSON.

```mermaid
flowchart LR
  subgraph you[Your machines]
    H["Claude Code, Codex,<br>any MCP harness"]
    R["Rex, T3 Code, ssh"]
  end
  subgraph host[Linux host with KVM]
    M["kekkai mcp<br>policy.toml"]
    G["ssh gateway<br>mcp -ssh"]
    K["kekkai"]
    E["egress proxy"]
    subgraph vm[One Firecracker microVM per sandbox]
      A["kekkai-guest"]
      S["sshd"]
    end
  end
  H -- "MCP: stdio, over ssh, or HTTP" --> M
  R -- "ssh NAME@HOST" --> G
  R -. "ssh kk-NAME (ssh-config)" .-> M
  M --> K
  G --> K
  K -- vsock --> A
  A --> S
  vm -- "http(s), allowed hosts only" --> E --> W(("internet"))
```

## Install

Ask your agent: *install kekkai: https://raw.githubusercontent.com/habituallyidle/kekkai/main/skills/kekkai/INSTALL.md*. It asks a few questions, then does the rest. By hand:

## Run

Linux with KVM and `firecracker` on `PATH`. Release binaries (linux/amd64, with `SHA256SUMS`): `kekkai`, `kekkai-guest`, `build-image.sh`; or `make linux` builds `bin/linux/`.

```sh
export KEKKAI_DIR=DIR
kekkai init -kernel VMLINUX       # no KVM: -driver local (no isolation); more: init -h
build-image.sh debian:bookworm kekkai-guest DIR/images dev   # needs Docker
kekkai create box '{"image":"dev","egress":["github.com"]}'
kekkai start box
kekkai exec box -- uname -a
kekkai shell box
kekkai destroy box
```

All commands: top of `cmd/kekkai/main.go`.

Host folders: `init -share NAME=/PATH` offers one; a spec's `"shares":["NAME:ro"]` (or `:rw`) mounts it at `/shares/NAME` (firecracker; the host enforces the mode).

Node (`npm install github:habituallyidle/kekkai`; types in `sdk/index.d.ts`):

```js
import { connect } from '@habituallyidle/kekkai';
const k = connect({ dir: 'DIR' });
await k.create('box', { image: 'dev' });
await k.start('box');
await k.exec('box', { argv: ['ls'] });
```

## Agents

`kekkai mcp` serves MCP tools over the sandboxes a policy allows (example: `examples/policy.toml`).

```sh
kekkai -dir DIR mcp -policy FILE   # stdio: register this command as an MCP server in your harness
kekkai -dir DIR mcp -policy FILE -listen ADDR   # HTTP at /mcp (-path P); $KEKKAI_MCP_TOKEN, 32+ chars
echo '{"name":"box"}' | kekkai -dir DIR mcp -policy FILE call create   # one tool call
```

Skill for the agent: `skills/kekkai`, where your harness reads skills, or named in its `AGENTS.md`.

## SSH, Rex, T3 Code

An image with `openssh-server` and `examples/ssh-server` in it, and this in the policy, makes its sandboxes ssh hosts for the keys of `authorized_keys`:

```toml
[images.dev.ssh]
program = "ssh-server"
port = 2222          # inside the sandbox
user = "agent"       # the image's account
authorized_keys = "~/.ssh/authorized_keys"
```

A stopped or sleeping sandbox is started for the login. Two ways in:

**Gateway** (optional): one port on the host, no client setup. The login name is the sandbox.

```sh
kekkai -dir DIR mcp -policy FILE -ssh :2222   # add -listen ADDR to serve MCP from the same process
ssh -p 2222 NAME@HOST
rex hosts add NAME ssh://NAME@HOST:2222
```

Run it as a service of the host. Its host key is `DIR/ssh/host`. Your key must be a plain line (no options). Agent and X11 forwarding are refused. Sandboxes made before v0.5.0 must be made again to be reached through it.

**ssh-config**: no open port, one block per client (OpenSSH 9.6+).

```sh
ssh HOST kekkai -dir DIR mcp -policy FILE ssh-config HOST > ~/.ssh/kekkai.config
# first line of ~/.ssh/config: Include ~/.ssh/kekkai.config
ssh kk-NAME
rex hosts add kk-NAME ssh://kk-NAME
```

Each client brings its own server, kept in the sandbox's home (`~/.local/bin` comes first on a login's `PATH`):

```sh
ssh -t kk-NAME session attach                # the agent's session (examples/session); in Rex: rex run -- ssh -t kk-NAME session attach
rex server install ssh://kk-NAME             # Rex, once per sandbox (it ends saying there is no systemd: rex -S starts the server)
```

In Rex's command palette: `examples/rex/kekkai.lua` (its first lines say how) adds Kekkai: Attach…, Shell… and New…, each opening a tab, and Stop…, Sleep…, Destroy… and Add to Rex… (a sandbox as the Rex host kk-NAME).

T3 Code: Settings → Environments → Add environment → SSH, with either host. It downloads itself from GitHub's releases, so the image's `egress` needs `github.com` and `release-assets.githubusercontent.com`; Rex, `pkgs.superlogical.com`, `blob.superlogical.com` and `dl.superlogical.com`.

## Develop

```sh
make check    # format, vet, race tests, model checker, mutants, SDK
```

Guarantees: the properties in `internal/core/model_test.go`. Design: `ARCHITECTURE.md`.

MIT, see `LICENSE`.
