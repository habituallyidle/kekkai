<p align="center"><img src="assets/logo.png" width="256" alt=""></p>
<h1 align="center">結界<br><sub>kekkai</sub></h1>

Firecracker microVM sandboxes for AI agents: create, start, exec, move files, sleep, destroy. No daemon; every command prints JSON.

<p align="center"><img src="assets/architecture.svg" width="100%" alt="An agent harness reaches kekkai mcp on a Linux host, which drives kekkai; kekkai boots one jailed Firecracker microVM per sandbox, whose guest starts sshd and the agent session. Rex, T3 Code and ssh reach sandboxes through kekkai mcp connect or the ssh gateway; everything a VM sends out goes through an allowlist egress proxy."></p>

## Install

Ask your agent: *install kekkai: https://raw.githubusercontent.com/habituallyidle/kekkai/main/skills/kekkai/INSTALL.md*. It asks a few questions, then does the rest: host checks, images, policy, MCP, and ssh for your own tools.

## Run

Linux with KVM and `firecracker` on `PATH`. Release binaries (linux/amd64, with `SHA256SUMS`): `kekkai`, `kekkai-guest`, `build-image.sh`; or `make linux`.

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

All commands: top of `cmd/kekkai/main.go`. Host folders: `init -share NAME=/PATH`, then `"shares":["NAME:ro"]` (or `:rw`) in a spec mounts it at `/shares/NAME`.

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

Secrets, such as Claude Code's token from `claude setup-token` or a `GH_TOKEN`, are named in the policy and given to sandboxes as environment variables; their values are `kekkai mcp`'s own environment, which the install keeps in `~/.config/kekkai/secrets.env` on the host (mode 600). A sandbox gets them when it is made.

## Your own tools

With ssh on (a policy's `[images.NAME.ssh]`, and `examples/ssh-server` in the image), each sandbox is an ssh host `kk-NAME`, started if it was stopped or asleep. Each tool brings its own server:

```sh
ssh kk-NAME                          # a shell
ssh -t kk-NAME session attach        # its agent's session (examples/session)
rex server install ssh://kk-NAME     # then rex -S kk-NAME …
```

Several Kekkai hosts: each its ssh-config with a prefix of its own, `kekkai mcp … ssh-config -alias nas- HOST`, so `nas-NAME` is that host's sandbox. In Rex, `setup` again with `alias = "nas-"`; in T3 Code, a provider and a settle action for each host.

Rex: `examples/rex/kekkai.lua` puts sandboxes in the command palette.

<p align="center"><img src="assets/rex-palette.png" width="340" alt="Rex's command palette filtered to kekkai, listing Kekkai: New…, Stop…, Shell…, Sleep…, Attach…, Destroy… and Add to Rex…"></p>

T3 Code: Kekkai is an agent. `kekkai acp ssh HOST kekkai-mcp`, as a Local ACP command (Settings → Providers), runs each project's threads in its repository's sandbox; `kekkai acp -image IMAGE …` is another image's agent. A sandbox is also an SSH environment `kk-NAME`.

One repository at one branch, with one image, is one sandbox, whoever opens it: Rex's Open repo…, T3 Code, or an agent calling the tool `open`. For a private repository ask for `GH_TOKEN` as well as the image's own secrets: `open`'s `secrets`, `kekkai acp -secret GH_TOKEN …`, or Rex's `setup{ secrets = { "GH_TOKEN" } }`. `kekkai close ssh HOST kekkai-mcp`, run in the project's folder (or the tool `close`), destroys its sandboxes, with any image, that have nothing unpushed, and stops the others; in T3 Code it is a project action run on settle, for threads in their own worktree. Each image is one agent: `examples/agent` is how session and `acp` run it, Claude Code there, any agent in another image.

Setup, the gateway (one port, no client config) and the hosts each tool must reach: [INSTALL.md](skills/kekkai/INSTALL.md), section 6.

## Develop

```sh
make check    # format, vet, race tests, model checker, mutants, SDK
```

Guarantees: the properties in `internal/core/model_test.go`. Design: `ARCHITECTURE.md`.

MIT, see `LICENSE`.
