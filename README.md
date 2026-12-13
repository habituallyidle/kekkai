<p align="center"><img src="assets/logo.png" width="256" alt=""></p>
<h1 align="center">結界<br><sub>kekkai</sub></h1>

Firecracker microVM sandboxes for AI agents: create, start, exec, move files, sleep, destroy. No daemon; every command prints JSON.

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

A sandbox whose image has `[images.NAME.ssh]` is an ssh host (put `examples/ssh-server` in the image). In `~/.ssh/config`:

```
Host kk-*
  # the image's user
  User agent
  ProxyCommand ssh HOST kekkai -dir DIR mcp -policy FILE connect $(echo %n | cut -d- -f2-)
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
```

`connect` starts a stopped or sleeping sandbox; the host key that matters is HOST's. Then:

```sh
ssh kk-NAME
rex hosts add kk-NAME ssh://kk-NAME
```

T3 Code: Settings → Environments → Add environment → SSH → `kk-NAME`.

## Develop

```sh
make check    # format, vet, race tests, model checker, mutants, SDK
```

Guarantees: the properties in `internal/core/model_test.go`. Design: `ARCHITECTURE.md`.

MIT, see `LICENSE`.
