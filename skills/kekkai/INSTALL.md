# Install Kekkai

For an agent installing Kekkai for a person, or the part of it they lack: "set up the kekkai MCP" on a host that already runs Kekkai is this too. You do the work: run every command yourself, read every result yourself, and check each step before the next. The person decides, once, up front; after that they act only where a command needs their password (`sudo`), and then you give them the one exact line to run and check its effect yourself. Ask them for decisions, never for output to paste.

Releases: `https://github.com/habituallyidle/kekkai/releases/latest/download/NAME`, NAME one of `kekkai`, `kekkai-guest`, `build-image.sh`, `SHA256SUMS`. Repository files: `https://raw.githubusercontent.com/habituallyidle/kekkai/main/PATH`.

## 1. Survey

Find out, without changing anything: the OS and architecture (`uname -sm`); on Linux, whether `/dev/kvm` exists and the user can open it, total memory, whether `docker` runs, whether `unshare --user --map-root-user --mount true` succeeds, whether `systemctl --user status` answers. Which harness you run in (Claude Code, Codex, Cursor, …), and how it registers an MCP server and where it reads skills or instructions: its own documentation or command help says. On the person's own machine (this one, or theirs when you run elsewhere): whether they use Rex (`rex` on `PATH`, or `~/.config/rex/init.lua`; then `rex version`) or T3 Code (the app, or `~/.t3`).

What is installed already, here or on the host the person names: `kekkai` on `PATH` or in `~/.local/bin`; a data folder (`$KEKKAI_DIR`, `~/.local/share/kekkai`, or one `kekkai.json` names) where `kekkai -dir DIR list` answers; its images (`DIR/images/*`); a policy file (`~/.config/kekkai/policy.toml`, or one an existing `kekkai mcp` command names); an MCP server running `kekkai mcp` in this harness's configuration; the skill.

Done when you can say what this machine can host, and which steps below are done already. Kekkai runs VMs only on x86_64 Linux with KVM.

## 2. Plan

Skip every step the survey found done, and every question only a skipped step needs: an existing data folder, image or policy is kept as it is, and its values are the plan's. Ask every remaining question at once, each with its recommended value first and a line on why. Use the harness's way of asking with choices if it has one.

1. **Where sandboxes run.** Recommended: this machine, when the survey says it can host. Otherwise (a Mac, no KVM) a Linux host the person reaches by `ssh`: ask its name, and run everything below there through `ssh HOST`. With no such host there is nothing to install: say so and stop.
2. **Data folder.** Recommended `~/.local/share/kekkai`: needs no root.
3. **Memory for all sandboxes together.** Recommended half the host's memory, and 2048 MiB for the largest one.
4. **The image.** Recommended `dev`: Debian with git, curl, Python, Node and Claude Code (below), 6144 MiB of disk.
5. **What sandboxes may reach.** Recommended: Claude Code's `api.anthropic.com`, `claude.ai`, `claude.com`, `platform.claude.com`; then `github.com`, `*.github.com`, `*.githubusercontent.com`, `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`; with Rex, `pkgs.superlogical.com`, `blob.superlogical.com`, `dl.superlogical.com`. Anything else is refused.
6. **Which agents use it.** Recommended: this agent, through `kekkai mcp` and the skill.
7. **Their own tools in sandboxes.** Ssh into sandboxes: recommended on when the survey found Rex or T3 Code, else off. Then which way: recommended `ssh-config`, a `Host kk-*` block on their machine, which opens no port; or the gateway, a service on the host's port 2222 that every device reaches with nothing set up, for someone on several machines. When the survey found Rex, also: Kekkai in Rex's command palette (Attach, Shell, New, Stop, Sleep, Destroy, each sandbox a Rex host), recommended on; it needs `ssh-config`. When it found T3 Code: Kekkai as an agent in T3 Code, recommended on: each project's threads run in a sandbox of their own, cloned from the project's git remote; it needs no ssh into sandboxes.

Then show the plan as a short list of what will be installed and changed where, and go on when the person agrees.

## 3. Host

On the host chosen, each check first, its fix only when it fails:

- **KVM.** The user can open `/dev/kvm`. Fix (person, `sudo`): `sudo usermod -aG kvm USER`, then a new login.
- **User namespaces.** The `unshare` line from the survey succeeds. On Ubuntu 23.10 and later AppArmor blocks it: fix (person, `sudo`): `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, and the same line in `/etc/sysctl.d/60-kekkai.conf` to keep it.
- **Firecracker.** `firecracker --version` answers. Fix: the latest release's `firecracker-VERSION-x86_64.tgz` from `https://github.com/firecracker-microvm/firecracker/releases`, checked against its `.sha256.txt`; from it, `release-VERSION-x86_64/firecracker-VERSION-x86_64` installed as `~/.local/bin/firecracker`, mode 755.
- **Guest kernel.** A `vmlinux` in the data folder. Fix: the kernel lines of the "Getting a rootfs and guest kernel image" script in Firecracker's `docs/getting-started.md` (they find the newest CI build's `vmlinux-*` for the architecture), the file saved as `DIR/vmlinux`.
- **Docker**, for building images. Fix (person, `sudo`): the distribution's package (`docker.io` on Ubuntu), and the user in the `docker` group, then a new login.

Done when every check passes.

## 4. Kekkai

1. Download `kekkai`, `kekkai-guest`, `build-image.sh` and `SHA256SUMS`, and run `sha256sum -c SHA256SUMS`. A mismatch stops the install.
2. `kekkai` and `kekkai-guest` into `~/.local/bin` (on `PATH`), mode 755.
3. `kekkai -dir DIR init -kernel DIR/vmlinux -memory-mib N -max-sandbox-mib M`. Without a systemd user session add `-limits off`. `kekkai -dir DIR init -h` lists the rest. Kekkai v0.6.1 and earlier keep `firecracker` as typed, which a service or ssh's ProxyCommand cannot find without the login `PATH`: there, give `-firecracker` the absolute path.

Done when `kekkai -dir DIR list` prints `[]`.

## 5. Image

Build from this Dockerfile, beside copies of `examples/session`, `examples/agent` and `examples/ssh-server` (mode 755), `examples/claude.json` and `examples/managed-settings.json`: Claude Code starts without its first-run questions, without asking for permissions (the sandbox is the boundary) and without updating itself. `agent` is the one file that knows the agent: how it starts, continues and speaks ACP; for another agent (OpenCode, Codex, …) install that one instead and write its own `agent`, as another image. Without ssh, leave out `openssh-server` and the `ssh-server` line; without an agent session, `tmux`, Claude Code and the lines after `ssh-server`; without T3 Code, the `claude-agent-acp` line (Claude Code's agent for ACP clients):

```Dockerfile
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git jq python3 nodejs npm tmux openssh-server \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && groupadd -g 1000 agent && useradd -u 1000 -g 1000 -d /work -s /bin/bash agent
RUN HOME=/opt/claude bash -c "curl -fsSL https://claude.ai/install.sh | bash" \
 && ln -s "$(readlink -f /opt/claude/.local/bin/claude)" /usr/local/bin/claude && chmod -R a+rX /opt/claude
RUN npm install -g @agentclientprotocol/claude-agent-acp
COPY session agent ssh-server /usr/local/bin/
COPY managed-settings.json /etc/claude-code/managed-settings.json
COPY --chown=1000:1000 claude.json /work/.claude.json
```

`docker build -t kekkai-dev .`, then `sh build-image.sh kekkai-dev ~/.local/bin/kekkai-guest DIR/images dev 6144`.

Done when this passes and leaves nothing behind:

```sh
kekkai -dir DIR create probe '{"image":"dev","egress":["github.com"]}' && kekkai -dir DIR start probe
kekkai -dir DIR exec probe -- git ls-remote https://github.com/habituallyidle/kekkai HEAD
kekkai -dir DIR destroy probe
```

## 6. Agents

1. **Policy.** Write `~/.config/kekkai/policy.toml` from `examples/policy.toml`, with the image, sizes and hosts of the plan; `max_mem_mib` no larger than `-max-sandbox-mib`. Its secrets are names; their values are environment variables of the `kekkai mcp` process, kept on the host in `~/.config/kekkai/secrets.env` (mode 600, `NAME=value` lines), which only the person writes:
   - **Claude Code's sign-in**, for the agent sessions: the person runs `claude setup-token` on their own machine (a long-lived token of their Claude subscription), then on the host `umask 077; mkdir -p ~/.config/kekkai; cat >> ~/.config/kekkai/secrets.env` and types `CLAUDE_CODE_OAUTH_TOKEN=` and the token, Enter, Ctrl-D. Never ask for the token, never print the file: check it with `grep -c '^CLAUDE_CODE_OAUTH_TOKEN=' ~/.config/kekkai/secrets.env`. Without it, leave `CLAUDE_CODE_OAUTH_TOKEN` out of `default_secrets`.
   - The same way, `GH_TOKEN` when the person wants sandboxes to push.
2. **MCP.** On the host, `~/.local/bin/kekkai-mcp` (mode 755), which gives `kekkai mcp` the secrets:
   ```sh
   #!/bin/sh
   set -a; [ ! -r "$HOME/.config/kekkai/secrets.env" ] || . "$HOME/.config/kekkai/secrets.env"; set +a
   exec KEKKAI -dir DIR mcp -policy POLICY "$@"
   ```
   KEKKAI, DIR and POLICY absolute. Register a stdio MCP server named `kekkai` in the harness's configuration, the harness's own way (its CLI, or its config file), with the command `WRAPPER` (that file's absolute path), or with a remote host `ssh HOST WRAPPER`. A harness that takes only MCP over HTTP: `WRAPPER -listen ADDR` with `$KEKKAI_MCP_TOKEN` (the README), as a service of the host.
3. **Skill.** The folder `skills/kekkai` (`SKILL.md`, `INSTALL.md`) where the harness reads skills, as a folder `kekkai`. A harness without skills: the folder anywhere stable, and one line in the instructions file it reads (`AGENTS.md`, or its own): "Before using the kekkai tools, read PATH/SKILL.md."
4. **Ssh**, when on: the image needs `openssh-server` and `ssh-server` (step 5); an existing image without `/usr/local/bin/ssh-server` is built again, under its own name, and the sandboxes made from it are made again. Add `[images.dev.ssh]` to the policy (`program = "ssh-server"`, `port = 2222`, `user = "agent"`, `authorized_keys = "~/.ssh/authorized_keys"`, the host user's file, read when a sandbox boots: it must list the person's key). For `ssh-config`, first `ssh -o BatchMode=yes HOST true` succeeds from their machine, since the ProxyCommand runs `ssh HOST` with no terminal for a prompt: if not, their key goes to the host (`ssh-copy-id HOST`; no key yet: `ssh-keygen -t ed25519`) and they accept its host key once. Then write the output of `KEKKAI -dir DIR mcp -policy POLICY ssh-config HOST` (run where Kekkai is; HOST is how the person's machine reaches it with `ssh`) to `~/.ssh/kekkai.config` on their machine, and `Include ~/.ssh/kekkai.config` as the first line of `~/.ssh/config` (created when missing). It needs OpenSSH 9.6 or later there (`ssh -V`). When their `~/.ssh/kekkai.config` already has another host's `Host kk-*` block, this host gets a prefix of its own: `ssh-config -alias PREFIX HOST` (lowercase letters and digits, then `-`, such as `nas-`), its block added to the same file, and Rex's `setup` for it gets `alias = "PREFIX"`. For the gateway: a `systemctl --user` service running `WRAPPER -ssh :2222`, with `loginctl enable-linger` so it runs with no one logged in; the login name is the sandbox (`ssh -p 2222 NAME@HOST`), its host key `DIR/ssh/host`, and a key in `authorized_keys` must be a plain line (no options). Agent and X11 forwarding are refused.
5. **Rex**, when the plan has it (on the person's machine, with `ssh-config` done; Rex itself installed: on macOS the app, on Linux `curl -fsSL https://pkgs.superlogical.com/rex/install.sh | sh`, which uses `sudo`): download `https://raw.githubusercontent.com/habituallyidle/kekkai/main/examples/rex/kekkai.lua` to `~/.config/rex/kekkai.lua`; back up `~/.config/rex/init.lua` (create it when missing) and add the line `require("kekkai").setup{ call = { "ssh", "HOST", "WRAPPER" }, rex_hosts = true }`, the words of the MCP command of step 2 (on the host itself: `call = { "WRAPPER" }`). `rex config check` must report no error, or restore the backup and say why; then `rex config reload`, and `rex actions | grep kekkai_` lists eight actions. Tell the person: in the palette, type Kekkai.
6. **T3 Code**, when the plan has it (on the person's machine; the host runs Kekkai v0.6.2 or later): the policy's image has `acp = "agent acp"` and the image that agent (section 5). The release's `kekkai` for their machine (`kekkai-darwin-arm64` on a Mac, `kekkai-linux-arm64`, or `kekkai`), checked against `SHA256SUMS`, as `~/.local/bin/kekkai`, mode 755. In T3 Code: Settings → Providers → Add provider → Show more → Local ACP command, executable that file, arguments `acp` and then each word of the MCP command of step 2, name Kekkai; or, with T3 Code closed, the same in `~/.t3/userdata/settings.json` (back it up first): under `providerInstances`, `"kekkai": {"driver": "acpRegistry", "displayName": "Kekkai", "enabled": true, "config": {"source": "local", "commandPath": "FILE", "commandArgs": ["acp", "WORD", …]}}`. For each further image with its own agent, another provider whose arguments start `acp -image IMAGE`. A thread's project needs a git remote `origin`: its sandbox is the one the tool `open` gives that repository and branch (Rex's Open repo… gives the same), cloned into `/work/REPO`, and the work comes back by being pushed: with `GH_TOKEN` in the image's `secrets`, add the arguments `-secret GH_TOKEN` after `acp` (and in Rex's setup, `secrets = { "GH_TOKEN" }`) for private repositories and pushing. Each thread in its own worktree is its own branch and so its own sandbox: to close it when the thread settles, the person adds a project action (the project's Actions → Add action) with the command `FILE close WORD …` (the same MCP command) and "Run on settle" on; a sandbox with work not pushed is stopped, not destroyed. Tell the person: pick Kekkai in a thread's model picker.

Ssh is how the person's own tools reach a sandbox, each bringing its own server, which stays in the sandbox's home until it is destroyed:

- **A terminal**: `ssh kk-NAME`; its agent session: `ssh -t kk-NAME session attach` (gateway: `ssh -t -p 2222 NAME@HOST session attach`). Rex in a new tab: `rex run -- ssh -t kk-NAME session attach`.
- **Rex's command palette**: step 5 above, when the plan has it.
- **Rex**: with the palette's `rex_hosts = true`, New… makes each sandbox a Rex host `kk-NAME`, Add to Rex… does it for one made otherwise, and Destroy… removes the host. By hand: `rex server install ssh://kk-NAME` once per sandbox, which adds the host too, and after a destroy `rex hosts remove kk-NAME`. The install says it found no systemd to start a server at boot: a sandbox has none, and `rex -S kk-NAME …` starts one when it connects. Rex downloads itself: the image's `egress` needs `pkgs.superlogical.com`, `blob.superlogical.com` and `dl.superlogical.com`.
- **T3 Code**: Settings → Environments → Add environment → SSH, host `kk-NAME`. It installs itself from GitHub's releases: the image's `egress` needs `github.com` and `*.githubusercontent.com`.

Done when `create`, `run` and `destroy` succeed. The harness loads new MCP tools in its next session, so check them now through `call`, a tool call with its arguments on standard input: `WRAPPER call create <<<'{"name":"hello"}'`, `WRAPPER call run <<<'{"name":"hello","command":"uname -a"}'`, and last `WRAPPER call destroy <<<'{"name":"hello"}'`. With step 6, in a project with a remote: `t3 thread start --provider kekkai --model default --wait . 'Run uname -n'` (after `t3 project add .` when T3 Code has no such project) answers `kekkai` (its first thread waits for the sandbox and the clone). With ssh on, before the destroy (gateway: `-p 2222 hello@HOST` for `kk-hello`):

```sh
ssh kk-hello true
ssh kk-hello stat -c %a /tmp                        # 1777
rex server install --yes ssh://kk-hello; rex -S ssh://kk-hello ls     # Rex without step 5, by hand: a table, not "rex was not found"
rex do kekkai_rex name=hello; rex -S kk-hello ls   # with step 5: hello becomes the Rex host kk-hello
rex do kekkai_shell name=hello                      # with step 5: a tab at hello's prompt (agent@kekkai), no error above it
ssh -f -N -o ExitOnForwardFailure=yes -L 2999:127.0.0.1:2222 kk-hello && ssh-keyscan -p 2999 127.0.0.1 | grep -q ed25519   # port forwards, which T3 Code needs
pkill -f '^ssh -f -N .*-L 2999:127.0.0.1:2222'   # anchored: unanchored, it matches the shell running this line
```

## 7. Report

What was installed where, the commands that check it, and what was left out of the plan. Mention that the MCP tools take effect in the agent's next session.
