# Install Kekkai

For an agent installing Kekkai for a person, or the part of it they lack: "set up the kekkai MCP" on a host that already runs Kekkai is this too. You do the work: run every command yourself, read every result yourself, and check each step before the next. The person decides, once, up front; after that they act only where a command needs their password (`sudo`), and then you give them the one exact line to run and check its effect yourself. Ask them for decisions, never for output to paste.

Releases: `https://github.com/habituallyidle/kekkai/releases/latest/download/NAME`, NAME one of `kekkai`, `kekkai-guest`, `build-image.sh`, `SHA256SUMS`. Repository files: `https://raw.githubusercontent.com/habituallyidle/kekkai/main/PATH`.

## 1. Survey

Find out, without changing anything: the OS and architecture (`uname -sm`); on Linux, whether `/dev/kvm` exists and the user can open it, total memory, whether `docker` runs, whether `unshare --user --map-root-user --mount true` succeeds, whether `systemctl --user` answers. Which harness you run in (Claude Code, Codex, Cursor, …), and how it registers an MCP server and where it reads skills or instructions: its own documentation or command help says.

What is installed already, here or on the host the person names: `kekkai` on `PATH` or in `~/.local/bin`; a data folder (`$KEKKAI_DIR`, `~/.local/share/kekkai`, or one `kekkai.json` names) where `kekkai -dir DIR list` answers; its images (`DIR/images/*`); a policy file (`~/.config/kekkai/policy.toml`, or one an existing `kekkai mcp` command names); an MCP server running `kekkai mcp` in this harness's configuration; the skill.

Done when you can say what this machine can host, and which steps below are done already. Kekkai runs VMs only on x86_64 Linux with KVM.

## 2. Plan

Skip every step the survey found done, and every question only a skipped step needs: an existing data folder, image or policy is kept as it is, and its values are the plan's. Ask every remaining question at once, each with its recommended value first and a line on why. Use the harness's way of asking with choices if it has one.

1. **Where sandboxes run.** Recommended: this machine, when the survey says it can host. Otherwise (a Mac, no KVM) a Linux host the person reaches by `ssh`: ask its name, and run everything below there through `ssh HOST`. With no such host there is nothing to install: say so and stop.
2. **Data folder.** Recommended `~/.local/share/kekkai`: needs no root.
3. **Memory for all sandboxes together.** Recommended half the host's memory, and 2048 MiB for the largest one.
4. **The image.** Recommended `dev`: Debian with git, curl, Python and Node (below), 4096 MiB of disk.
5. **What sandboxes may reach.** Recommended `github.com`, `*.github.com`, `*.githubusercontent.com`, `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`. Anything else is refused.
6. **Which agents use it.** Recommended: this agent, through `kekkai mcp` and the skill. Ssh into sandboxes, for Rex or T3 Code: recommended off; on only if the person uses one. Then which way: recommended `ssh-config`, a `Host kk-*` block on their machine, which opens no port; or the gateway, a service on the host's port 2222 that every device reaches with nothing set up, for someone on several machines.

Then show the plan as a short list of what will be installed and changed where, and go on when the person agrees.

## 3. Host

On the host chosen, each check first, its fix only when it fails:

- **KVM.** The user can open `/dev/kvm`. Fix (person, `sudo`): `sudo usermod -aG kvm USER`, then a new login.
- **User namespaces.** The `unshare` line from the survey succeeds. On Ubuntu 23.10 and later AppArmor blocks it: fix (person, `sudo`): `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, and the same line in `/etc/sysctl.d/60-kekkai.conf` to keep it.
- **Firecracker.** `firecracker --version` answers. Fix: the latest release's `firecracker-VERSION-x86_64` from `https://github.com/firecracker-microvm/firecracker/releases`, installed as `~/.local/bin/firecracker`.
- **Guest kernel.** A `vmlinux` in the data folder. Fix: the guest kernel Firecracker's `docs/getting-started.md` names for that Firecracker version.
- **Docker**, for building images. Fix: the distribution's package, and the user in the `docker` group (person, `sudo`).

Done when every check passes.

## 4. Kekkai

1. Download `kekkai`, `kekkai-guest`, `build-image.sh` and `SHA256SUMS`, and run `sha256sum -c SHA256SUMS`. A mismatch stops the install.
2. `kekkai` and `kekkai-guest` into `~/.local/bin` (on `PATH`), mode 755.
3. `kekkai -dir DIR init -kernel DIR/vmlinux -memory-mib N -max-sandbox-mib M`. Without a systemd user session add `-limits off`. `kekkai init -h` lists the rest.

Done when `kekkai -dir DIR list` prints `[]`.

## 5. Image

Build from this Dockerfile, beside copies of `examples/session` and `examples/ssh-server` (mode 755). Without ssh, leave out `openssh-server` and the `ssh-server` line; without an agent session, `tmux`, Claude Code and the `session` line:

```Dockerfile
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git python3 nodejs npm tmux openssh-server \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && groupadd -g 1000 agent && useradd -u 1000 -g 1000 -d /work -s /bin/bash agent
RUN HOME=/opt/claude bash -c "curl -fsSL https://claude.ai/install.sh | bash" \
 && ln -s "$(readlink -f /opt/claude/.local/bin/claude)" /usr/local/bin/claude && chmod -R a+rX /opt/claude
COPY session ssh-server /usr/local/bin/
```

`docker build -t kekkai-dev .`, then `sh build-image.sh kekkai-dev ~/.local/bin/kekkai-guest DIR/images dev 4096`.

Done when this passes and leaves nothing behind:

```sh
kekkai -dir DIR create probe '{"image":"dev","egress":["github.com"]}' && kekkai -dir DIR start probe
kekkai -dir DIR exec probe -- git ls-remote https://github.com/habituallyidle/kekkai HEAD
kekkai -dir DIR destroy probe
```

## 6. Agents

1. **Policy.** Write `~/.config/kekkai/policy.toml` from `examples/policy.toml`, with the image, sizes and hosts of the plan, and no secrets. A secret is added later by name in the policy, its value an environment variable of the `kekkai mcp` process.
2. **MCP.** Register a stdio MCP server named `kekkai` in the harness's configuration, the harness's own way (its CLI, or its config file). Its command: `KEKKAI -dir DIR mcp -policy POLICY`, every path absolute. With a remote host: `ssh HOST KEKKAI -dir DIR mcp -policy POLICY`, KEKKAI the full path there, since ssh's own `PATH` may leave out `~/.local/bin`. A harness that takes only MCP over HTTP: `kekkai mcp -listen` with `$KEKKAI_MCP_TOKEN` (the README), as a service of the host.
3. **Skill.** The folder `skills/kekkai` (`SKILL.md`, `INSTALL.md`) where the harness reads skills, as a folder `kekkai`. A harness without skills: the folder anywhere stable, and one line in the instructions file it reads (`AGENTS.md`, or its own): "Before using the kekkai tools, read PATH/SKILL.md."
4. **Ssh**, when on: the image needs `openssh-server` and `ssh-server` (step 5); an existing image without `/usr/local/bin/ssh-server` is built again, under its own name, and the sandboxes made from it are made again. Add `[images.dev.ssh]` to the policy (`program = "ssh-server"`, `port = 2222`, `user = "agent"`, `authorized_keys = "~/.ssh/authorized_keys"`, which must list the person's key). For `ssh-config`: write the output of `KEKKAI -dir DIR mcp -policy POLICY ssh-config HOST` (run where Kekkai is; HOST is how the person's machine reaches it with `ssh`) to `~/.ssh/kekkai.config` on their machine, and `Include ~/.ssh/kekkai.config` as the first line of `~/.ssh/config`. For the gateway: a `systemctl --user` service running `KEKKAI -dir DIR mcp -policy POLICY -ssh :2222`, with `loginctl enable-linger` so it runs with no one logged in.

Ssh is how the person's own tools reach a sandbox, each bringing its own server, which stays in the sandbox's home until it is destroyed:

- **A terminal**: `ssh kk-NAME`; its agent session: `ssh -t kk-NAME session attach` (gateway: `ssh -t -p 2222 NAME@HOST session attach`). Rex in a new tab: `rex run -- ssh -t kk-NAME session attach`.
- **Rex's command palette** (ssh-config only): `examples/rex/kekkai.lua` copied to `~/.config/rex/kekkai.lua`, and in `~/.config/rex/init.lua` the line `require("kekkai").setup{ call = { "ssh", "HOST", "KEKKAI", "-dir", "DIR", "mcp", "-policy", "POLICY" } }`, the words of the MCP command of step 2 (paths absolute). `rex config check`, then `rex config reload`. It adds Kekkai: Attach…, Shell… and New…, each a new tab, and Stop…, Sleep… and Destroy… (which asks first).
- **Rex**: `rex server install ssh://kk-NAME`, once per sandbox. It installs Rex in `~/.local/bin`, then says it found no systemd to start a server at boot: a sandbox has none, and `rex -S ssh://kk-NAME …` starts one when it connects. `rex hosts add kk-NAME ssh://kk-NAME` names it. Rex downloads itself: the image's `egress` needs `pkgs.superlogical.com`, `blob.superlogical.com` and `dl.superlogical.com`.
- **T3 Code**: Settings → Environments → Add environment → SSH, host `kk-NAME`. It installs itself from GitHub's releases: the image's `egress` needs `github.com` and `release-assets.githubusercontent.com`.

Done when, through the MCP tools, `create(name: "hello")`, then `run(name: "hello", command: "uname -a")`, then `destroy(name: "hello")` all succeed. With ssh on, before the destroy (gateway: `-p 2222 hello@HOST` for `kk-hello`):

```sh
ssh kk-hello true
ssh kk-hello stat -c %a /tmp                        # 1777
rex server install --yes ssh://kk-hello; rex -S ssh://kk-hello ls     # when the person uses Rex: a table, not "rex was not found"
rex do kekkai_shell name=hello                      # with the palette module: a tab at hello's prompt (agent@kekkai), no error above it
ssh -f -N -o ExitOnForwardFailure=yes -L 2999:127.0.0.1:2222 kk-hello && ssh-keyscan -p 2999 127.0.0.1 | grep -q ed25519   # port forwards, which T3 Code needs
pkill -f 'L 2999:127.0.0.1:2222'
```

## 7. Report

What was installed where, the commands that check it, and what was left out of the plan. Mention that the MCP tools take effect in the agent's next session.
