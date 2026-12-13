#!/usr/bin/env python3
"""Checks that the model checkers have teeth: each deliberate bug below must make it fail.

A surviving mutant means either the property that would catch it is missing from its
package's tests (the model checkers of core and policy, the ssh gateway's), or the mutated code is redundant and should be deleted.
Run from the repository root: python3 tools/mutants.py
"""
import pathlib
import signal
import subprocess
import sys

CORE = pathlib.Path("internal/core/core.go")
POLICY = pathlib.Path("internal/policy/policy.go")
CORE_MUTANTS = [
    ("boot ignores the memory budget",
     "if live+r.Spec.MemMiB > lim.MemMiB {", "if false {"),
    ("Start ignores the memory budget",
     "\tif wanted > lim.MemMiB {\n\t\treturn s, ErrCapacity\n\t}\n\tn := clone(s)\n\tr.Desired = Running", "\tn := clone(s)\n\tr.Desired = Running"),
    ("stopping a disposable keeps it",
     "\t\twant = Gone\n\t}\n\tif r.Desired == Gone", "\t\twant = Stopped\n\t}\n\tif r.Desired == Gone"),
    ("two sandboxes may share a slot",
     "\t\tif !used[i] {", "\t\tif true {"),
    ("a dead persistent sandbox restarts on its own",
     "\t\t\t} else {\n\t\t\t\tr.Desired = Stopped\n\t\t\t}", "\t\t\t}"),
    ("a dead disposable sandbox is kept",
     "\t\t\tif r.Spec.Lifetime == Disposable {\n\t\t\t\tr.Desired = Gone\n\t\t\t} else {", "\t\t\tif false {\n\t\t\t\tr.Desired = Gone\n\t\t\t} else {"),
    ("Start ignores a volume in use",
     "held && holder != id {\n\t\treturn s, ErrVolumeBusy", "false && held && holder != id {\n\t\treturn s, ErrVolumeBusy"),
    ("a sleeping sandbox gives up its volume",
     "r.Spec.Volume == volume && (r.Desired == Running || r.Desired == Asleep)", "r.Spec.Volume == volume && r.Desired == Running"),
    ("a volume is replaced under a VM that was told to stop and has not ended",
     "if s[id].Spec.Volume == volume && w[id].Alive {", "if false {"),
    ("a volume is replaced under memory saved of it that a start can still wake",
     "r.Desired != Gone && w[id].SnapRun != 0", "r.Desired != Gone && false"),
    ("a volume with no name has a holder",
     "volume != \"\" && r.Spec.Volume == volume", "r.Spec.Volume == volume"),
    ("a VM boots on a volume whose VM is still alive",
     "(w[id].Alive || w[id].SnapRun != 0) {", "(w[id].SnapRun != 0) {"),
    ("a VM boots on a volume while another sandbox still has memory saved with it",
     "(w[id].Alive || w[id].SnapRun != 0) {", "w[id].Alive {"),
    ("saved memory is resumed whatever run it came from",
     "(r.Desired == Running && r.Launched != r.Run && o.SnapRun == r.Run-1))", "(r.Desired == Running && r.Launched != r.Run))"),
    ("a sandbox whose memory was lost stays asleep",
     "\t\tcase r.Desired == Asleep && !current && o.SnapRun != r.Run:", "\t\tcase false:"),
    ("a suspended VM is left alive",
     "\t\t\tcase o.Alive: // its memory is saved; the VM itself is still to end\n\t\t\t\tfirst = append(first, Action{Halt, id, o.Run})\n", ""),
    ("stopping keeps the saved memory",
     "\t\t\tcase stale:\n\t\t\t\tremoves = append(removes, Action{DropSnapshot, id, 0})\n\t\t\tcase !o.Disk:\n\t\t\t\tmakes", "\t\t\tcase !o.Disk:\n\t\t\t\tmakes"),
    ("a disposable sandbox can sleep",
     "if !lim.Suspend || r.Spec.Lifetime == Disposable {", "if !lim.Suspend {"),
    ("used-up memory is kept beside a running VM",
     "\t\t\tcase stale:\n\t\t\t\tremoves = append(removes, Action{DropSnapshot, id, 0})\n\t\t\tcase current:\n", "\t\t\tcase current:\n"),
    ("a start is not recorded before it is attempted",
     "\t\tr.Launched = r.Run\n\t\tn[next.id] = r\n", "\t\tn[next.id] = r\n"),
    ("a record is forgotten while its disk exists",
     "\t\t\tcase o.Disk: // removing the disk removes memory saved beside it\n\t\t\t\tremoves = append(removes, Action{RemoveDisk, id, 0})\n\t\t\tdefault:", "\t\t\tdefault:"),
    ("a VM of an old run is left alive",
     "\t\t\tcase current:\n\t\t\tcase o.Alive:\n\t\t\t\tfirst = append(first, Action{Halt, id, o.Run})\n\t\t\tcase !o.Disk:\n\t\t\t\tmakes = append(makes, Action{MakeDisk, id, 0})\n\t\t\tcase valid:",
     "\t\t\tcase current:\n\t\t\tcase o.Alive:\n\t\t\tcase !o.Disk:\n\t\t\t\tmakes = append(makes, Action{MakeDisk, id, 0})\n\t\t\tcase valid:"),
    ("a stopped sandbox is left running",
     "\t\tcase Stopped:\n\t\t\tswitch {\n\t\t\tcase o.Alive:\n\t\t\t\tfirst = append(first, Action{Halt, id, o.Run})\n\t\t\tcase stale:", "\t\tcase Stopped:\n\t\t\tswitch {\n\t\t\tcase stale:"),
    ("a destroyed sandbox is left running",
     "\t\t\tcase o.Alive:\n\t\t\t\tfirst = append(first, Action{Halt, id, o.Run})\n\t\t\tcase o.Disk: // removing", "\t\t\tcase o.Disk: // removing"),
    ("an env of any size is accepted",
     "if len(s.Env) > MaxEnvBytes {", "if false {"),
    ("an env of the most allowed is refused",
     "if len(s.Env) > MaxEnvBytes {", "if len(s.Env) >= MaxEnvBytes {"),
    ("expiry is ignored",
     "now-r.CreatedAt >= r.Spec.TTLSeconds {", "false {"),
]

# What kekkai mcp grants: caught by internal/policy/model_test.go and policy_test.go.
POLICY_MUTANTS = [
    ("the most a caller may have is not counted",
     "if !contains(existing, id) && ours >= p.MaxSandboxes {", "if false {"),
    ("an existing name is refused when the most is reached",
     "if !contains(existing, id) && ours >= p.MaxSandboxes {", "if ours >= p.MaxSandboxes {"),
    ("others' sandboxes are counted as a caller's",
     "if _, mine := p.Name(other); mine {", "if _, mine := p.Name(other); mine || true {"),
    ("the prefix is dropped from the id",
     "return core.ID(p.Prefix + name), nil", "return core.ID(name), nil"),
    ("a name of any characters is accepted",
     "if !lowerDigits(name, 1, 40) || name[0] == '-' {", "if name == \"\" {"),
    ("a name may start with a dash",
     "if !lowerDigits(name, 1, 40) || name[0] == '-' {", "if !lowerDigits(name, 1, 40) {"),
    ("an image the policy lacks is granted",
     "\tif !ok {\n\t\treturn Plan{}, fmt.Errorf(\"%w: no image", "\tif !ok && false {\n\t\treturn Plan{}, fmt.Errorf(\"%w: no image"),
    ("memory over the image's most is granted",
     "plan.MemMiB < 256 || plan.MemMiB > image.MaxMemMiB", "plan.MemMiB < 256"),
    ("memory under 256 MiB is granted",
     "plan.MemMiB < 256 || plan.MemMiB > image.MaxMemMiB", "plan.MemMiB > image.MaxMemMiB"),
    ("vcpus over the image's most are granted",
     "plan.VCPUs < 1 || plan.VCPUs > image.MaxVCPUs", "plan.VCPUs < 1"),
    ("no vcpus are granted",
     "plan.VCPUs < 1 || plan.VCPUs > image.MaxVCPUs", "plan.VCPUs > image.MaxVCPUs"),
    ("the memory asked for is ignored",
     "\t\tplan.MemMiB = *r.MemMiB\n", ""),
    ("the vcpus asked for are ignored",
     "\t\tplan.VCPUs = *r.VCPUs\n", ""),
    ("a secret the image does not offer is given",
     "\t\tif !contains(image.Secrets, secret) {\n\t\t\treturn Plan{}", "\t\tif false {\n\t\t\treturn Plan{}"),
    ("a secret the host lacks is promised",
     "if !has(secret) {", "if false {"),
    ("a secret asked for twice is given twice",
     "\t\tif contains(plan.Secrets, secret) {\n\t\t\tcontinue\n\t\t}\n", ""),
    ("the image's default secrets are not given",
     "asked := image.DefaultSecrets", "var asked []string"),
    ("the secrets asked for are ignored",
     "\tif r.Secrets != nil {\n\t\tasked = *r.Secrets\n\t}\n", ""),
    ("the image's environment is shared with the plan, and written through",
     "\t\tplan.Env = map[string]string{}\n\t\tfor key, value := range image.Env {\n\t\t\tplan.Env[key] = value\n\t\t}", "\t\tplan.Env = image.Env\n\t\tif plan.Env == nil {\n\t\t\tplan.Env = map[string]string{}\n\t\t}"),
    ("the ssh server is not given the host's keys",
     "\t\tplan.Env[\"SSH_AUTHORIZED_KEYS\"] = keys\n", ""),
    ("the ssh server is not started",
     "\t\tplan.Workload = []string{image.SSH.Program}\n", ""),
    ("an ssh server with no user is a policy",
     "case image.SSH != nil && (!account(image.SSH.User) || image.SSH.User[0] == '-'):", "case false:"),
    ("an account may have any character",
     "&& r != '_' && r != '-'", "&& false"),
    ("a login reaches a sandbox whose image has no ssh server",
     "\tif server == nil {\n\t\treturn SSH{}, fmt.Errorf(", "\tif server == nil {\n\t\tserver = &SSH{}\n\t}\n\tif false {\n\t\treturn SSH{}, fmt.Errorf("),
]

GATEWAY = pathlib.Path("internal/adapters/sshgateway/sshgateway.go")
GATEWAY_MUTANTS = [
    ("a key listed with options logs in, its limits not kept",
     "if len(options) == 0 && string(listed.Marshal()) == offered {", "if len(options) >= 0 && string(listed.Marshal()) == offered {"),
    ("any key listed or not logs in",
     "if len(options) == 0 && string(listed.Marshal()) == offered {", "if len(options) == 0 && listed != nil && offered != \"\" {"),
    ("the sandbox may open the client's agent",
     "return kind == \"forwarded-tcpip\" || kind == \"forwarded-streamlocal@openssh.com\"", "return true"),
    ("the client may open any channel",
     "return kind == \"session\" || kind == \"direct-tcpip\" || kind == \"direct-streamlocal@openssh.com\"", "return true"),
    ("the sandbox's host keys reach the client",
     "\tcase from == fromSandbox && global:\n\t\t// Its host keys (hostkeys-00@openssh.com) would be taken for the gateway's.\n\t\treturn false\n", ""),
    ("the client's agent is forwarded into the sandbox",
     "return kind != \"auth-agent-req@openssh.com\" && kind != \"x11-req\"", "return kind != \"x11-req\""),
    ("the client's display is forwarded into the sandbox",
     "return kind != \"auth-agent-req@openssh.com\" && kind != \"x11-req\"", "return kind != \"auth-agent-req@openssh.com\""),
    ("a login outlives the gateway that was told to stop",
     "\tdefer context.AfterFunc(ctx, func() { _ = conn.Close() })() // told to stop: so is every login\n", ""),
    ("logins in progress may fill every place",
     "if l.all >= handshakes || l.from[host] >= handshakesBy {", "if l.from[host] >= handshakesBy {"),
    ("one address may fill every place for logins in progress",
     "if l.all >= handshakes || l.from[host] >= handshakesBy {", "if l.all >= handshakes {"),
    ("every IPv6 address of one host counts apart",
     "\treturn ip.Mask(net.CIDRMask(64, 128)).String()", "\treturn host"),
    ("a place for a login in progress is never given back",
     "\tl.all--\n", ""),
    ("a channel is closed before the answer to its last request is passed on",
     "\ttoReplying.Lock()\n\t_ = to.Close()\n\ttoReplying.Unlock()", "\t_ = to.Close()"),
    ("a channel ends before what was printed reaches the client",
     "\t<-copied\n\ttoReplying.Lock()", "\ttoReplying.Lock()"),
    ("a channel's input ends before what it printed on stderr reaches the client",
     "\t\tstreams.Wait()\n", ""),
    ("a refused channel request is passed on",
     "\t\tif allowedRequest(from, false, r.Type) {", "\t\tif true {"),
    ("a refused global request is passed on",
     "\t\tif allowedRequest(from, true, r.Type) {", "\t\tif true {"),
    ("a refused channel is passed on",
     "\t\tif !allowedChannel(from, asked.ChannelType()) {", "\t\tif false {"),
]

JOURNAL = pathlib.Path("internal/adapters/fsjournal/fsjournal.go")
JOURNAL_MUTANTS = [
    ("a process older than the journal writes it back without what it does not know",
     "\tif written.Format > Format {", "\tif false {"),
    ("the journal does not say its format",
     "json.MarshalIndent(file{Format: Format, Sandboxes: state}, \"\", \"  \")", "json.MarshalIndent(state, \"\", \"  \")"),
    ("a journal from before formats is not read",
     "\t\terr = json.Unmarshal(data, &written.Sandboxes)\n", "\t\terr = nil\n"),
]

TARGETS = [(CORE, "./internal/core/", CORE_MUTANTS), (POLICY, "./internal/policy/", POLICY_MUTANTS),
           (GATEWAY, "./internal/adapters/sshgateway/", GATEWAY_MUTANTS), (JOURNAL, "./internal/adapters/fsjournal/", JOURNAL_MUTANTS)]


def main() -> int:
    # Stopped mid-run, it still puts back the file it changed: a mutant left behind ships.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    total = survived = 0
    for path, package, mutants in TARGETS:
        total += len(mutants)
        survived += run(path, package, mutants)
    print(f"\n{total - survived}/{total} mutants killed")
    return 1 if survived else 0


def run(path: pathlib.Path, package: str, mutants) -> int:
    original = path.read_text()
    survived = 0
    if subprocess.run(["go", "test", package], capture_output=True).returncode != 0:
        print(f"The tests of {package} fail before any mutation: fix them first, or every mutant looks killed.")
        return len(mutants)
    try:
        for name, old, new in mutants:
            if original.count(old) != 1:
                print(f"STALE     {name}: the code it mutates has changed")
                survived += 1
                continue
            path.write_text(original.replace(old, new))
            run = subprocess.run(["go", "test", package], capture_output=True, text=True)
            if "[build failed]" in run.stdout or "[setup failed]" in run.stdout:
                print(f"BROKEN    {name}: the mutant does not compile, so it proves nothing")
                survived += 1
            elif run.returncode == 0:
                print(f"SURVIVED  {name}")
                survived += 1
            else:
                reason = next((l.strip() for l in run.stdout.splitlines() if ".go:" in l), "failed")
                print(f"killed    {name}\n            {reason[:110]}")
    finally:
        path.write_text(original)
    return survived

if __name__ == "__main__":
    sys.exit(main())
