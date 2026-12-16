#!/usr/bin/env python3
"""Checks that the model checkers have teeth: each deliberate bug below must make it fail.

A surviving mutant means either the property that would catch it is missing from its
package's tests (the model checkers of core, the share table and policy, the ssh gateway's), or the mutated code is redundant and should be deleted.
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
     "if !lim.Suspend || r.Spec.Lifetime == Disposable || r.Spec.Shares", "if !lim.Suspend || r.Spec.Shares"),
    ("used-up memory is kept beside a running VM",
     "\t\t\tcase stale:\n\t\t\t\tremoves = append(removes, Action{DropSnapshot, id, 0})\n\t\t\tcase current && !o.Supervised:\n", "\t\t\tcase current && !o.Supervised:\n"),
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
     "\t\t\tcase o.Alive:\n\t\t\t\tfirst = append(first, Action{Halt, id, o.Run})\n\t\t\tcase o.Supervised: // its mark", "\t\t\tcase o.Supervised: // its mark"),
    ("an env of any size is accepted",
     "if len(s.Env) > MaxEnvBytes {", "if false {"),
    ("an env of the most allowed is refused",
     "if len(s.Env) > MaxEnvBytes {", "if len(s.Env) >= MaxEnvBytes {"),
    ("expiry is ignored",
     "now-r.CreatedAt >= r.Spec.TTLSeconds {", "false {"),
    ("a spec may name a share the host does not offer",
     "\t\tif !listed(lim.Shares, name) {", "\t\tif false {"),
    ("a spec's shares need not be normalized",
     "err != nil || normal != s.Shares {", "err != nil || normal == \"\\x00\" {"),
    ("a sandbox with shares can sleep",
     "r.Spec.Lifetime == Disposable || r.Spec.Shares != \"\" {", "r.Spec.Lifetime == Disposable {"),
    ("a dead VM's supervisor is left up",
     "\t\tif o.Supervised && !o.Alive {\n\t\t\tfirst = append(first, Action{Unsupervise, id, 0})\n\t\t}\n", ""),
    ("a supervisor is ended while its VM lives",
     "\t\tif o.Supervised && !o.Alive {", "\t\tif o.Supervised {"),
    ("a VM is launched while the last VM's supervisor is still up",
     "\t\tif w[next.id].Supervised {", "\t\tif false {"),
    ("a running VM that lost its supervisor is not given another",
     "\t\t\tcase current && !o.Supervised:\n\t\t\t\tstarts = append(starts, Action{Supervise, id, o.Run})\n", ""),
    ("a running sandbox's supervisor is started again and again",
     "\t\t\tcase current && !o.Supervised:", "\t\t\tcase current:"),
    ("a VM being stopped is given a supervisor",
     "\t\tcase Stopped:\n\t\t\tswitch {\n", "\t\tcase Stopped:\n\t\t\tswitch {\n\t\t\tcase o.Alive && !o.Supervised:\n\t\t\t\tstarts = append(starts, Action{Supervise, id, o.Run})\n"),
    ("a destroyed sandbox's disk is removed while its supervisor is up",
     "\t\t\tcase o.Supervised: // its mark is on the disk: removed first, the supervisor would be lost\n", ""),
    ("a sandbox whose supervisor still answers reads as stopped",
     "\tcase o.Alive || o.Supervised:\n\t\treturn \"stopping\"", "\tcase o.Alive:\n\t\treturn \"stopping\""),
    ("a sleeping sandbox whose supervisor still answers reads as asleep",
     "r.Desired == Asleep && (o.Alive || o.Supervised):", "r.Desired == Asleep && o.Alive:"),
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
    ("an image's shares are not given",
     ", Services: image.Services, Shares: image.Shares}", ", Services: image.Services}"),
    ("a share of any form is in a policy",
     "\t\tif _, err := core.NormalizeShares(image.Shares); err != nil {", "\t\tif _, err := core.NormalizeShares(nil); err != nil {"),
    ("the ssh server is not started",
     "\t\tplan.Workload = []string{image.SSH.Program}\n", ""),
    ("an ssh server with no user is a policy",
     "case image.SSH != nil && (!account(image.SSH.User) || image.SSH.User[0] == '-'):", "case false:"),
    ("an account may have any character",
     "&& r != '_' && r != '-'", "&& false"),
    ("a login reaches a sandbox whose image has no ssh server",
     "\tif server == nil {\n\t\treturn SSH{}, fmt.Errorf(", "\tif server == nil {\n\t\tserver = &SSH{}\n\t}\n\tif false {\n\t\treturn SSH{}, fmt.Errorf("),
]

# Which sandbox open gives a project: caught by internal/policy/project_model_test.go.
PROJECT = pathlib.Path("internal/policy/project.go")
PROJECT_MUTANTS = [
    ("a branch its name spells otherwise shares a sandbox (fix/login, fix-login)",
     "exact && name(branch) == branch", "exact"),
    ("an image its name spells otherwise shares a sandbox",
     "name(image) == image", "true"),
    ("the image is not in the name",
     "if image != p.DefaultImage {\n\t\tparts", "if false {\n\t\tparts"),
    ("the image goes after the branch, where branch x-plain meets image plain",
     "parts, exact = append([]string{name(image)}, parts...), name(image) == image", "parts, exact = append(parts, name(image)), name(image) == image"),
    ("a long name is not cut",
     "if !exact || len(full) > 40 {", "if !exact {"),
    ("one repository spelled two ways is two projects",
     "strings.ToLower(u.Host) + strings.TrimSuffix(strings.TrimRight(u.Path, \"/\"), \".git\")", "u.Host + u.Path"),
    ("a remote may carry a password",
     "u.User != nil || ", ""),
    ("a remote may carry shell",
     "\" \\t\\r\\n'\\\"\\\\$`;|&<>\"", "\" \""),
    ("a branch may hold ..",
     "strings.Contains(branch, \"..\") || ", ""),
    ("a project of an image the policy lacks is granted",
     "img, ok := p.Images[image]\n\tif !ok {", "img, ok := p.Images[image]\n\tif false && !ok {"),
    ("a secret the image may not have is given",
     "if !contains(img.Secrets, secret) {", "if false {"),
    ("the image's default secrets are not given",
     "append(append([]string{}, img.DefaultSecrets...), secrets...)", "secrets"),
    ("the secrets asked for are not given",
     "append(append([]string{}, img.DefaultSecrets...), secrets...)", "img.DefaultSecrets"),
    ("a secret asked for twice is given twice",
     "if !contains(given, secret) {", "if true {"),
    ("close looks for the default image's sandbox only",
     "for _, image := range sorted(p.Images) {\n\t\tproject, err", "for _, image := range []string{p.DefaultImage} {\n\t\tproject, err"),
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

# The share table: caught by internal/core/share_model_test.go and core_test.go.
SHARE = pathlib.Path("internal/core/share.go")
SHARE_MUTANTS = [
    ("a grant of any mode is accepted",
     "(mode != \"ro\" && mode != \"rw\")", "false"),
    ("a share may be granted twice",
     "\t\tif seen[name] {\n\t\t\treturn", "\t\tif false {\n\t\t\treturn"),
    ("a read-only grant reads back writable",
     "granted[name] = mode == \"rw\"", "granted[name] = mode != \"\""),
    ("a name may be ..",
     "name == \"\" || name == \".\" || name == \"..\" ||", "name == \"\" || name == \".\" ||"),
    ("a name may hold a slash",
     "strings.ContainsAny(name, \"/\\x00\")", "strings.ContainsAny(name, \"\\x00\")"),
    ("a name may be empty",
     "if name == \"\" || name == \".\" ||", "if name == \".\" ||"),
    ("a path may be any length",
     "if len(path) > MaxSharePath {", "if false {"),
    ("a child of a stale node is made",
     "\tdir, err := t.Path(parent)\n\tif err != nil {\n\t\treturn \"\", err\n\t}", "\tdir, _ := t.Path(parent)"),
    ("a path looked up again gets a new node",
     "\tif node, ok := t.byPath[path]; ok {\n\t\tn := t.nodes[node]", "\tif node, ok := t.byPath[path]; ok && false {\n\t\tn := t.nodes[node]"),
    ("a lookup again is not counted",
     "\t\tif node != ShareRoot {\n\t\t\tn.lookups++\n\t\t}", ""),
    ("the table keeps any number of nodes",
     "if len(t.nodes) >= t.maxNodes {", "if false {"),
    ("a new node takes an old number",
     "\tt.nextNode++\n", ""),
    ("the root can be forgotten",
     "if !ok || node == ShareRoot {", "if !ok {"),
    ("giving back some lookups forgets the node",
     "\tif lookups < n.lookups {\n\t\tn.lookups -= lookups\n\t\tt.nodes[node] = n\n\t\treturn\n\t}\n", ""),
    ("a forgotten node keeps its path",
     "\tif n.path != \"\" {\n\t\tdelete(t.byPath, n.path)\n\t}", ""),
    ("the root can be orphaned",
     "if within(p, path) && node != ShareRoot {", "if within(p, path) {"),
    ("an orphan keeps its path",
     "\t\t\tt.nodes[node] = shareNode{lookups: t.nodes[node].lookups}\n", ""),
    ("what is below a removed folder is kept",
     "return path == dir || strings.HasPrefix(path, dir+\"/\")", "return path == dir"),
    ("a path below another is any path that starts with it",
     "strings.HasPrefix(path, dir+\"/\")", "strings.HasPrefix(path, dir)"),
    ("a removal is ignored",
     "func (t *ShareTable[F]) Removed(path string) { t.orphan(path) }", "func (t *ShareTable[F]) Removed(path string) {}"),
    ("what a rename replaces is kept",
     "\tt.orphan(to)\n\tmoved :=", "\tmoved :="),
    ("a rename onto the root is made",
     "from == \".\" || to == \".\" ||", "from == \".\" ||"),
    ("a rename into itself is made",
     "to == \".\" || within(to, from) {", "to == \".\" {"),
    ("a rename may make a path of any length",
     "\t\tif len(p) > MaxSharePath {\n\t\t\tp = \"\"\n\t\t} else {\n\t\t\tt.byPath[p] = node\n\t\t}", "\t\tt.byPath[p] = node"),
    ("a renamed node keeps its old path",
     "\t\tt.nodes[node] = shareNode{path: p, lookups: t.nodes[node].lookups}\n\t}\n}", "\t}\n}"),
    ("a read-only share is writable",
     "\tif t.readOnly {\n\t\treturn ErrReadOnly\n\t}\n\treturn nil", "\treturn nil"),
    ("a read-only share holds a handle for writing",
     "if write && t.readOnly {", "if false {"),
    ("the table holds any number of handles",
     "if len(t.handles) >= t.maxHandles {", "if false {"),
    ("a handle opened for reading writes",
     "if !ok || (write && !h.write) {", "if !ok {"),
    ("a released handle is kept",
     "\tdelete(t.handles, handle)\n\treturn h.file, nil", "\treturn h.file, nil"),
    ("the files of a gone guest are kept",
     "\tt.handles = map[uint64]shareHandle[F]{}\n\treturn files", "\treturn files"),
]

SSH = pathlib.Path("cmd/kekkai/ssh.go")
MCP = pathlib.Path("cmd/kekkai/mcp.go")
# The last two are connect's and ssh-config's own promises, which test/ checks with kekkai built.
ALIAS_MUTANTS = [
    ("a prefix may hold a -, so kk-* takes the names of kk-nas-",
     "word != \"\" && plain(word, \"\")", "word != \"\" && plain(word, \"-\")"),
    ("a prefix may hold what a shell or ssh's % tokens read",
     "word != \"\" && plain(word, \"\")", "word != \"\" && !strings.Contains(word, \"-\")"),
    ("a prefix may differ from another only by case, which ssh's final pass does not see",
     " && strings.ToLower(word) == word", ""),
    ("a prefix may be a bare -, an ssh option",
     "ok && word != \"\" &&", "ok &&"),
    ("a prefix needs no -, so kk* takes the names of kk-",
     "word, ok := strings.CutSuffix(prefix, \"-\")\n\treturn ok &&", "word, ok := strings.CutSuffix(prefix, \"-\")\n\t_ = ok\n\treturn"),
    ("an alias without its prefix names a sandbox",
     "\tif !ok {\n\t\treturn \"\"\n\t}\n\treturn name", "\t_ = ok\n\treturn name"),
    ("ssh-config's ProxyCommand leaves out its prefix",
     "connect -alias %[1]s %%n", "connect -alias %%n"),
]
ALIAS_CLI_MUTANTS = [
    ("connect takes every alias as kk-'s",
     "name = aliased(rest[2], name)", "name = aliased(sshAlias, name)"),
    ("ssh-config writes kk- whatever prefix it is given",
     "return sshConfig(e, p, *file, rest[2], rest[3])", "return sshConfig(e, p, *file, sshAlias, rest[3])"),
]


# The flags after the package: test/ builds kekkai itself, which go test's cache does not see, so
# its runs are -count=1; core.go's mutants cannot change the share table, so they skip its
# model, the slowest test of the package.
TARGETS = [(CORE, "./internal/core/", CORE_MUTANTS, ["-skip", "^TestShareModel$"]), (SHARE, "./internal/core/", SHARE_MUTANTS, []),
           (POLICY, "./internal/policy/", POLICY_MUTANTS, []), (PROJECT, "./internal/policy/", PROJECT_MUTANTS, ["-run", "Project"]), (GATEWAY, "./internal/adapters/sshgateway/", GATEWAY_MUTANTS, []),
           (JOURNAL, "./internal/adapters/fsjournal/", JOURNAL_MUTANTS, []),
           (SSH, "./cmd/kekkai/", ALIAS_MUTANTS[:-2], ["-run", "Alias"]), (SSH, "./test/", ALIAS_MUTANTS[-2:], ["-count=1", "-run", "MCPSSHConfig|MCPConnect"]),
           (MCP, "./test/", ALIAS_CLI_MUTANTS, ["-count=1", "-run", "MCPSSHConfig|MCPConnect"])]


def main() -> int:
    # Stopped mid-run, it still puts back the file it changed: a mutant left behind ships.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    total = survived = 0
    for path, package, mutants, flags in TARGETS:
        total += len(mutants)
        survived += run(path, package, mutants, flags)
    print(f"\n{total - survived}/{total} mutants killed")
    return 1 if survived else 0


def run(path: pathlib.Path, package: str, mutants, flags=()) -> int:
    original = path.read_text()
    survived = 0
    if subprocess.run(["go", "test", package, *flags], capture_output=True).returncode != 0:
        print(f"The tests of {package} fail before any mutation: fix them first, or every mutant looks killed.")
        return len(mutants)
    try:
        for name, old, new in mutants:
            if original.count(old) != 1:
                print(f"STALE     {name}: the code it mutates has changed")
                survived += 1
                continue
            path.write_text(original.replace(old, new))
            run = subprocess.run(["go", "test", package, *flags], capture_output=True, text=True)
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
