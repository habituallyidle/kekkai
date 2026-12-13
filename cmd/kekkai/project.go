package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/habituallyidle/kekkai/internal/adapters/mcpserver"
	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/policy"
)

// Project is open: the sandbox of a repository at a branch with an image, made and started
// when needed, with the repository cloned into its folder and the branch checked out. Rex, an
// ACP client (kekkai acp) and an agent over MCP all come here, and so find the same sandbox.
func (a agents) Project(ctx context.Context, in mcpserver.Open) (any, error) {
	p, err := a.policy.Project(in.Remote, in.Branch, in.Image)
	if err != nil {
		return nil, err
	}
	if _, err := a.Create(ctx, mcpserver.Create{Name: p.Name, Image: p.Image}); err != nil {
		return nil, err
	}
	result, err := a.exec(ctx, p.Name, core.ExecRequest{Argv: []string{"sh", "-c", checkout(p)}, TimeoutSeconds: 600})
	if err != nil {
		return nil, err
	}
	if result.ExitCode == nil || *result.ExitCode != 0 {
		said := strings.TrimSpace(result.Stderr)
		if result.TimedOut {
			said = "it took more than 600 seconds. " + said
		}
		return nil, fmt.Errorf("%w: %s in %s: %s", policy.ErrRefused, p.Remote, p.Name, tail(said))
	}
	return map[string]any{"name": p.Name, "dir": p.Dir, "remote": p.Remote, "branch": p.Branch, "image": p.Image, "phase": "running"}, nil
}

// checkout is the shell script that clones the project into its folder once, and checks out its
// branch: the remote's when it has one, else a new one from what was cloned. A sandbox opened for
// another project (policy.ProjectKey) is left as it is, and refused. With $GH_TOKEN, git uses it for GitHub over
// https, to clone and to push.
func checkout(p policy.Project) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	script := `set -e
export GIT_TERMINAL_PROMPT=0
mine=$HOME/.kekkai-project
if [ -e "$mine" ] && [ "$(cat "$mine")" != ` + q(p.Key) + ` ]; then
  printf 'this sandbox is the project %s, not %s: two projects came out with the same name\n' "$(cat "$mine")" ` + q(p.Key) + ` >&2; exit 3
fi
printf '%s\n' ` + q(p.Key) + ` > "$mine"
if [ -n "${GH_TOKEN:-}" ]; then git config --global credential.https://github.com.helper '!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f'; fi
[ -d ` + q(p.Dir) + `/.git ] || git clone -q ` + q(p.Remote) + ` ` + q(p.Dir) + `
cd ` + q(p.Dir) + `
git fetch -q origin || true
`
	if p.Branch != "" {
		script += `[ "$(git branch --show-current)" = ` + q(p.Branch) + ` ] || git checkout -q ` + q(p.Branch) + ` 2>/dev/null || git checkout -q -b ` + q(p.Branch) + "\n"
	}
	return script
}
