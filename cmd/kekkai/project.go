package main

import (
	"context"
	"errors"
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
	p, err := a.policy.Project(in.Remote, in.Branch, in.Image, in.Secrets)
	if err != nil {
		return nil, err
	}
	// One there already is started as it was made: whoever opens it next need not ask for the
	// same secrets, and checkout refuses it when it lacks one asked for now.
	switch _, _, err = a.view(p.Name); {
	case err == nil:
		_, err = a.Start(ctx, p.Name)
	case errors.Is(err, core.ErrNotFound):
		_, err = a.Create(ctx, mcpserver.Create{Name: p.Name, Image: p.Image, Secrets: &p.Secrets})
	}
	if err != nil {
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

// CloseProject is close: each sandbox open made for the repository at the branch, with any image,
// destroyed when its clone has nothing its remote lacks, else stopped with its disk, and why.
// One stopped or asleep is started to be asked; one of another project (two names alike) is left.
func (a agents) CloseProject(ctx context.Context, in mcpserver.Close) (any, error) {
	projects, err := a.policy.Projects(in.Remote, in.Branch)
	if err != nil {
		return nil, err
	}
	closed := []map[string]any{}
	for _, p := range projects {
		if _, _, err := a.view(p.Name); errors.Is(err, core.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		if _, err := a.Start(ctx, p.Name); err != nil {
			return nil, err
		}
		result, err := a.exec(ctx, p.Name, core.ExecRequest{Argv: []string{"sh", "-c", closing(p)}, TimeoutSeconds: 120})
		if err != nil {
			return nil, err
		}
		said := tail(strings.TrimSpace(result.Stdout + result.Stderr))
		switch {
		case result.ExitCode != nil && *result.ExitCode == 0:
			if _, err := a.Destroy(ctx, p.Name); err != nil {
				return nil, err
			}
			closed = append(closed, map[string]any{"name": p.Name, "phase": "gone"})
		case result.ExitCode != nil && *result.ExitCode == 3:
			closed = append(closed, map[string]any{"name": p.Name, "phase": "left", "why": said})
		default:
			if _, err := a.Stop(ctx, p.Name); err != nil {
				return nil, err
			}
			closed = append(closed, map[string]any{"name": p.Name, "phase": "stopped", "why": said})
		}
	}
	return closed, nil
}

// checkout is the shell script that clones the project into its folder once, and checks out its
// branch: the remote's when it has one, else a new one from what was cloned. A sandbox opened for
// another project (policy.ProjectKey), or one made without a secret the project has now, is left as
// it is, and refused. With $GH_TOKEN, git uses it for GitHub over
// https, to clone and to push.
func checkout(p policy.Project) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	script := `set -e
export GIT_TERMINAL_PROMPT=0
mine=$HOME/.kekkai-project
if [ -e "$mine" ] && [ "$(cat "$mine")" != ` + q(p.Key) + ` ]; then
  printf 'this sandbox is the project %s, not %s: two projects came out with the same name\n' "$(cat "$mine")" ` + q(p.Key) + ` >&2; exit 3
fi
`
	for _, secret := range p.Secrets {
		script += `printenv ` + q(secret) + ` >/dev/null || { printf 'this sandbox was made without %s: destroy it and open it again\n' ` + q(secret) + ` >&2; exit 4; }
`
	}
	script += `printf '%s\n' ` + q(p.Key) + ` > "$mine"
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

// closing is the shell script that says whether a project's sandbox may go: 0 when its clone has
// nothing its remote lacks (or there is no clone), 5 when it has work not committed, stashed or
// not pushed, or its remote cannot be reached to tell, 3 when the sandbox is another project's.
func closing(p policy.Project) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	return `set -e
export GIT_TERMINAL_PROMPT=0
mine=$HOME/.kekkai-project
if [ -e "$mine" ] && [ "$(cat "$mine")" != ` + q(p.Key) + ` ]; then
  printf 'this sandbox is the project %s, not %s\n' "$(cat "$mine")" ` + q(p.Key) + ` >&2; exit 3
fi
[ -d ` + q(p.Dir) + `/.git ] || exit 0
cd ` + q(p.Dir) + `
if [ -n "$(git status --porcelain)" ]; then printf 'work not committed in %s:\n' "$PWD"; git status --short | head -20; exit 5; fi
if [ -n "$(git stash list)" ]; then printf 'work stashed in %s\n' "$PWD"; exit 5; fi
if [ -n "${GH_TOKEN:-}" ]; then git config --global credential.https://github.com.helper '!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f'; fi
git fetch -q origin || { printf 'origin cannot be reached: whether the work in %s is pushed is not known\n' "$PWD"; exit 5; }
if [ -n "$(git rev-list HEAD --branches --not --remotes=origin)" ]; then
  printf 'commits not pushed in %s:\n' "$PWD"; git log --oneline HEAD --branches --not --remotes=origin | head -20; exit 5
fi
`
}
