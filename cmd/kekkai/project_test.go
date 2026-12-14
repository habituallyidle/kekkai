package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/habituallyidle/kekkai/internal/policy"
)

// The script open runs in a sandbox, run here against a repository on this machine.
func TestOpenClonesOnceAndChecksOutTheBranch(t *testing.T) {
	t.Setenv("GH_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	origin := filepath.Join(dir, "origin")
	git("init", "-q", origin)
	git("-C", origin, "commit", "-q", "--allow-empty", "-m", "one")
	git("-C", origin, "branch", "feature")
	run := func(p policy.Project) (string, error) {
		out, err := exec.Command("sh", "-c", checkout(p)).CombinedOutput()
		return string(out), err
	}
	work := filepath.Join(dir, "work", "app")
	for _, c := range []struct{ branch, want string }{{"", "main"}, {"feature", "feature"}, {"feature", "feature"}, {"new", "new"}, {"main", "main"}} {
		if out, err := run(policy.Project{Dir: work, Remote: origin, Branch: c.branch, Key: "app"}); err != nil {
			t.Fatalf("branch %q: %v %s", c.branch, err, out)
		}
		if got := git("-C", work, "branch", "--show-current"); got != c.want {
			t.Fatalf("branch %q: checked out %q, want %q", c.branch, got, c.want)
		}
	}
	out, err := run(policy.Project{Dir: work, Remote: origin, Key: "app", Secrets: []string{"KEKKAI_TEST_ABSENT"}})
	if err == nil || !strings.Contains(out, "this sandbox was made without KEKKAI_TEST_ABSENT: destroy it and open it again") {
		t.Fatalf("a sandbox without a secret asked for: %v %s", err, out)
	}
	t.Setenv("KEKKAI_TEST_PRESENT", "x")
	if out, err := run(policy.Project{Dir: work, Remote: origin, Key: "app", Secrets: []string{"KEKKAI_TEST_PRESENT"}}); err != nil {
		t.Fatalf("a sandbox with the secret asked for: %v %s", err, out)
	}
	other := filepath.Join(dir, "other")
	git("init", "-q", other)
	out, err = run(policy.Project{Dir: filepath.Join(dir, "work", "other"), Remote: other, Key: "other"})
	if err == nil || !strings.Contains(out, "this sandbox is the project app, not other") {
		t.Fatalf("a sandbox opened for another project: %v %s", err, out)
	}
}

// The script close runs in a project's sandbox, here against a repository on this machine: a
// clone with nothing but what its remote has may go, one with work not pushed stays.
func TestCloseLetsGoOnlyOfWhatIsPushed(t *testing.T) {
	t.Setenv("GH_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	origin := filepath.Join(dir, "origin")
	git("init", "-q", origin)
	git("-C", origin, "commit", "-q", "--allow-empty", "-m", "one")
	work := filepath.Join(dir, "work", "app")
	p := policy.Project{Dir: work, Remote: origin, Branch: "feature", Key: "app feature"}
	close := func() (int, string) {
		out, err := exec.Command("sh", "-c", closing(p)).CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, string(out)
	}
	if code, out := close(); code != 0 {
		t.Fatalf("never opened: %d %s", code, out)
	}
	if out, err := exec.Command("sh", "-c", checkout(p)).CombinedOutput(); err != nil {
		t.Fatalf("checkout: %v %s", err, out)
	}
	if code, out := close(); code != 0 {
		t.Fatalf("a new branch with nothing on it: %d %s", code, out)
	}
	if err := os.WriteFile(filepath.Join(work, "notes"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := close(); code != 5 || !strings.Contains(out, "not committed") {
		t.Fatalf("a file not committed: %d %s", code, out)
	}
	git("-C", work, "add", "notes")
	git("-C", work, "commit", "-q", "-m", "two")
	if code, out := close(); code != 5 || !strings.Contains(out, "not pushed") {
		t.Fatalf("a commit not pushed: %d %s", code, out)
	}
	git("-C", work, "push", "-q", "origin", "feature")
	if code, out := close(); code != 0 {
		t.Fatalf("all pushed: %d %s", code, out)
	}
	other := p
	other.Key = "other"
	if out, err := exec.Command("sh", "-c", closing(other)).CombinedOutput(); err == nil || !strings.Contains(string(out), "is the project app feature") {
		t.Fatalf("a sandbox of another project: %v %s", err, out)
	}
}
