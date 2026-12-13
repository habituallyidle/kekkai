package policy

import (
	"regexp"
	"strings"
	"testing"
)

// A sandbox clones over https whatever remote the client's folder has: it has no ssh key.
func TestRemotesAreClonedOverHTTPS(t *testing.T) {
	for remote, want := range map[string]string{
		"git@github.com:me/app.git":            "https://github.com/me/app.git",
		"github.com:me/app":                    "https://github.com/me/app",
		"ssh://git@gitlab.com:2222/me/app.git": "https://gitlab.com/me/app.git",
		"https://github.com/me/app.git":        "https://github.com/me/app.git",
		"/srv/git/app.git":                     "/srv/git/app.git",
	} {
		if got := HTTPSRemote(remote); got != want {
			t.Errorf("HTTPSRemote(%q) = %q, want %q", remote, got, want)
		}
	}
}

// A project's sandbox is named so a person knows it: the image when not the default, the
// repository, the branch; a hash of all three ends a name that would otherwise lose something.
func TestAProjectsSandboxIsNamedAfterItsRepositoryBranchAndImage(t *testing.T) {
	p := example()
	hashed := regexp.MustCompile(`-[0-9a-f]{6}$`)
	for _, c := range []struct{ remote, branch, image, name, dir string }{
		{"git@github.com:me/kekkai.git", "main", "", "kekkai-main", "/work/kekkai"},
		{"https://github.com/me/kekkai", "main", "agent", "kekkai-main", "/work/kekkai"},
		{"https://github.com/me/kekkai/", "", "", "kekkai", "/work/kekkai"},
		{"git@github.com:me/kekkai.git", "main", "plain", "plain-kekkai-main", "/work/kekkai"},
		{"git@github.com:me/kekkai.git", "fix/login", "plain", "plain-kekkai-fix-login-#", "/work/kekkai"},
		{"git@github.com:me/My_App.v2.git", "", "", "my-app-v2", "/work/my-app-v2"},
		{"git@github.com:me/a-very-long-repository-name.git", "feature-goes-on-and-on", "", "a-very-long-repository-name-featu-#", "/work/a-very-long-repository-name"},
	} {
		got, err := p.Project(c.remote, c.branch, c.image)
		if err != nil {
			t.Fatalf("Project(%q, %q, %q): %v", c.remote, c.branch, c.image, err)
		}
		if prefix, cut := strings.CutSuffix(c.name, "#"); cut {
			if !strings.HasPrefix(got.Name, prefix) || !hashed.MatchString(got.Name) || len(got.Name) != len(prefix)+6 {
				t.Errorf("Project(%q, %q, %q): name %q, want %s and a hash", c.remote, c.branch, c.image, got.Name, prefix)
			}
		} else if got.Name != c.name {
			t.Errorf("Project(%q, %q, %q): name %q, want %q", c.remote, c.branch, c.image, got.Name, c.name)
		}
		if got.Dir != c.dir {
			t.Errorf("Project(%q): dir %q, want %q", c.remote, got.Dir, c.dir)
		}
	}
}

// What reaches the sandbox's shell, and git, is an address and a branch's name, and no more.
func TestAProjectIsRefusedWhatIsNoRepositoryOrBranch(t *testing.T) {
	p := example()
	for _, c := range []struct{ remote, branch, image, words string }{
		{"https://me:token@github.com/me/app", "", "", "not a repository"},
		{"http://github.com/me/app", "", "", "not a repository"},
		{"file:///srv/app.git", "", "", "not a repository"},
		{"/srv/git/app.git", "", "", "not a repository"},
		{"https://github.com/", "", "", "not a repository"},
		{"https://github.com/me/app'; rm -rf ~; '", "", "", "not a repository"},
		{"https://github.com/me/app", "-b", "", "not a branch"},
		{"https://github.com/me/app", "a..b", "", "not a branch"},
		{"https://github.com/me/app", "a b", "", "not a branch"},
		{"https://github.com/me/app", "main", "nope", "no image"},
	} {
		_, err := p.Project(c.remote, c.branch, c.image)
		refused(t, c.words, err)
	}
}
