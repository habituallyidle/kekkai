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
		got, err := p.Project(c.remote, c.branch, c.image, nil)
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
		_, err := p.Project(c.remote, c.branch, c.image, nil)
		refused(t, c.words, err)
	}
}

// A project's sandbox has its image's default secrets and those asked for as well: a caller
// asks for a token (GH_TOKEN, for a private repository) without having to know the defaults.
func TestAProjectHasItsImagesSecretsAndThoseAskedFor(t *testing.T) {
	p := example()
	for _, c := range []struct {
		image  string
		asked  []string
		secret []string
	}{
		{"", nil, []string{"LOGIN"}},
		{"", []string{"KEY"}, []string{"LOGIN", "KEY"}},
		{"agent", []string{"KEY", "LOGIN", "KEY"}, []string{"LOGIN", "KEY"}},
		{"plain", nil, nil},
	} {
		got, err := p.Project("https://github.com/me/app", "main", c.image, c.asked)
		if err != nil || strings.Join(got.Secrets, ",") != strings.Join(c.secret, ",") {
			t.Errorf("Project(%q, %v): secrets %v, %v; want %v", c.image, c.asked, got.Secrets, err, c.secret)
		}
	}
	for _, c := range []struct {
		image string
		asked []string
	}{{"", []string{"NOPE"}}, {"plain", []string{"LOGIN"}}, {"", []string{"KEY; id"}}} {
		_, err := p.Project("https://github.com/me/app", "main", c.image, c.asked)
		refused(t, "may not be given", err)
	}
}

// Closing a repository at a branch is closing it with every image: whichever agent worked on it.
func TestAProjectIsClosedWithEveryImage(t *testing.T) {
	p := example()
	got, err := p.Projects("git@github.com:me/app.git", "fix/login")
	if err != nil || len(got) != len(p.Images) {
		t.Fatalf("Projects: %v %v", got, err)
	}
	for i, image := range sorted(p.Images) {
		want, _ := p.Project("git@github.com:me/app.git", "fix/login", image, nil)
		if got[i].Name != want.Name || got[i].Key != want.Key || got[i].Dir != want.Dir {
			t.Errorf("Projects[%d] = %+v, want %+v", i, got[i], want)
		}
	}
	_, err = p.Projects("http://github.com/me/app", "")
	refused(t, "not a repository", err)
}
