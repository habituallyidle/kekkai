package policy

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// The model of open's naming: every remote, branch and image of a universe chosen to make names
// collide, each pair of answers compared. The universe:
//   - remotes: two repositories, app and plain-app (named like image plain and repo app), each
//     spelled four ways (https, .git, a slash at the end, ssh, scp, the host in capitals), a third
//     owner's app, and addresses that are none (a password in it, http, a path, no repository,
//     shell in it).
//   - branches: none, main, Main, fix/login and fix-login (alike once a name), x-plain (alike
//     with image plain), two long ones alike in their first 40, and names git refuses.
//   - images: the default by "" and by name, plain, one the policy lacks, and two spelled alike
//     once names (Odd_Image, odd-image).
//   - secrets asked for: none, one of the image's, a default and another asked twice, one no
//     image may have.
//
// The invariants:
//  1. Every answer is a refusal (ErrRefused) or a project whose name is a sandbox's name, whose
//     folder is /work/ and a name, and whose remote is https with no password or shell in it.
//  2. The same repository however spelled, branch and image: the same project, key and all.
//  3. Within one repository, another branch or image is another sandbox.
//  4. Two projects with the same name and different keys are told apart in the sandbox by their
//     keys: the key is all of what the project is, so this holds when 2 does.
//  5. What is refused is exactly what is no repository, no branch's name, no image of the policy,
//     or a secret the image may not have.
//  6. A project's secrets are its image's defaults and those asked for, each once, and no other;
//     they are not what the project is: asked for otherwise, it is the same sandbox.
func TestProjectModel(t *testing.T) {
	p := example()
	p.Images["Odd_Image"], p.Images["odd-image"] = p.Images["plain"], p.Images["plain"]
	spellings := func(owner, repo string) []string {
		return []string{
			"https://github.com/" + owner + "/" + repo, "https://github.com/" + owner + "/" + repo + ".git",
			"https://GitHub.com/" + owner + "/" + repo + "/", "git@github.com:" + owner + "/" + repo + ".git",
			"ssh://git@github.com:22/" + owner + "/" + repo,
		}
	}
	repositories := [][]string{spellings("me", "app"), spellings("me", "plain-app"), spellings("you", "app")}
	bad := []string{"https://me:token@github.com/me/app", "http://github.com/me/app", "/srv/app.git", "https://github.com/",
		"https://github.com/me/app$(id)", "https://github.com/me/app;id", "https://github.com/me/app?x=1"}
	branches := []string{"", "main", "Main", "fix/login", "fix-login", "x-plain", "x",
		"feature-with-a-very-long-name-number-one", "feature-with-a-very-long-name-number-two"}
	badBranches := []string{"-x", "a..b", "a b", "x.lock", "x/", "/x", "a~b"}
	images := []string{"", "agent", "plain", "Odd_Image", "odd-image", "missing"}
	asks := [][]string{nil, {"KEY"}, {"KEY", "LOGIN", "KEY"}, {"NOPE"}}

	type answer struct {
		repo    int
		branch  string
		image   string
		project Project
	}
	var granted []answer
	for r, spelled := range append(repositories, bad) {
		for _, remote := range spelled {
			for _, branch := range append(append([]string{}, branches...), badBranches...) {
				for _, image := range images {
					for _, asked := range asks {
						want := image
						if want == "" {
							want = p.DefaultImage
						}
						got, err := p.Project(remote, branch, image, asked)
						valid := r < len(repositories) && !contains(badBranches, branch) && image != "missing"
						for _, secret := range asked {
							valid = valid && contains(p.Images[want].Secrets, secret)
						}
						if err != nil {
							if !errors.Is(err, ErrRefused) {
								t.Fatalf("Project(%q, %q, %q): %v is not a refusal", remote, branch, image, err) // 1
							}
							if valid {
								t.Fatalf("Project(%q, %q, %q) refused: %v", remote, branch, image, err) // 5
							}
							continue
						}
						if !valid {
							t.Fatalf("Project(%q, %q, %q) granted: %+v", remote, branch, image, got) // 5
						}
						if _, err := p.ID(got.Name); err != nil || strings.HasPrefix(got.Name, "-") || strings.HasSuffix(got.Name, "-") {
							t.Fatalf("Project(%q, %q, %q): name %q: %v", remote, branch, image, got.Name, err) // 1
						}
						if dir, ok := strings.CutPrefix(got.Dir, "/work/"); !ok || name(dir) != dir {
							t.Fatalf("Project(%q): folder %q", remote, got.Dir) // 1
						}
						u, err := url.Parse(got.Remote)
						if err != nil || u.Scheme != "https" || u.User != nil || strings.ContainsAny(got.Remote, " '\"$`;|&<>\\") {
							t.Fatalf("Project(%q): remote %q", remote, got.Remote) // 1
						}
						if got.Branch != branch || got.Image != want {
							t.Fatalf("Project(%q, %q, %q): %+v", remote, branch, image, got)
						}
						for i, secret := range got.Secrets {
							if contains(got.Secrets[:i], secret) || !contains(p.Images[want].DefaultSecrets, secret) && !contains(asked, secret) {
								t.Fatalf("Project(%q, %v): secrets %v", image, asked, got.Secrets) // 6
							}
						}
						for _, secret := range append(append([]string{}, p.Images[want].DefaultSecrets...), asked...) {
							if !contains(got.Secrets, secret) {
								t.Fatalf("Project(%q, %v): secrets %v, no %s", image, asked, got.Secrets, secret) // 6
							}
						}
						granted = append(granted, answer{r, branch, want, got})
					}
				}
			}
		}
	}
	for i, a := range granted {
		for _, b := range granted[i+1:] {
			same := a.repo == b.repo && a.branch == b.branch && a.image == b.image
			switch {
			case same && (a.project.Name != b.project.Name || a.project.Key != b.project.Key || a.project.Dir != b.project.Dir):
				t.Fatalf("one project, two answers: %+v and %+v", a.project, b.project) // 2
			case !same && a.repo == b.repo && a.project.Name == b.project.Name:
				t.Fatalf("one repository's projects share a sandbox: %+v and %+v", a.project, b.project) // 3
			case !same && a.project.Key == b.project.Key:
				t.Fatalf("two projects, one key: %+v and %+v", a.project, b.project) // 4
			}
		}
	}
	if len(granted) == 0 {
		t.Fatal("nothing was granted")
	}
}
