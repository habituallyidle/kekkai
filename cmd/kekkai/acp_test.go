package main

import "testing"

// A sandbox clones over https whatever remote the client's folder has: it has no ssh key.
func TestRemotesAreClonedOverHTTPS(t *testing.T) {
	for remote, want := range map[string]string{
		"git@github.com:me/app.git":            "https://github.com/me/app.git",
		"github.com:me/app":                    "https://github.com/me/app",
		"ssh://git@gitlab.com:2222/me/app.git": "https://gitlab.com/me/app.git",
		"https://github.com/me/app.git":        "https://github.com/me/app.git",
		"/srv/git/app.git":                     "/srv/git/app.git",
	} {
		if got := httpsRemote(remote); got != want {
			t.Errorf("httpsRemote(%q) = %q, want %q", remote, got, want)
		}
	}
}

func TestASandboxIsNamedAfterItsRepository(t *testing.T) {
	for repo, want := range map[string]string{
		"kekkai":    "kekkai",
		"My_App.v2": "my-app-v2",
		"---":       "project",
		"a-very-long-repository-name-that-goes-on-and-on": "a-very-long-repository-name-that-goes-on",
	} {
		if got := sandboxName(repo); got != want {
			t.Errorf("sandboxName(%q) = %q, want %q", repo, got, want)
		}
	}
}
