package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Project is where a git repository is worked on, at a branch, by an image's agent: the
// sandbox Name, and the folder Dir in it where Remote is cloned with Branch checked out. The
// same repository, branch and image always get the same sandbox, whoever asks: Rex, an ACP
// client such as T3 Code, or an agent over MCP.
type Project struct {
	Name   string
	Dir    string
	Remote string // over https: a sandbox has no ssh key, and a token for https when given one
	Branch string // empty: the remote's default
	Image  string
	Key    string // what the sandbox is: see ProjectKey
	// Secrets are the image's defaults and those asked for: what the sandbox is made with,
	// and what it must have when it was made before.
	Secrets []string
}

var (
	notName   = regexp.MustCompile(`[^a-z0-9]+`)
	scpRemote = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)
	branchOK  = regexp.MustCompile(`^[A-Za-z0-9._/+-]+$`)
)

// Project is the place for a repository at a branch, with image ("": the default) and its
// secrets as well as those asked for. remote is as git has it: https, ssh:// or scp-like
// (git@host:owner/repo).
func (p Policy) Project(remote, branch, image string, secrets []string) (Project, error) {
	if image == "" {
		image = p.DefaultImage
	}
	img, ok := p.Images[image]
	if !ok {
		return Project{}, fmt.Errorf("%w: no image %q: there is %s", ErrRefused, image, strings.Join(sorted(p.Images), ", "))
	}
	var given []string
	for _, secret := range append(append([]string{}, img.DefaultSecrets...), secrets...) {
		if !contains(img.Secrets, secret) {
			return Project{}, fmt.Errorf("%w: %s sandboxes may not be given %q: they may have %s", ErrRefused, image, secret, orNothing(img.Secrets))
		}
		if !contains(given, secret) {
			given = append(given, secret)
		}
	}
	remote = HTTPSRemote(strings.TrimSpace(remote))
	u, err := url.Parse(remote)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		strings.ContainsAny(remote, " \t\r\n'\"\\$`;|&<>") || strings.Trim(u.Path, "/") == "" {
		return Project{}, fmt.Errorf("%w: remote %q is not a repository's address, such as https://github.com/owner/repo "+
			"or git@github.com:owner/repo (and carries no password)", ErrRefused, remote)
	}
	if branch != "" && (!branchOK.MatchString(branch) || len(branch) > 200 || branch[0] == '-' || branch[0] == '/' ||
		strings.Contains(branch, "..") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".lock")) {
		return Project{}, fmt.Errorf("%w: %q is not a branch's name", ErrRefused, branch)
	}
	repository := name(strings.TrimSuffix(path.Base(strings.TrimRight(u.Path, "/")), ".git"))
	// The image first, the branch last: within one repository no two of them are spelled alike.
	// A part that its spelling as a name changes (fix/login, Main) is told apart by a hash of all
	// three, as is a name cut to 40.
	parts, exact := []string{repository}, true
	if image != p.DefaultImage {
		parts, exact = append([]string{name(image)}, parts...), name(image) == image
	}
	if branch != "" {
		parts, exact = append(parts, name(branch)), exact && name(branch) == branch
	}
	full := strings.Join(parts, "-")
	if !exact || len(full) > 40 {
		key := sha256.Sum256([]byte(ProjectKey(remote, branch, image)))
		full = strings.TrimRight(full[:min(len(full), 33)], "-") + "-" + hex.EncodeToString(key[:3])
	}
	return Project{Name: full, Dir: "/work/" + repository, Remote: remote, Branch: branch, Image: image, Key: ProjectKey(remote, branch, image), Secrets: given}, nil
}

// ProjectKey is what makes two projects the same one: the repository however its address is
// spelled (host in any case, .git or not, a slash at the end or not), the branch and the image. A
// sandbox keeps the key of the project it was opened for, and is not opened for another: two
// repositories whose names come out alike are refused, not mixed.
func ProjectKey(remote, branch, image string) string {
	u, err := url.Parse(HTTPSRemote(remote))
	if err != nil {
		return remote + " " + branch + " " + image
	}
	return strings.ToLower(u.Host) + strings.TrimSuffix(strings.TrimRight(u.Path, "/"), ".git") + " " + branch + " " + image
}

// name is s as a sandbox's name may be: a-z, 0-9 and single dashes inside; "project" for nothing.
func name(s string) string {
	n := strings.Trim(notName.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if n == "" {
		return "project"
	}
	return n
}

// HTTPSRemote is a git remote over https, when it is one over ssh; any other, as it is.
func HTTPSRemote(remote string) string {
	if rest, ok := strings.CutPrefix(remote, "ssh://"); ok {
		if at := strings.Index(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		host, p, _ := strings.Cut(rest, "/")
		host, _, _ = strings.Cut(host, ":") // an ssh port is no https port
		return "https://" + host + "/" + p
	}
	if !strings.Contains(remote, "://") {
		if m := scpRemote.FindStringSubmatch(remote); m != nil {
			return "https://" + m[1] + "/" + m[2]
		}
	}
	return remote
}

// Projects is a repository at a branch with each image of the policy, in the order of their
// names: what close looks for, as it does not know which agent worked on it.
func (p Policy) Projects(remote, branch string) ([]Project, error) {
	var all []Project
	for _, image := range sorted(p.Images) {
		project, err := p.Project(remote, branch, image, nil)
		if err != nil {
			return nil, err
		}
		all = append(all, project)
	}
	return all, nil
}
