// Package policy is what a caller of `kekkai mcp` may ask for: the images offered, how large a
// sandbox may be, the hosts it reaches, which of the host's secrets it may be given, and the
// prefix every sandbox made this way is named with, which keeps every other sandbox of the same
// host out of reach. It decides; cmd/kekkai asks Kekkai.
package policy

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/habituallyidle/kekkai/internal/core"
)

// ErrRefused is a request the policy does not grant: to Kekkai's codes, an invalid one. Its text
// is for the caller.
var ErrRefused error = refusal{}

type refusal struct{}

func (refusal) Error() string        { return "refused" }
func (refusal) Is(target error) bool { return target == core.ErrInvalid }

// SSH is an image's ssh server: a program of the image that the sandbox runs (its workload),
// listening on Port of the sandbox's loopback, which `kekkai mcp connect` and the ssh gateway
// reach. The sandbox gets SSH_PORT, and SSH_AUTHORIZED_KEYS from the host's file AuthorizedKeys.
// User is the account a login gets.
type SSH struct {
	Program        string `toml:"program"`
	Port           int    `toml:"port"`
	User           string `toml:"user"`
	AuthorizedKeys string `toml:"authorized_keys"`
}

// Image is what a sandbox of one image may be.
type Image struct {
	About string `toml:"about"`
	// Session is the image's program that keeps an agent's session (start [DIR] with the prompt
	// on standard input, screen N, send with the text on standard input); empty: none.
	Session string `toml:"session"`
	// ACP is the image's command (run by sh) of an agent that speaks the Agent Client Protocol on
	// standard input and output, which `kekkai mcp acp` runs for a client; empty: none.
	ACP            string   `toml:"acp"`
	MemMiB         int      `toml:"mem_mib"`
	MaxMemMiB      int      `toml:"max_mem_mib"`
	VCPUs          int      `toml:"vcpus"`
	MaxVCPUs       int      `toml:"max_vcpus"`
	Egress         []string `toml:"egress"`
	Services       []string `toml:"services"`
	Secrets        []string `toml:"secrets"`
	DefaultSecrets []string `toml:"default_secrets"`
	// Shares are the host's folders every sandbox of the image gets, as NAME:ro or NAME:rw, by
	// the names kekkai init -share gave them. A caller cannot ask for one, nor change its mode.
	Shares []string          `toml:"shares"`
	Env    map[string]string `toml:"env"`
	SSH    *SSH              `toml:"ssh"`
}

// Policy is one policy file.
type Policy struct {
	Prefix       string           `toml:"prefix"`
	MaxSandboxes int              `toml:"max_sandboxes"`
	DefaultImage string           `toml:"default_image"`
	Instructions string           `toml:"instructions"`
	Images       map[string]Image `toml:"images"`
}

// Check is what makes a policy one: a mistake in the file is said when it is loaded, not when
// a caller meets it.
func (p Policy) Check() error {
	if stem, dash := strings.CutSuffix(p.Prefix, "-"); !dash || !lowerDigits(stem, 1, 8) || strings.Contains(stem, "-") {
		return errors.New("prefix must be a few of a-z and 0-9, and a dash, such as 'cc-'")
	}
	if p.MaxSandboxes < 1 {
		return errors.New("max_sandboxes must be 1 or more")
	}
	if _, ok := p.Images[p.DefaultImage]; !ok {
		return errors.New("default_image must name one of [images.*]")
	}
	for _, name := range sorted(p.Images) {
		image := p.Images[name]
		switch {
		case image.MemMiB < 256 || image.MemMiB > image.MaxMemMiB:
			return fmt.Errorf("images.%s: mem_mib must be 256..max_mem_mib", name)
		case image.VCPUs < 1 || image.VCPUs > image.MaxVCPUs:
			return fmt.Errorf("images.%s: vcpus must be 1..max_vcpus", name)
		case image.SSH != nil && (image.SSH.Program == "" || image.SSH.Port < 1 || image.SSH.Port > 65535):
			return fmt.Errorf("images.%s.ssh: program and a port 1..65535 are needed", name)
		case image.SSH != nil && (!account(image.SSH.User) || image.SSH.User[0] == '-'):
			return fmt.Errorf("images.%s.ssh: user must be the image's account, such as 'agent'", name)
		}
		if _, err := core.NormalizeEgress(image.Egress); err != nil {
			return fmt.Errorf("images.%s: egress: %w", name, err)
		}
		if _, err := core.NormalizeServices(image.Services); err != nil {
			return fmt.Errorf("images.%s: services: %w", name, err)
		}
		if _, err := core.NormalizeShares(image.Shares); err != nil {
			return fmt.Errorf("images.%s: shares: %w", name, err)
		}
		for _, secret := range image.DefaultSecrets {
			if !contains(image.Secrets, secret) {
				return fmt.Errorf("images.%s: default secret %s is not in its secrets", name, secret)
			}
		}
	}
	return nil
}

// ID is Kekkai's id for a caller's name. Nothing reaches Kekkai as an id but what this returns.
func (p Policy) ID(name string) (core.ID, error) {
	if !lowerDigits(name, 1, 40) || name[0] == '-' {
		return "", fmt.Errorf("%w: a name is 1 to 40 of a-z, 0-9 and '-', starting with a letter or digit", ErrRefused)
	}
	return core.ID(p.Prefix + name), nil
}

// Name is the caller's name for one of this policy's sandboxes, and whether it is one.
func (p Policy) Name(id core.ID) (string, bool) {
	name, ours := strings.CutPrefix(string(id), p.Prefix)
	return name, ours
}

// Login is the ssh server a login reaches in a sandbox made with image: the one its image has
// now. A sandbox whose image has none, or is no longer offered, has no way in.
func (p Policy) Login(image string) (SSH, error) {
	server := p.Images[image].SSH
	if server == nil {
		return SSH{}, fmt.Errorf("%w: this sandbox's image has no ssh server", ErrRefused)
	}
	return *server, nil
}

// Agent is the ACP agent command of a sandbox made with image: the one its image has now.
func (p Policy) Agent(image string) (string, error) {
	command := p.Images[image].ACP
	if command == "" {
		return "", fmt.Errorf("%w: this sandbox's image has no ACP agent", ErrRefused)
	}
	return command, nil
}

// Request is what a caller asks for. Nil is "the image's own".
type Request struct {
	Name    string
	Image   string
	MemMiB  *int
	VCPUs   *int
	Secrets *[]string
}

// Plan is the sandbox a request gets, as a Kekkai spec takes it. Secrets are names: their
// values go from the host's environment to Kekkai, and are in no plan.
type Plan struct {
	ID       core.ID
	Image    string
	MemMiB   int
	VCPUs    int
	Egress   []string
	Services []string
	Workload []string
	Env      map[string]string
	Secrets  []string
	Shares   []string
}

// Make decides what a request gets. existing is the ids Kekkai has now; has says whether the
// host holds a secret; keys are the host's keys an image's ssh server lets in.
func (p Policy) Make(existing []core.ID, has func(secret string) bool, r Request, keys string) (Plan, error) {
	id, err := p.ID(r.Name)
	if err != nil {
		return Plan{}, err
	}
	name := r.Image
	if name == "" {
		name = p.DefaultImage
	}
	image, ok := p.Images[name]
	if !ok {
		return Plan{}, fmt.Errorf("%w: no image %q: there is %s", ErrRefused, name, strings.Join(sorted(p.Images), ", "))
	}
	ours := 0
	for _, other := range existing {
		if _, mine := p.Name(other); mine {
			ours++
		}
	}
	if !contains(existing, id) && ours >= p.MaxSandboxes {
		return Plan{}, fmt.Errorf("%w: there are already %d sandboxes, the most this host allows: destroy one first", ErrRefused, ours)
	}
	plan := Plan{ID: id, Image: name, MemMiB: image.MemMiB, VCPUs: image.VCPUs, Egress: image.Egress, Services: image.Services, Shares: image.Shares}
	if r.MemMiB != nil {
		plan.MemMiB = *r.MemMiB
	}
	if r.VCPUs != nil {
		plan.VCPUs = *r.VCPUs
	}
	if plan.MemMiB < 256 || plan.MemMiB > image.MaxMemMiB {
		return Plan{}, fmt.Errorf("%w: mem_mib must be 256..%d for %s", ErrRefused, image.MaxMemMiB, name)
	}
	if plan.VCPUs < 1 || plan.VCPUs > image.MaxVCPUs {
		return Plan{}, fmt.Errorf("%w: vcpus must be 1..%d for %s", ErrRefused, image.MaxVCPUs, name)
	}
	asked := image.DefaultSecrets
	if r.Secrets != nil {
		asked = *r.Secrets
	}
	for _, secret := range asked {
		if contains(plan.Secrets, secret) {
			continue
		}
		if !contains(image.Secrets, secret) {
			return Plan{}, fmt.Errorf("%w: %s sandboxes may not be given %q: they may have %s", ErrRefused, name, secret, orNothing(image.Secrets))
		}
		if !has(secret) {
			return Plan{}, fmt.Errorf("%w: this host has no %s to give", ErrRefused, secret)
		}
		plan.Secrets = append(plan.Secrets, secret)
	}
	if len(image.Env) > 0 || image.SSH != nil {
		plan.Env = map[string]string{}
		for key, value := range image.Env {
			plan.Env[key] = value
		}
	}
	if image.SSH != nil {
		plan.Workload = []string{image.SSH.Program}
		plan.Env["SSH_PORT"] = fmt.Sprint(image.SSH.Port)
		plan.Env["SSH_AUTHORIZED_KEYS"] = keys
	}
	return plan, nil
}

// Offer is what may be asked for, as a caller reads it.
func (p Policy) Offer() map[string]any {
	images := map[string]any{}
	for name, image := range p.Images {
		secrets := map[string]string{}
		for _, secret := range image.Secrets {
			secrets[secret] = "on request"
			if contains(image.DefaultSecrets, secret) {
				secrets[secret] = "given by default"
			}
		}
		images[name] = map[string]any{
			"about":   image.About,
			"mem_mib": fmt.Sprintf("%d (up to %d)", image.MemMiB, image.MaxMemMiB),
			"vcpus":   fmt.Sprintf("%d (up to %d)", image.VCPUs, image.MaxVCPUs),
			"reaches": append(append([]string{}, image.Egress...), image.Services...),
			"secrets": secrets,
			"shares":  append([]string{}, image.Shares...),
			"ssh":     image.SSH != nil,
			"session": image.Session != "",
			"acp":     image.ACP != "",
		}
	}
	return map[string]any{"default_image": p.DefaultImage, "max_sandboxes": p.MaxSandboxes, "images": images}
}

func lowerDigits(s string, least, most int) bool {
	if len(s) < least || len(s) > most {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// account is whether s can be a Unix account's name: 1 to 32 of a-z, 0-9, '_' and '-'.
func account(s string) bool {
	return len(s) >= 1 && len(s) <= 32 && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-'
	})
}

func contains[T comparable](list []T, item T) bool {
	for _, each := range list {
		if each == item {
			return true
		}
	}
	return false
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func orNothing(list []string) string {
	if len(list) == 0 {
		return "nothing"
	}
	return strings.Join(list, ", ")
}
