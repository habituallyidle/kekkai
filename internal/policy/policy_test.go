package policy

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/habituallyidle/kekkai/internal/core"
)

func example() Policy {
	return Policy{Prefix: "cc-", MaxSandboxes: 2, DefaultImage: "agent", Images: map[string]Image{
		"agent": {About: "an agent's machine", Session: "session", MemMiB: 1024, MaxMemMiB: 2048, VCPUs: 2, MaxVCPUs: 4,
			Egress: []string{"github.com"}, Services: []string{"mcp.internal"}, Secrets: []string{"LOGIN", "KEY", "SPARE"}, DefaultSecrets: []string{"LOGIN"},
			Shares: []string{"notes:rw", "tools:ro"}, Env: map[string]string{"LANG": "C.UTF-8"}, SSH: &SSH{Program: "ssh-server", Port: 2222, User: "agent", AuthorizedKeys: "~/.ssh/authorized_keys"}},
		"plain": {MemMiB: 256, MaxMemMiB: 512, VCPUs: 1, MaxVCPUs: 1},
	}}
}

var held = func(secret string) bool { return secret == "LOGIN" || secret == "KEY" }

func ints(n int) *int               { return &n }
func names(n ...string) *[]string   { return &n }
func make_(r Request) (Plan, error) { return example().Make(nil, held, r, "ssh-ed25519 AAAA me\n") }

func refused(t *testing.T, words string, err error) {
	t.Helper()
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), words) {
		t.Fatalf("wanted a refusal saying %q, got %v", words, err)
	}
}

func TestARequestGetsThePolicysSandbox(t *testing.T) {
	plan, err := make_(Request{Name: "fix-login"})
	want := Plan{ID: "cc-fix-login", Image: "agent", MemMiB: 1024, VCPUs: 2, Egress: []string{"github.com"}, Services: []string{"mcp.internal"},
		Workload: []string{"ssh-server"}, Secrets: []string{"LOGIN"}, Shares: []string{"notes:rw", "tools:ro"},
		Env: map[string]string{"LANG": "C.UTF-8", "SSH_PORT": "2222", "SSH_AUTHORIZED_KEYS": "ssh-ed25519 AAAA me\n"}}
	if err != nil || !reflect.DeepEqual(plan, want) {
		t.Fatalf("%+v %v", plan, err)
	}
	// An image without an ssh server boots into nothing, and has no environment it did not ask for.
	if plan, err := make_(Request{Name: "p", Image: "plain"}); err != nil || plan.Workload != nil || plan.Env != nil || plan.Secrets != nil || plan.Shares != nil {
		t.Fatalf("%+v %v", plan, err)
	}
	// The image's own environment is the policy's: a plan does not change it.
	if example().Images["agent"].Env["SSH_PORT"] != "" {
		t.Fatal("the plan wrote into the policy")
	}
}

func TestNamesCannotReachAnotherSandbox(t *testing.T) {
	for _, name := range []string{"", "Run", "../x", "a b", "-a", strings.Repeat("a", 41), "run_x", "a/b"} {
		_, err := make_(Request{Name: name})
		refused(t, "a name is", err)
	}
	if id, err := example().ID(strings.Repeat("a", 40)); err != nil || !core.ValidID(id) {
		t.Fatalf("the longest name: %v %v", id, err)
	}
}

func TestOnlyWhatThePolicyNames(t *testing.T) {
	_, err := make_(Request{Name: "a", Image: "missing"})
	refused(t, "no image", err)
	_, err = make_(Request{Name: "a", MemMiB: ints(2049)})
	refused(t, "mem_mib", err)
	_, err = make_(Request{Name: "a", MemMiB: ints(255)})
	refused(t, "mem_mib", err)
	_, err = make_(Request{Name: "a", VCPUs: ints(5)})
	refused(t, "vcpus", err)
	_, err = make_(Request{Name: "a", VCPUs: ints(0)})
	refused(t, "vcpus", err)
	_, err = make_(Request{Name: "a", Secrets: names("PATH")})
	refused(t, "may not be given", err)
	_, err = make_(Request{Name: "a", Image: "plain", Secrets: names("LOGIN")})
	refused(t, "may have nothing", err)
	_, err = make_(Request{Name: "a", Secrets: names("SPARE")})
	refused(t, "no SPARE", err)
	if plan, err := make_(Request{Name: "a", MemMiB: ints(2048), VCPUs: ints(4)}); err != nil || plan.MemMiB != 2048 || plan.VCPUs != 4 {
		t.Fatalf("the most an image may have: %+v %v", plan, err)
	}
}

func TestSecretsAreChosenByName(t *testing.T) {
	for _, c := range []struct {
		asked *[]string
		given []string
	}{{nil, []string{"LOGIN"}}, {names(), nil}, {names("KEY", "LOGIN", "KEY"), []string{"KEY", "LOGIN"}}} {
		if plan, err := make_(Request{Name: "a", Secrets: c.asked}); err != nil || !reflect.DeepEqual(plan.Secrets, c.given) {
			t.Fatalf("asked %v: %v %v", c.asked, plan.Secrets, err)
		}
	}
}

func TestThereIsAMost(t *testing.T) {
	full := []core.ID{"cc-1", "cc-2"}
	_, err := example().Make(full, held, Request{Name: "3"}, "")
	refused(t, "already 2", err)
	if _, err := example().Make(full, held, Request{Name: "1"}, ""); err != nil { // one that exists can be asked for again
		t.Fatal(err)
	}
	others := []core.ID{"run-1", "run-2", "run-3", "cc"}
	if _, err := example().Make(others, held, Request{Name: "x"}, ""); err != nil { // others' sandboxes are not counted
		t.Fatal(err)
	}
}

func TestAMistakeInTheFileIsSaidWhenItIsLoaded(t *testing.T) {
	for words, change := range map[string]func(*Policy){
		"prefix":        func(p *Policy) { p.Prefix = "cc" },
		"prefix ":       func(p *Policy) { p.Prefix = "a-b-" },
		"prefix  ":      func(p *Policy) { p.Prefix = "CC-" },
		"max_sandboxes": func(p *Policy) { p.MaxSandboxes = 0 },
		"default_image": func(p *Policy) { p.DefaultImage = "none" },
		"mem_mib":       func(p *Policy) { i := p.Images["plain"]; i.MemMiB = 1024; p.Images["plain"] = i },
		"vcpus":         func(p *Policy) { i := p.Images["plain"]; i.VCPUs = 0; p.Images["plain"] = i },
		"ssh":           func(p *Policy) { i := p.Images["agent"]; i.SSH = &SSH{Program: "s", User: "u"}; p.Images["agent"] = i },
		"user":          func(p *Policy) { i := p.Images["agent"]; i.SSH = &SSH{Program: "s", Port: 22}; p.Images["agent"] = i },
		"user ": func(p *Policy) {
			i := p.Images["agent"]
			i.SSH = &SSH{Program: "s", Port: 22, User: "-x"}
			p.Images["agent"] = i
		},
		"user  ": func(p *Policy) {
			i := p.Images["agent"]
			i.SSH = &SSH{Program: "s", Port: 22, User: "a b"}
			p.Images["agent"] = i
		},
		"default secret": func(p *Policy) { i := p.Images["plain"]; i.DefaultSecrets = []string{"X"}; p.Images["plain"] = i },
		"shares":         func(p *Policy) { i := p.Images["plain"]; i.Shares = []string{"notes:rx"}; p.Images["plain"] = i },
		"shares ":        func(p *Policy) { i := p.Images["plain"]; i.Shares = []string{"a:ro", "a:rw"}; p.Images["plain"] = i },
	} {
		p := example()
		change(&p)
		if err := p.Check(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(words)) {
			t.Errorf("%s: %v", words, err)
		}
	}
	if err := example().Check(); err != nil {
		t.Fatal(err)
	}
}

func TestOfferSaysWhatMayBeAskedFor(t *testing.T) {
	offer := fmt.Sprint(example().Offer())
	for _, words := range []string{"default_image:agent", "LOGIN:given by default", "KEY:on request", "mem_mib:1024 (up to 2048)", "reaches:[github.com mcp.internal]", "ssh:true"} {
		if !strings.Contains(offer, words) {
			t.Errorf("the offer does not say %q: %s", words, offer)
		}
	}
}

func TestALoginReachesTheServerItsImageHasNow(t *testing.T) {
	p := example()
	if server, err := p.Login("agent"); err != nil || server != *p.Images["agent"].SSH {
		t.Fatalf("agent: %+v %v", server, err)
	}
	for _, image := range []string{"plain", "missing", ""} { // no server, no longer offered, none
		if _, err := p.Login(image); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: %v", image, err)
		}
	}
}
