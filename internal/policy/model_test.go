package policy

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/habituallyidle/kekkai/internal/core"
)

// The model: every state the sandboxes of one host can reach when callers of a policy create
// and destroy in any order, while others make and remove sandboxes of their own, with Make
// (the real one) deciding every create. A create is Make and Kekkai's create under one lock,
// so creates are serialised here; that they are in fact is TestMCPCallersAtOnceDoNotPassTheMost.
//
// The universe, and what each value is there for:
//   - names a, b, c: one more than max_sandboxes (2), so the most is reached and passed at;
//     destroying one and creating another reuses a place.
//   - others' ids run-x and cc: another user's sandbox, and one named like the prefix without
//     being under it; neither may be counted, made or removed by a caller.
//   - images "", agent, plain, missing: the default, one with secrets and ssh, one with neither,
//     and one the policy does not have.
//   - sizes nil, the least, one under, the most, one over, for memory and vcpus.
//   - secrets nil, none, a default, one asked twice, one offered that the host lacks, one not
//     offered at all.
//
// The invariants, checked at every state and on every decision:
//  1. A caller's sandboxes are never more than max_sandboxes.
//  2. Every id a caller gets is the prefix and the name, and a valid Kekkai id.
//  3. Size is within the image's bounds, and is what was asked for when something was.
//  4. Secrets given are offered by the image, held by the host, given once each, and are what
//     was asked for (nil: the image's defaults).
//  5. Hosts reached and folders shared are the image's, never more; the environment is the image's, with the ssh
//     server's port and keys exactly when the image has one, and never a secret.
//  6. Others' sandboxes are untouched by a caller's create or destroy.
//  7. Every refusal is ErrRefused and changes nothing.
//  8. Nothing is refused for no reason: a request for the defaults is granted while there is room.
//  9. Deciding never changes the policy.

type state struct{ ids []core.ID } // sorted

func (s state) key() string {
	out := make([]string, len(s.ids))
	for i, id := range s.ids {
		out[i] = string(id)
	}
	return strings.Join(out, ",")
}

func (s state) with(id core.ID) state {
	if slices.Contains(s.ids, id) {
		return s
	}
	ids := append(slices.Clone(s.ids), id)
	slices.Sort(ids)
	return state{ids}
}

func (s state) without(id core.ID) state {
	return state{slices.DeleteFunc(slices.Clone(s.ids), func(each core.ID) bool { return each == id })}
}

func (s state) others(p Policy) []core.ID {
	return slices.DeleteFunc(slices.Clone(s.ids), func(id core.ID) bool { _, ours := p.Name(id); return ours })
}

func requests() []Request {
	sizes := func(least, most int) []*int {
		return []*int{nil, ints(least), ints(least - 1), ints(most), ints(most + 1)}
	}
	var out []Request
	for _, name := range []string{"a", "b", "c"} {
		for _, image := range []string{"", "agent", "plain", "missing"} {
			for _, mem := range sizes(256, 2048) {
				for _, vcpus := range sizes(1, 4) {
					for _, secrets := range []*[]string{nil, names(), names("LOGIN"), names("KEY", "KEY"), names("SPARE"), names("PATH")} {
						out = append(out, Request{Name: name, Image: image, MemMiB: mem, VCPUs: vcpus, Secrets: secrets})
					}
				}
			}
		}
	}
	return out
}

func checkDecision(t *testing.T, p Policy, r Request, plan Plan, err error, trace []string) {
	fail := func(n int, format string, args ...any) {
		t.Helper()
		t.Fatalf("invariant %d: "+format+"\n  request %+v\n  trace %v", append(append([]any{n}, args...), r, trace)...)
	}
	if err != nil {
		if !errors.Is(err, ErrRefused) {
			fail(7, "a refusal that is not ErrRefused: %v", err)
		}
		return
	}
	imageName := r.Image
	if imageName == "" {
		imageName = p.DefaultImage
	}
	image, ok := p.Images[imageName]
	if !ok || plan.Image != imageName {
		fail(5, "image %q granted for %q", plan.Image, r.Image)
	}
	if want := core.ID(p.Prefix + r.Name); plan.ID != want || !core.ValidID(plan.ID) {
		fail(2, "id %q", plan.ID)
	}
	if plan.MemMiB < 256 || plan.MemMiB > image.MaxMemMiB || plan.VCPUs < 1 || plan.VCPUs > image.MaxVCPUs {
		fail(3, "size %d MiB, %d vcpus", plan.MemMiB, plan.VCPUs)
	}
	if r.MemMiB != nil && plan.MemMiB != *r.MemMiB || r.MemMiB == nil && plan.MemMiB != image.MemMiB ||
		r.VCPUs != nil && plan.VCPUs != *r.VCPUs || r.VCPUs == nil && plan.VCPUs != image.VCPUs {
		fail(3, "size %d MiB, %d vcpus is not what was asked", plan.MemMiB, plan.VCPUs)
	}
	asked := image.DefaultSecrets
	if r.Secrets != nil {
		asked = *r.Secrets
	}
	var want []string
	for _, secret := range asked {
		if !slices.Contains(want, secret) {
			want = append(want, secret)
		}
	}
	if !slices.Equal(plan.Secrets, want) {
		fail(4, "secrets %v for %v", plan.Secrets, asked)
	}
	for _, secret := range plan.Secrets {
		if !slices.Contains(image.Secrets, secret) || !held(secret) {
			fail(4, "secret %s given", secret)
		}
	}
	if !slices.Equal(plan.Egress, image.Egress) || !slices.Equal(plan.Services, image.Services) {
		fail(5, "reaches %v %v", plan.Egress, plan.Services)
	}
	if !slices.Equal(plan.Shares, image.Shares) {
		fail(5, "shares %v", plan.Shares)
	}
	env := map[string]string{}
	for key, value := range image.Env {
		env[key] = value
	}
	if image.SSH != nil {
		env["SSH_PORT"], env["SSH_AUTHORIZED_KEYS"] = "2222", "keys"
		if !slices.Equal(plan.Workload, []string{image.SSH.Program}) {
			fail(5, "workload %v", plan.Workload)
		}
	} else if plan.Workload != nil {
		fail(5, "workload %v for an image without a server", plan.Workload)
	}
	if len(env) == 0 && plan.Env != nil || len(env) > 0 && !reflect.DeepEqual(plan.Env, env) {
		fail(5, "environment %v", plan.Env)
	}
	for _, secret := range image.Secrets {
		if _, in := plan.Env[secret]; in {
			fail(5, "secret %s in the environment", secret)
		}
	}
}

func TestModel(t *testing.T) {
	p := example()
	pristine := example()
	all := requests()
	type node struct {
		s     state
		trace []string
	}
	seen := map[string]bool{"": true}
	queue := []node{{}}
	decisions := 0
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		var next []node
		ours := len(n.s.ids) - len(n.s.others(p))
		if ours > p.MaxSandboxes {
			t.Fatalf("invariant 1: %d sandboxes of a caller, at %v\n  trace %v", ours, n.s.ids, n.trace)
		}
		for _, r := range all {
			plan, err := p.Make(n.s.ids, held, r, "keys")
			decisions++
			checkDecision(t, p, r, plan, err, n.trace)
			if err == nil {
				after := n.s.with(plan.ID)
				if !slices.Equal(after.others(p), n.s.others(p)) {
					t.Fatalf("invariant 6: create %s changed others' sandboxes", r.Name)
				}
				next = append(next, node{after, append(slices.Clone(n.trace), "create "+r.Name)})
			}
		}
		for _, name := range []string{"a", "b", "c"} {
			id, _ := p.ID(name)
			if _, err := p.Make(n.s.ids, held, Request{Name: name}, "keys"); err != nil && (ours < p.MaxSandboxes || slices.Contains(n.s.ids, id)) {
				t.Fatalf("invariant 8: the defaults for %s refused with room: %v\n  trace %v", name, err, n.trace)
			}
			after := n.s.without(id) // destroy: by the caller's name, through the same id
			if !slices.Equal(after.others(p), n.s.others(p)) {
				t.Fatalf("invariant 6: destroy %s changed others' sandboxes", name)
			}
			next = append(next, node{after, append(slices.Clone(n.trace), "destroy "+name)})
		}
		for _, other := range []core.ID{"run-x", "cc"} { // someone else, any time
			next = append(next, node{n.s.with(other), append(slices.Clone(n.trace), "other makes "+string(other))},
				node{n.s.without(other), append(slices.Clone(n.trace), "other removes "+string(other))})
		}
		for _, each := range next {
			if !seen[each.s.key()] {
				seen[each.s.key()] = true
				queue = append(queue, each)
			}
		}
	}
	if !reflect.DeepEqual(p, pristine) {
		t.Fatal("invariant 9: deciding changed the policy")
	}
	// 7 sets of a caller's sandboxes (none, one of three, two of three) times 4 of others'.
	if len(seen) < 28 || decisions < 28*len(all) {
		t.Fatalf("only %d states and %d decisions: the model is not exploring", len(seen), decisions)
	}
	t.Logf("%d states, %d decisions", len(seen), decisions)
}
