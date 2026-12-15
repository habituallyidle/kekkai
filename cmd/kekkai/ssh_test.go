package main

import (
	"slices"
	"strings"
	"testing"
)

// Several hosts' ssh-config blocks in one ~/.ssh/config, each with its prefix, included in any
// order: every alias reaches the sandbox it names on the host it names, and no other.
//
// The universe: kk- and nas- are two hosts that coexist; the rest is each a way a prefix could
// break that. kk-nas- and kk start one another's names (ssh takes the first Host that matches);
// KK- differs only by case, which ssh's final pass does not see; - is read by ssh as an option;
// a;b-, a b- and a%n- each carry what a shell or ssh's % tokens read in the ProxyCommand; n4s-
// has a digit. The names: a plain one, and some that spell another prefix after this one's.
func TestAliasesOfSeveralHostsNeverCross(t *testing.T) {
	candidates := []string{"kk-", "nas-", "n4s-", "kk-nas-", "kk", "KK-", "-", "", "a;b-", "a b-", "a%n-"}
	names := []string{"a", "nas-a", "kk-nas-a", "a.b"}
	var accepted []string
	for _, prefix := range candidates {
		if !aliasPrefix(prefix) {
			continue
		}
		accepted = append(accepted, prefix)
		// 1. What goes into ssh_config and the ProxyCommand's shell is read as written.
		if strings.ContainsAny(prefix, " \t\n;&|$`'\"\\*?!%#()<>{}[]~") {
			t.Fatalf("1. the prefix %q is read by a shell or by ssh as more than a word", prefix)
		}
		// 2. No alias is read by ssh as an option.
		if strings.HasPrefix(prefix, "-") {
			t.Fatalf("2. the prefix %q makes every alias an ssh option", prefix)
		}
	}
	// The universe must hold two hosts that coexist, or nothing below is checked.
	if !slices.Contains(accepted, "kk-") || !slices.Contains(accepted, "nas-") {
		t.Fatalf("the hosts kk- and nas- are refused: %q", accepted)
	}
	checked := 0
	var each func(hosts []string)
	each = func(hosts []string) {
		for i, prefix := range hosts {
			for _, name := range names {
				alias := prefix + name
				// ssh: the first block whose Host PREFIX* matches the name as typed (OpenSSH 10.5,
				// ssh -G); its ProxyCommand gets that name (%n). With CanonicalizeHostname or
				// Match final, a final pass matches the name lowercased, for what is still unset.
				first := slices.IndexFunc(hosts, func(p string) bool { return strings.HasPrefix(alias, p) })
				final := slices.IndexFunc(hosts, func(p string) bool { return strings.HasPrefix(strings.ToLower(alias), p) })
				// 3. The alias reaches its own host, as the sandbox it names.
				if first != i || aliased(hosts[first], alias) != name {
					t.Fatalf("3. with the hosts %q in that order, %s reaches %q on %q, not %s on %s", hosts, alias, aliased(hosts[max(first, 0)], alias), hosts[max(first, 0)], name, prefix)
				}
				// 4. Nor does ssh's final pass take another host's block, its User say.
				if final != i {
					t.Fatalf("4. with the hosts %q in that order, ssh's final pass reads %s as %q's", hosts, alias, hosts[max(final, 0)])
				}
				checked++
			}
		}
		if len(hosts) == 3 {
			return
		}
		for _, prefix := range accepted {
			if !slices.Contains(hosts, prefix) {
				each(append(slices.Clone(hosts), prefix))
			}
		}
	}
	each(nil)
	// Every order of 1 to 3 of kk-, nas- and n4s-: 15 orders, 33 hosts in them, 4 names each.
	if checked < 132 {
		t.Fatalf("only %d aliases checked", checked)
	}
}
