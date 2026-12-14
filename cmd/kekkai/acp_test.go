package main

import (
	"reflect"
	"testing"
)

// acp's flags come before the MCP command, in any order; what follows is the command, flags and all.
func TestACPTakesAnImageAndSecretsBeforeItsMCPCommand(t *testing.T) {
	image, secrets, mcp, err := acpArgs([]string{"-secret", "GH_TOKEN", "-image", "opencode", "-secret", "MCP_KEY", "ssh", "-p", "1984", "bub", "run"})
	if err != nil || image != "opencode" || !reflect.DeepEqual(secrets, []string{"GH_TOKEN", "MCP_KEY"}) ||
		!reflect.DeepEqual(mcp, []string{"ssh", "-p", "1984", "bub", "run"}) {
		t.Fatalf("acpArgs: %q %q %q %v", image, secrets, mcp, err)
	}
	for _, args := range [][]string{nil, {"-image", "x"}, {"-secret"}, {"-other", "x", "ssh"}} {
		if _, _, _, err := acpArgs(args); err == nil {
			t.Errorf("acpArgs(%q): no refusal", args)
		}
	}
}
