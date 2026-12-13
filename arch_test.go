package kekkai_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const module = "github.com/habituallyidle/kekkai/"

// The hexagon, as import rules. A package may import only what its rule allows; the core and
// the application are additionally held to a short list of standard packages, so neither can
// reach a file, a socket, a process or the clock.
func allowed(pkg, imp string) bool {
	internal := strings.HasPrefix(imp, module)
	target := strings.TrimPrefix(imp, module)
	in := func(list ...string) bool {
		for _, item := range list {
			if imp == item {
				return true
			}
		}
		return false
	}
	switch {
	case pkg == "internal/core":
		return in("errors", "fmt", "net/netip", "sort", "strings")
	case pkg == "internal/policy": // decides what a caller of kekkai mcp gets, and touches nothing: computation only
		return in("crypto/sha256", "encoding/hex", "errors", "fmt", "net/url", "path", "regexp", "sort", "strings") || target == "internal/core"
	case pkg == "internal/ports":
		return in("context", "io") || target == "internal/core"
	case pkg == "internal/app":
		return in("context", "crypto/rand", "encoding/hex", "fmt", "io", "sort", "sync", "time") ||
			target == "internal/core" || target == "internal/ports"
	case strings.HasPrefix(pkg, "internal/platform/"):
		return !internal
	case pkg == "internal/guest":
		return !internal || target == "internal/core"
	case pkg == "internal/adapters/mcpserver", pkg == "internal/adapters/sshgateway": // inbound too, each driven through an interface of its own
		return !internal || target == "internal/core"
	case pkg == "internal/adapters/httpapi": // the inbound adapter drives the application
		return !internal || target == "internal/core" || target == "internal/app"
	case strings.HasPrefix(pkg, "internal/adapters/"): // outbound adapters never see each other
		return !internal || target == "internal/core" || target == "internal/ports" || strings.HasPrefix(target, "internal/platform/")
	}
	return true // cmd wires everything together
}

func TestArchitecture(t *testing.T) {
	checked := 0
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		pkg := filepath.ToSlash(filepath.Dir(path))
		for _, spec := range file.Imports {
			imp := strings.Trim(spec.Path.Value, `"`)
			checked++
			if !allowed(pkg, imp) {
				t.Errorf("%s imports %s, which the architecture forbids for %s", path, imp, pkg)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d imports checked: the walk is not seeing the source", checked)
	}
}
