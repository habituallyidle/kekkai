package httpapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/habituallyidle/kekkai/internal/app"
	"github.com/habituallyidle/kekkai/internal/core"
)

// Shares are written as a list in any order and kept normalized; they are shown as a list.
func TestShares(t *testing.T) {
	spec, err := ParseSpec([]byte(`{"image":"base","shares":["tools:ro","slop:rw"]}`), nil)
	if err != nil || spec.Shares != "slop:rw,tools:ro" {
		t.Fatalf("%q %v", spec.Shares, err)
	}
	shown, _ := json.Marshal(Present(app.View{ID: "a", Spec: spec}))
	var view struct{ Shares []string }
	if err := json.Unmarshal(shown, &view); err != nil || len(view.Shares) != 2 || view.Shares[0] != "slop:rw" || view.Shares[1] != "tools:ro" {
		t.Fatalf("%s", shown)
	}
	if spec, err := ParseSpec([]byte(`{"image":"base"}`), nil); err != nil || spec.Shares != "" {
		t.Fatalf("no shares: %q %v", spec.Shares, err)
	}
	if shown, _ := json.Marshal(Present(app.View{ID: "a", Spec: core.Spec{Image: "base"}})); strings.Contains(string(shown), "shares") {
		t.Fatalf("no shares shown as %s", shown)
	}
	for _, bad := range []string{`["slop"]`, `["slop:rx"]`, `["slop:rw","slop:ro"]`, `["../x:rw"]`, `"slop:rw"`} {
		if _, err := ParseSpec([]byte(`{"image":"base","shares":`+bad+`}`), nil); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("shares %s: %v", bad, err)
		}
	}
}
