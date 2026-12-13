package main

import (
	"fmt"
	"testing"
)

func TestShares(t *testing.T) {
	for cmdline, want := range map[string]string{
		"console=ttyS0 rw":                             "map[]",
		"rw kekkai.shares=slop:rw,tools:ro quiet":      "map[slop:true tools:false]",
		"kekkai.egress=1 kekkai.shares=a.b-c_1:ro":     "map[a.b-c_1:false]",
		"kekkai.shares=slop:rw kekkai.shares=other:rw": "map[slop:true]",
	} {
		if got, err := shares(cmdline); err != nil || fmt.Sprint(got) != want {
			t.Errorf("%q: %v %v, want %s", cmdline, got, err, want)
		}
	}
	for _, cmdline := range []string{
		"kekkai.shares=", "kekkai.shares=slop", "kekkai.shares=slop:rx", "kekkai.shares=Slop:rw",
		"kekkai.shares=tools:ro,slop:rw", "kekkai.shares=slop:rw,slop:ro", "kekkai.shares=slop:rw,,tools:ro",
		"kekkai.shares=../x:rw",
	} {
		if got, err := shares(cmdline); err == nil {
			t.Errorf("%q: %v, want an error", cmdline, got)
		}
	}
}
