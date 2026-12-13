package fsjournal

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/habituallyidle/kekkai/internal/core"
)

func journal(t *testing.T, text string) *Journal {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.json")
	if text != "" {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return New(path)
}

func TestWhatIsSavedIsLoaded(t *testing.T) {
	j := journal(t, "")
	state := core.State{"a": {Slot: 2, Run: 3, Launched: 3, Spec: core.Spec{Image: "dev", MemMiB: 512, VCPUs: 1}}}
	if err := j.Save(state); err != nil {
		t.Fatal(err)
	}
	if got, err := j.Load(); err != nil || !reflect.DeepEqual(got, state) {
		t.Fatalf("%v %v", got, err)
	}
	if data, _ := os.ReadFile(j.path); !strings.HasPrefix(string(data), fmt.Sprintf("{\n  \"format\": %d,", Format)) {
		t.Fatalf("the file does not say its format first: %.40s", data)
	}
}

// A journal from before formats is the state alone, a sandbox called format included.
func TestAJournalFromBeforeFormatsIsRead(t *testing.T) {
	got, err := journal(t, `{"format": {"slot": 1, "run": 1}, "b": {"slot": 2}}`).Load()
	if err != nil || len(got) != 2 || got["format"].Slot != 1 || got["b"].Slot != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := journal(t, `{}`).Load(); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty one: %v %v", got, err)
	}
}

// A process older than the file refuses it, and leaves it as it is.
func TestAJournalNewerThanThisKekkaiIsRefused(t *testing.T) {
	text := `{"format": 99, "sandboxes": {"a": {"slot": 1, "spec": {"whatComesNext": true}}}}`
	j := journal(t, text)
	if _, err := j.Load(); err == nil || !strings.Contains(err.Error(), "must be started again") {
		t.Fatalf("loaded: %v", err)
	}
	if data, _ := os.ReadFile(j.path); string(data) != text {
		t.Fatalf("the file changed: %s", data)
	}
	if got, err := journal(t, `{"format": 1, "sandboxes": null}`).Load(); err != nil || got == nil {
		t.Fatalf("no sandboxes: %v %v", got, err)
	}
}

// shape is every stored field of the file, by JSON name and Go type. A type that writes itself,
// such as time.Time, is one field.
func shape(prefix string, t reflect.Type, out *[]string) {
	writesItself := func(t reflect.Type) bool {
		for _, i := range []reflect.Type{reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()} {
			if t.Implements(i) || reflect.PointerTo(t).Implements(i) {
				return true
			}
		}
		return false
	}
	if writesItself(t) {
		*out = append(*out, prefix+" "+t.String())
		return
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		shape(prefix+"[]", t.Elem(), out)
		return
	case reflect.Map:
		shape(prefix+"{"+t.Key().String()+"}", t.Elem(), out)
		return
	case reflect.Struct:
		*out = append(*out, prefix+" "+t.String())
		for i := range t.NumField() {
			field := t.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if !field.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			shape(prefix+"."+name, field.Type, out)
		}
		return
	}
	*out = append(*out, prefix+" "+t.String())
}

// When what the file holds changes, Format goes up: then a process from before the change
// refuses the file rather than dropping what it does not know. This fails until both are
// changed together.
func TestTheFormatChangesWithWhatIsStored(t *testing.T) {
	var fields []string
	shape("journal", reflect.TypeFor[file](), &fields)
	sort.Strings(fields)
	sum := sha256.Sum256([]byte(strings.Join(fields, "\n")))
	stored := map[int]string{ // the shape of each format
		1: "764bdb55d5f2118262ede6b6e6025c9bdfc2f6262d2575f5894818e20ad46c85",
		2: "7ebb4df4474d6b68c7da25ad2426e031fc9e9cb61278bc8b8b286332244f1566", // spec.shares
	}
	if got := hex.EncodeToString(sum[:]); stored[Format] != got {
		t.Fatalf("what the journal stores is not format %d's. If it changed, raise Format to %d and give it %q.\nIt is:\n%s",
			Format, Format+1, got, strings.Join(fields, "\n"))
	}
}
