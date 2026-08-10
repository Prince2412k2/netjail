package profile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/policy"
)

// isolate points XDG_CONFIG_HOME at a per-test temp dir so nothing touches the real
// home, and returns the profiles dir that Dir() will resolve to.
func isolate(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	return filepath.Join(root, "netjail", "profiles")
}

func TestDirHonorsXDG(t *testing.T) {
	want := isolate(t)
	if got := Dir(); got != want {
		t.Fatalf("Dir() = %q, want %q", got, want)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	profilesDir := isolate(t)

	src, err := policy.Parse([]string{
		"api.anthropic.com",
		"*.githubusercontent.com",
		"10.0.0.0/8",
		"1.2.3.4",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	src.Logging = api.Logging{DNS: true, Connections: false}

	if err := Save("work", src); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// The file lands where Path says, and Save created the directory.
	path, err := Path("work")
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	if wantPath := filepath.Join(profilesDir, "work.yaml"); path != wantPath {
		t.Fatalf("Path = %q, want %q", path, wantPath)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("profile file not written: %v", err)
	}

	got, err := Load("work")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(got.Allow, src.Allow) {
		t.Errorf("Allow round-trip mismatch:\n got  %+v\n want %+v", got.Allow, src.Allow)
	}
	if got.Logging != src.Logging {
		t.Errorf("Logging round-trip = %+v, want %+v", got.Logging, src.Logging)
	}
}

func TestSaveEmptyAllowRoundTrips(t *testing.T) {
	isolate(t)
	// A block-all profile (empty allow-set, full logging) is what `watch` starts from.
	src := api.Policy{Logging: api.Logging{DNS: true, Connections: true}}
	if err := Save("blockall", src); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load("blockall")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Allow) != 0 {
		t.Errorf("Allow = %+v, want empty", got.Allow)
	}
	if got.Logging != src.Logging {
		t.Errorf("Logging = %+v, want %+v", got.Logging, src.Logging)
	}
}

func TestSaveOverwrites(t *testing.T) {
	isolate(t)
	first, _ := policy.Parse([]string{"a.example.com"})
	if err := Save("dup", first); err != nil {
		t.Fatalf("Save first: %v", err)
	}
	second, _ := policy.Parse([]string{"b.example.com", "c.example.com"})
	if err := Save("dup", second); err != nil {
		t.Fatalf("Save second: %v", err)
	}
	got, err := Load("dup")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Allow) != 2 || got.Allow[0].Raw != "b.example.com" {
		t.Errorf("overwrite failed, Allow = %+v", got.Allow)
	}
}

func TestListSortedAndEmpty(t *testing.T) {
	isolate(t)

	// Directory absent: empty slice, no error.
	names, err := List()
	if err != nil {
		t.Fatalf("List (no dir): %v", err)
	}
	if len(names) != 0 {
		t.Fatalf("List (no dir) = %v, want empty", names)
	}

	for _, n := range []string{"charlie", "alpha", "bravo"} {
		p, _ := policy.Parse([]string{"x.example.com"})
		if err := Save(n, p); err != nil {
			t.Fatalf("Save %q: %v", n, err)
		}
	}

	names, err = List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := []string{"alpha", "bravo", "charlie"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("List = %v, want %v (sorted)", names, want)
	}
}

func TestListIgnoresNonProfileFiles(t *testing.T) {
	profilesDir := isolate(t)
	p, _ := policy.Parse([]string{"x.example.com"})
	if err := Save("real", p); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// A stray non-.yaml file and a subdirectory must not appear in List.
	if err := os.WriteFile(filepath.Join(profilesDir, "notes.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(profilesDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	names, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !reflect.DeepEqual(names, []string{"real"}) {
		t.Fatalf("List = %v, want [real]", names)
	}
}

func TestDeleteAndNotFound(t *testing.T) {
	isolate(t)
	p, _ := policy.Parse([]string{"x.example.com"})
	if err := Save("temp", p); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := Delete("temp"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := Load("temp"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after Delete: err = %v, want ErrNotFound", err)
	}
	if err := Delete("temp"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete again: err = %v, want ErrNotFound", err)
	}
}

func TestLoadMissingIsNotFound(t *testing.T) {
	isolate(t)
	_, err := Load("ghost")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load(missing): err = %v, want ErrNotFound", err)
	}
	if !strings.Contains(err.Error(), "ghost") {
		t.Errorf("error %q does not name the profile", err.Error())
	}
}

func TestNameValidation(t *testing.T) {
	isolate(t)
	bad := []string{"../etc", "a/b", "", ".", "..", "a.b", "foo bar", "name.yaml", `a\b`}
	for _, name := range bad {
		t.Run("reject_"+name, func(t *testing.T) {
			if _, err := Path(name); err == nil {
				t.Errorf("Path(%q): expected error, got none", name)
			}
			// Save and Delete must reject the same names before touching disk.
			if err := Save(name, api.Policy{}); err == nil {
				t.Errorf("Save(%q): expected error, got none", name)
			}
			if err := Delete(name); err == nil {
				t.Errorf("Delete(%q): expected error, got none", name)
			}
		})
	}

	good := []string{"work", "my-profile", "prof_2", "ABC123"}
	for _, name := range good {
		if _, err := Path(name); err != nil {
			t.Errorf("Path(%q): unexpected error: %v", name, err)
		}
	}
}

func TestNameValidationBlocksTraversalWrite(t *testing.T) {
	profilesDir := isolate(t)
	root := filepath.Dir(filepath.Dir(profilesDir)) // XDG_CONFIG_HOME
	// A traversal name must never write outside the profiles dir.
	_ = Save("../../escape", api.Policy{})
	if _, err := os.Stat(filepath.Join(root, "escape.yaml")); err == nil {
		t.Fatal("Save with traversal name escaped the profiles directory")
	}
}

func TestCreateFromAllowValid(t *testing.T) {
	isolate(t)
	err := CreateFromAllow("dev", []string{"api.anthropic.com", "*.github.com"},
		api.Logging{DNS: true, Connections: true})
	if err != nil {
		t.Fatalf("CreateFromAllow: %v", err)
	}
	got, err := Load("dev")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Allow) != 2 {
		t.Fatalf("Allow = %+v, want 2 entries", got.Allow)
	}
	if got.Allow[1].Kind != api.EntryWildcard {
		t.Errorf("second entry kind = %v, want EntryWildcard", got.Allow[1].Kind)
	}
	if !got.Logging.DNS || !got.Logging.Connections {
		t.Errorf("Logging = %+v, want both true", got.Logging)
	}
}

func TestCreateFromAllowInvalidEntry(t *testing.T) {
	isolate(t)
	err := CreateFromAllow("bad", []string{"api.anthropic.com", "999.999.999.999"}, api.Logging{})
	if err == nil {
		t.Fatal("CreateFromAllow: expected error for invalid entry")
	}
	if !strings.Contains(err.Error(), "999.999.999.999") {
		t.Errorf("error %q does not name the offending entry", err.Error())
	}
	// Nothing should have been written on failure.
	names, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(names) != 0 {
		t.Errorf("List = %v, want empty after failed create", names)
	}
}

func TestCreateFromAllowBadName(t *testing.T) {
	isolate(t)
	if err := CreateFromAllow("a/b", []string{"api.anthropic.com"}, api.Logging{}); err == nil {
		t.Fatal("CreateFromAllow: expected error for invalid name")
	}
}

func TestValidateHappyAndError(t *testing.T) {
	profilesDir := isolate(t)

	if err := CreateFromAllow("okprof", []string{"api.anthropic.com"}, api.Logging{}); err != nil {
		t.Fatalf("CreateFromAllow: %v", err)
	}
	if err := Validate("okprof"); err != nil {
		t.Errorf("Validate(okprof): unexpected error: %v", err)
	}

	if err := Validate("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Validate(missing): err = %v, want ErrNotFound", err)
	}

	// Hand-write a profile with a malformed entry so Validate surfaces a naming error.
	if err := os.MkdirAll(profilesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	badYAML := "allow:\n  - not a valid domain!!\nlogging:\n  dns: false\n  connections: false\n"
	if err := os.WriteFile(filepath.Join(profilesDir, "broken.yaml"), []byte(badYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Validate("broken")
	if err == nil {
		t.Fatal("Validate(broken): expected error")
	}
	if !strings.Contains(err.Error(), "not a valid domain!!") {
		t.Errorf("Validate error %q does not name the offending entry", err.Error())
	}
}
