package watch

import (
	"errors"
	"reflect"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// recordSave is a SaveFunc that records its last call, for asserting what a save flow
// hands to profile.CreateFromAllow.
type recordSave struct {
	calls int
	name  string
	hosts []string
	err   error
}

func (r *recordSave) save(name string, hosts []string) error {
	r.calls++
	r.name = name
	r.hosts = hosts
	return r.err
}

func key(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

func special(t tea.KeyType) tea.KeyMsg { return tea.KeyMsg{Type: t} }

// send applies one message and returns the resulting cmd; m mutates in place.
func send(m *Model, msg tea.Msg) tea.Cmd {
	_, cmd := m.Update(msg)
	return cmd
}

func typeName(m *Model, name string) {
	for _, r := range name {
		send(m, key(string(r)))
	}
}

func TestAddDestDedupAndOrder(t *testing.T) {
	m := NewModel((&recordSave{}).save)

	send(m, DestMsg(Dest{Host: "a.com", IP: "1.1.1.1", Port: 443}))
	send(m, DestMsg(Dest{Host: "b.com", IP: "2.2.2.2", Port: 443}))
	send(m, DestMsg(Dest{Host: "a.com", IP: "1.1.1.1", Port: 443})) // duplicate host:port
	send(m, DestMsg(Dest{Host: "a.com", IP: "1.1.1.1", Port: 80}))  // same host, new port -> distinct

	wantKeys := []string{"a.com:443", "b.com:443", "a.com:80"}
	if len(m.dests) != len(wantKeys) {
		t.Fatalf("got %d dests, want %d (%v)", len(m.dests), len(wantKeys), m.dests)
	}
	for i, want := range wantKeys {
		if got := m.dests[i].Key(); got != want {
			t.Errorf("dest[%d] = %q, want %q", i, got, want)
		}
	}
}

func TestToggleSelection(t *testing.T) {
	m := NewModel((&recordSave{}).save)
	send(m, DestMsg(Dest{Host: "a.com", Port: 443}))
	send(m, DestMsg(Dest{Host: "b.com", Port: 443}))

	send(m, special(tea.KeySpace)) // toggle index 0 on
	if !m.selected[0] {
		t.Fatalf("index 0 should be selected after space")
	}
	send(m, special(tea.KeyDown)) // cursor -> 1
	if m.cursor != 1 {
		t.Fatalf("cursor = %d, want 1", m.cursor)
	}
	send(m, special(tea.KeySpace)) // toggle index 1 on
	if !m.selected[1] {
		t.Fatalf("index 1 should be selected")
	}
	send(m, special(tea.KeySpace)) // toggle index 1 off
	if m.selected[1] {
		t.Fatalf("index 1 should be deselected after second space")
	}
}

func TestCursorClampedToBounds(t *testing.T) {
	m := NewModel((&recordSave{}).save)
	send(m, DestMsg(Dest{Host: "a.com", Port: 443}))

	send(m, special(tea.KeyUp)) // already at top
	if m.cursor != 0 {
		t.Fatalf("cursor = %d, want 0 (clamped at top)", m.cursor)
	}
	send(m, special(tea.KeyDown)) // only one item, cannot move past index 0
	if m.cursor != 0 {
		t.Fatalf("cursor = %d, want 0 (clamped at bottom)", m.cursor)
	}
}

func TestSelectSubsetSavesChosenHosts(t *testing.T) {
	rec := &recordSave{}
	m := NewModel(rec.save)

	send(m, DestMsg(Dest{Host: "api.anthropic.com", Port: 443}))
	send(m, DestMsg(Dest{Host: "telemetry.example.com", Port: 443}))
	send(m, DestMsg(Dest{Host: "github.com", Port: 443}))

	// Select the first and third, leave the telemetry host out.
	send(m, special(tea.KeySpace)) // index 0 on
	send(m, special(tea.KeyDown))
	send(m, special(tea.KeyDown))  // cursor -> 2
	send(m, special(tea.KeySpace)) // index 2 on

	if cmd := send(m, key("s")); cmd == nil {
		t.Fatalf("pressing s with a selection should return the textinput focus cmd")
	}
	if m.mode != modeNaming {
		t.Fatalf("expected naming mode after s")
	}

	typeName(m, "work")
	send(m, special(tea.KeyEnter))

	if rec.calls != 1 {
		t.Fatalf("save called %d times, want 1", rec.calls)
	}
	if rec.name != "work" {
		t.Errorf("saved name = %q, want %q", rec.name, "work")
	}
	want := []string{"api.anthropic.com", "github.com"}
	if !reflect.DeepEqual(rec.hosts, want) {
		t.Errorf("saved hosts = %v, want %v", rec.hosts, want)
	}

	if saved := m.Saved(); len(saved) != 1 || saved[0].Name != "work" || !reflect.DeepEqual(saved[0].Hosts, want) {
		t.Errorf("Saved() = %+v, want one entry {work %v}", saved, want)
	}
	if m.mode != modeBrowse {
		t.Errorf("expected browse mode after save")
	}
	if len(m.selected) != 0 {
		t.Errorf("selection should be cleared after save, got %v", m.selected)
	}
}

func TestSaveDedupsHostAcrossPorts(t *testing.T) {
	rec := &recordSave{}
	m := NewModel(rec.save)

	send(m, DestMsg(Dest{Host: "cdn.example.com", Port: 443}))
	send(m, DestMsg(Dest{Host: "cdn.example.com", Port: 80})) // same host, different port

	send(m, special(tea.KeySpace)) // select index 0
	send(m, special(tea.KeyDown))
	send(m, special(tea.KeySpace)) // select index 1

	send(m, key("s"))
	typeName(m, "cdn")
	send(m, special(tea.KeyEnter))

	want := []string{"cdn.example.com"}
	if !reflect.DeepEqual(rec.hosts, want) {
		t.Fatalf("saved hosts = %v, want %v (host deduped across ports)", rec.hosts, want)
	}
}

func TestSaveWithNoSelectionRefused(t *testing.T) {
	rec := &recordSave{}
	m := NewModel(rec.save)
	send(m, DestMsg(Dest{Host: "a.com", Port: 443}))

	send(m, key("s"))
	if m.mode != modeBrowse {
		t.Fatalf("should stay in browse mode with no selection")
	}
	if m.status == "" {
		t.Errorf("expected a status message prompting to select first")
	}
	if rec.calls != 0 {
		t.Errorf("save should not be called, got %d calls", rec.calls)
	}
}

func TestEmptyNameRefused(t *testing.T) {
	rec := &recordSave{}
	m := NewModel(rec.save)
	send(m, DestMsg(Dest{Host: "a.com", Port: 443}))
	send(m, special(tea.KeySpace))

	send(m, key("s"))
	send(m, special(tea.KeyEnter)) // enter with empty name

	if rec.calls != 0 {
		t.Fatalf("save must not run with an empty name, got %d calls", rec.calls)
	}
	if m.mode != modeNaming {
		t.Errorf("should remain in naming mode to let the user type a name")
	}
}

func TestSaveErrorSurfacedAndReturnsToBrowse(t *testing.T) {
	rec := &recordSave{err: errors.New("disk full")}
	m := NewModel(rec.save)
	send(m, DestMsg(Dest{Host: "a.com", Port: 443}))
	send(m, special(tea.KeySpace))

	send(m, key("s"))
	typeName(m, "boom")
	send(m, special(tea.KeyEnter))

	if rec.calls != 1 {
		t.Fatalf("save should be attempted once, got %d", rec.calls)
	}
	if len(m.Saved()) != 0 {
		t.Errorf("a failed save must not be recorded in Saved(), got %v", m.Saved())
	}
	if m.mode != modeBrowse {
		t.Errorf("should return to browse after a failed save")
	}
	if m.status == "" {
		t.Errorf("expected the save error surfaced in status")
	}
}

func TestCancelNaming(t *testing.T) {
	rec := &recordSave{}
	m := NewModel(rec.save)
	send(m, DestMsg(Dest{Host: "a.com", Port: 443}))
	send(m, special(tea.KeySpace))

	send(m, key("s"))
	typeName(m, "half")
	send(m, special(tea.KeyEscape))

	if m.mode != modeBrowse {
		t.Fatalf("esc should return to browse mode")
	}
	if rec.calls != 0 {
		t.Errorf("esc must not save, got %d calls", rec.calls)
	}
	// selection preserved after cancel
	if !m.selected[0] {
		t.Errorf("selection should survive a canceled save")
	}
}

func TestQuit(t *testing.T) {
	m := NewModel((&recordSave{}).save)
	cmd := send(m, key("q"))
	if !m.quitting {
		t.Fatalf("q should set quitting")
	}
	if cmd == nil {
		t.Fatalf("q should return a quit cmd")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("q cmd should produce tea.QuitMsg")
	}
}

func TestTargetExitedKeepsRunning(t *testing.T) {
	m := NewModel((&recordSave{}).save)
	cmd := send(m, targetExitedMsg{})
	if cmd != nil {
		t.Fatalf("targetExited should not quit the TUI (cmd = %v)", cmd)
	}
	if !m.exited {
		t.Fatalf("exited flag should be set")
	}
}

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    []string
		wantErr bool
	}{
		{name: "with separator", args: []string{"--", "curl", "example.com"}, want: []string{"curl", "example.com"}},
		{name: "without separator", args: []string{"curl", "example.com"}, want: []string{"curl", "example.com"}},
		{name: "bare command", args: []string{"curl"}, want: []string{"curl"}},
		{name: "empty", args: nil, wantErr: true},
		{name: "separator only", args: []string{"--"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseArgs(tt.args)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("parseArgs = %v, want %v", got, tt.want)
			}
		})
	}
}
