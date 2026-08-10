package watch

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// SaveFunc persists a selection as a named profile. hosts are the distinct allow
// entries (domains or IPs) for the chosen destinations. Injected into the Model so its
// update/selection logic is testable without touching the filesystem.
type SaveFunc func(name string, hosts []string) error

// DestMsg is delivered to the Model when the log tailer discovers a new distinct
// destination. It is the sole channel through which live traffic reaches the TUI.
type DestMsg Dest

// targetExitedMsg is delivered when the watched target process exits on its own. The
// TUI stays open so the user can still review and save what was observed.
type targetExitedMsg struct{}

// SavedProfile records one successful save, for the exit summary printed by Run.
type SavedProfile struct {
	Name  string
	Hosts []string
}

type mode int

const (
	modeBrowse mode = iota // navigating and toggling the destination list
	modeNaming             // entering a profile name to save the current selection
)

// Model is the watch TUI's state. All of its update and selection logic is pure with
// respect to IO (it calls only the injected SaveFunc), so it is exercised directly in
// tests without a terminal or a bubbletea program.
type Model struct {
	dests    []Dest
	index    map[string]int // Dest.Key() -> position in dests, for O(1) dedup
	cursor   int
	selected map[int]bool // indices (into dests) chosen for the next save
	mode     mode
	input    textinput.Model
	save     SaveFunc
	status   string
	saved    []SavedProfile
	exited   bool
	quitting bool
}

// NewModel builds a watch Model that persists selections through save.
func NewModel(save SaveFunc) *Model {
	ti := textinput.New()
	ti.Placeholder = "profile name"
	ti.Prompt = "name: "
	ti.CharLimit = 64
	return &Model{
		index:    make(map[string]int),
		selected: make(map[int]bool),
		mode:     modeBrowse,
		input:    ti,
		save:     save,
	}
}

// Saved returns the profiles saved during this session, in save order.
func (m *Model) Saved() []SavedProfile { return m.saved }

func (m *Model) Init() tea.Cmd { return nil }

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case DestMsg:
		m.addDest(Dest(msg))
		return m, nil
	case targetExitedMsg:
		m.exited = true
		return m, nil
	case tea.KeyMsg:
		if m.mode == modeNaming {
			return m.updateNaming(msg)
		}
		return m.updateBrowse(msg)
	}
	// Non-key messages (e.g. cursor blink) belong to the text input while naming.
	if m.mode == modeNaming {
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *Model) updateBrowse(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		m.quitting = true
		return m, tea.Quit
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(m.dests)-1 {
			m.cursor++
		}
	case " ":
		if len(m.dests) > 0 {
			m.selected[m.cursor] = !m.selected[m.cursor]
		}
	case "s":
		return m.beginNaming()
	}
	return m, nil
}

func (m *Model) updateNaming(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		m.quitting = true
		return m, tea.Quit
	case "esc":
		m.mode = modeBrowse
		m.input.Blur()
		m.input.SetValue("")
		m.status = "save canceled"
		return m, nil
	case "enter":
		return m.commitSave()
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// beginNaming switches to the name prompt, refusing when nothing is selected.
func (m *Model) beginNaming() (tea.Model, tea.Cmd) {
	if len(m.selectedHosts()) == 0 {
		m.status = "select at least one destination with <space> before saving"
		return m, nil
	}
	m.mode = modeNaming
	m.status = ""
	m.input.SetValue("")
	return m, m.input.Focus()
}

// commitSave writes the current selection as a profile under the typed name.
func (m *Model) commitSave() (tea.Model, tea.Cmd) {
	name := strings.TrimSpace(m.input.Value())
	if name == "" {
		m.status = "profile name cannot be empty"
		return m, nil
	}
	hosts := m.selectedHosts()
	if err := m.save(name, hosts); err != nil {
		m.status = "save failed: " + err.Error()
		m.mode = modeBrowse
		m.input.Blur()
		return m, nil
	}
	m.saved = append(m.saved, SavedProfile{Name: name, Hosts: hosts})
	m.status = fmt.Sprintf("saved %d destination(s) to profile %q", len(hosts), name)
	m.selected = make(map[int]bool)
	m.mode = modeBrowse
	m.input.Blur()
	m.input.SetValue("")
	return m, nil
}

// addDest appends d if its host:port has not been seen, preserving first-seen order.
func (m *Model) addDest(d Dest) {
	key := d.Key()
	if _, ok := m.index[key]; ok {
		return
	}
	m.index[key] = len(m.dests)
	m.dests = append(m.dests, d)
}

// selectedHosts returns the distinct allow entries for the selected destinations, in
// the order they were first observed. Two selected destinations that share a host
// (different ports) collapse to a single entry, since profile entries have no port.
func (m *Model) selectedHosts() []string {
	seen := make(map[string]bool)
	var hosts []string
	for i, d := range m.dests {
		if !m.selected[i] || seen[d.Host] {
			continue
		}
		seen[d.Host] = true
		hosts = append(hosts, d.Host)
	}
	return hosts
}

var (
	titleStyle    = lipgloss.NewStyle().Bold(true)
	selectedStyle = lipgloss.NewStyle().Bold(true)
	helpStyle     = lipgloss.NewStyle().Faint(true)
)

func (m *Model) View() string {
	var b strings.Builder
	header := "netjail watch — observed destinations (all blocked)"
	if m.exited {
		header += " [target exited]"
	}
	b.WriteString(titleStyle.Render(header))
	b.WriteString("\n\n")

	if len(m.dests) == 0 {
		b.WriteString(helpStyle.Render("waiting for the target to attempt a connection…"))
		b.WriteString("\n")
	}
	for i, d := range m.dests {
		cursor := "  "
		if i == m.cursor {
			cursor = "> "
		}
		box := "[ ]"
		if m.selected[i] {
			box = "[x]"
		}
		line := fmt.Sprintf("%s%s %s", cursor, box, d.Key())
		if m.selected[i] {
			line = selectedStyle.Render(line)
		}
		b.WriteString(line)
		b.WriteString("\n")
	}

	b.WriteString("\n")
	if m.mode == modeNaming {
		b.WriteString(m.input.View())
		b.WriteString("\n")
		b.WriteString(helpStyle.Render("enter: save   esc: cancel"))
	} else {
		b.WriteString(helpStyle.Render("↑/↓ move   space: toggle   s: save selected   q: quit"))
	}
	if m.status != "" {
		b.WriteString("\n\n")
		b.WriteString(m.status)
	}
	b.WriteString("\n")
	return b.String()
}
