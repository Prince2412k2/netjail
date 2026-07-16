package daemon

import "testing"

func TestParseLogPrefix(t *testing.T) {
	cases := []struct {
		prefix     string
		wantRunID  string
		wantAction string
		wantOK     bool
	}{
		{"netjail_p1234-1 allow ", "p1234-1", "allow", true},
		{"netjail_p1234-1 block ", "p1234-1", "block", true},
		{"netjail_p1234-1 allow", "p1234-1", "allow", true}, // no trailing space
		{"something_else allow ", "", "", false},
		{"netjail_", "", "", false},
		{"netjail_onlyrunid", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		runID, action, ok := parseLogPrefix(c.prefix)
		if ok != c.wantOK || runID != c.wantRunID || action != c.wantAction {
			t.Errorf("parseLogPrefix(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.prefix, runID, action, ok, c.wantRunID, c.wantAction, c.wantOK)
		}
	}
}
