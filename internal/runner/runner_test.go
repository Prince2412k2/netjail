package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/api"
)

func TestSplitTarget(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{"no separator", []string{"--allow", "x"}, ErrMissingSeparator},
		{"empty target", []string{"--allow", "x", "--"}, ErrEmptyTarget},
		{"ok", []string{"--allow", "x", "--", "curl", "https://x"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, target, err := splitTarget(c.args)
			if c.wantErr != nil {
				if err != c.wantErr {
					t.Fatalf("got err %v, want %v", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(target) == 0 {
				t.Fatal("expected non-empty target")
			}
		})
	}
}

func TestParseRunFlags(t *testing.T) {
	flags, target, err := ParseRunFlags([]string{
		"--allow", "example.com",
		"--allow", "1.2.3.4",
		"--policy", "p.yaml",
		"--log", "/tmp/out.jsonl",
		"--", "curl", "-v", "https://example.com",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(flags.Allow) != 2 || flags.Allow[0] != "example.com" || flags.Allow[1] != "1.2.3.4" {
		t.Fatalf("unexpected allow list: %v", flags.Allow)
	}
	if flags.Policy != "p.yaml" {
		t.Fatalf("unexpected policy path: %q", flags.Policy)
	}
	if flags.Log != "/tmp/out.jsonl" {
		t.Fatalf("unexpected log path: %q", flags.Log)
	}
	wantTarget := []string{"curl", "-v", "https://example.com"}
	if strings.Join(target, " ") != strings.Join(wantTarget, " ") {
		t.Fatalf("unexpected target: %v", target)
	}
}

func TestParseRunFlagsMissingSeparator(t *testing.T) {
	if _, _, err := ParseRunFlags([]string{"--allow", "x"}); err != ErrMissingSeparator {
		t.Fatalf("got %v, want ErrMissingSeparator", err)
	}
}

func TestParseRunFlagsEmptyTarget(t *testing.T) {
	if _, _, err := ParseRunFlags([]string{"--allow", "x", "--"}); err != ErrEmptyTarget {
		t.Fatalf("got %v, want ErrEmptyTarget", err)
	}
}

func TestParseObserveFlags(t *testing.T) {
	flags, target, err := ParseObserveFlags([]string{"--log", "/tmp/o.jsonl", "--", "some-cli"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if flags.Log != "/tmp/o.jsonl" {
		t.Fatalf("unexpected log path: %q", flags.Log)
	}
	if len(target) != 1 || target[0] != "some-cli" {
		t.Fatalf("unexpected target: %v", target)
	}
}

func TestBuildPolicy(t *testing.T) {
	pol, err := BuildPolicy([]string{"example.com", "10.0.0.0/8"}, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pol.Allow) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(pol.Allow))
	}
}

func TestBuildPolicyInvalidEntry(t *testing.T) {
	if _, err := BuildPolicy([]string{"not a domain!!"}, "", ""); err == nil {
		t.Fatal("expected error for invalid allow entry")
	}
}

func TestResolveExecArgv(t *testing.T) {
	path, argv, err := resolveExecArgv([]string{"sh", "-c", "true"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasSuffix(path, "/sh") {
		t.Fatalf("unexpected resolved path: %q", path)
	}
	if len(argv) != 3 || argv[0] != "sh" {
		t.Fatalf("unexpected argv: %v", argv)
	}
}

func TestResolveExecArgvNotFound(t *testing.T) {
	if _, _, err := resolveExecArgv([]string{"definitely-not-a-real-binary-xyz"}); err == nil {
		t.Fatal("expected lookup error")
	}
}

func TestValidateCmdValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("allow:\n  - example.com\n  - 10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, err := ValidateCmd(path)
	if code != 0 || err != nil {
		t.Fatalf("got (%d, %v), want (0, nil)", code, err)
	}
}

func TestValidateCmdInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("allow:\n  - \"a.*.com\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, err := ValidateCmd(path)
	if code == 0 || err == nil {
		t.Fatalf("got (%d, %v), want (non-zero, error)", code, err)
	}
}

func TestValidateCmdMissingFile(t *testing.T) {
	code, err := ValidateCmd("/no/such/file.yaml")
	if code == 0 || err == nil {
		t.Fatal("expected error for missing file")
	}
}

// fakePSClient is a mock implementing psClient for table-formatting tests.
type fakePSClient struct {
	resp api.PSResponse
	err  error
}

func (f *fakePSClient) PS() (api.PSResponse, error) { return f.resp, f.err }

func TestPSWithClientEmpty(t *testing.T) {
	var out, errOut bytes.Buffer
	code := PSWithClient(&fakePSClient{}, &out, &errOut)
	if code != 0 {
		t.Fatalf("got code %d, want 0", code)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected only the header row, got: %q", out.String())
	}
	if !strings.Contains(lines[0], "PID") || !strings.Contains(lines[0], "RUNID") {
		t.Fatalf("unexpected header: %q", lines[0])
	}
}

func TestPSWithClientRows(t *testing.T) {
	resp := api.PSResponse{Runs: []api.TrackedProc{
		{PID: 111, Binary: "curl", PolicySource: "flags", RunID: "r1", StartedAtUnix: 1000},
		{PID: 222, Binary: "some-cli", PolicySource: "policy.yaml", RunID: "r2", StartedAtUnix: 2000},
	}}
	var out, errOut bytes.Buffer
	code := PSWithClient(&fakePSClient{resp: resp}, &out, &errOut)
	if code != 0 {
		t.Fatalf("got code %d, want 0", code)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected header + 2 rows, got %d lines: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[1], "111") || !strings.Contains(lines[1], "curl") || !strings.Contains(lines[1], "r1") {
		t.Fatalf("unexpected row 1: %q", lines[1])
	}
	if !strings.Contains(lines[2], "222") || !strings.Contains(lines[2], "some-cli") || !strings.Contains(lines[2], "r2") {
		t.Fatalf("unexpected row 2: %q", lines[2])
	}
}

func TestPSWithClientError(t *testing.T) {
	var out, errOut bytes.Buffer
	code := PSWithClient(&fakePSClient{err: os.ErrPermission}, &out, &errOut)
	if code == 0 {
		t.Fatal("expected non-zero exit code on client error")
	}
	if errOut.Len() == 0 {
		t.Fatal("expected error message on stderr")
	}
}

func TestDistinctDestinations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.jsonl")
	content := strings.Join([]string{
		`{"timestamp":"t1","domain":"example.com","ips":["1.2.3.4"]}`, // DNS line, no action
		`{"timestamp":"t2","domain":"example.com","ip":"1.2.3.4","port":443,"action":"block"}`,
		`{"timestamp":"t3","domain":"example.com","ip":"1.2.3.4","port":443,"action":"block"}`,
		`{"timestamp":"t4","domain":"","ip":"5.6.7.8","port":80,"action":"block"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	dests, err := DistinctDestinations(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"example.com:443", "5.6.7.8:80"}
	if len(dests) != len(want) {
		t.Fatalf("got %v, want %v", dests, want)
	}
	for i := range want {
		if dests[i] != want[i] {
			t.Fatalf("got %v, want %v", dests, want)
		}
	}
}

func TestDistinctDestinationsMissingFile(t *testing.T) {
	if _, err := DistinctDestinations("/no/such/log.jsonl"); err == nil {
		t.Fatal("expected error for missing log file")
	}
}

// fakeSetupClient is a mock implementing setupClient for preflight/setup tests.
type fakeSetupClient struct {
	resp   api.SetupResponse
	err    error
	closed bool
}

func (f *fakeSetupClient) Setup(api.SetupRequest) (api.SetupResponse, error) { return f.resp, f.err }
func (f *fakeSetupClient) Close() error                                      { f.closed = true; return nil }

func TestPreflightAndSetupPingFails(t *testing.T) {
	origPing, origDial := pingFunc, dialFunc
	defer func() { pingFunc, dialFunc = origPing, origDial }()

	pingFunc = func(string) error { return os.ErrPermission }
	dialFunc = func(string) (setupClient, error) {
		t.Fatal("dial should not be called when ping fails")
		return nil, nil
	}

	var errOut bytes.Buffer
	_, _, ok := preflightAndSetup(&errOut, api.Policy{}, "curl", api.ModeEnforce, "")
	if ok {
		t.Fatal("expected ok=false when ping fails")
	}
	if errOut.Len() == 0 {
		t.Fatal("expected an actionable message on stderr")
	}
}

func TestPreflightAndSetupDaemonRejects(t *testing.T) {
	origPing, origDial := pingFunc, dialFunc
	defer func() { pingFunc, dialFunc = origPing, origDial }()

	fake := &fakeSetupClient{resp: api.SetupResponse{Err: "policy rejected"}}
	pingFunc = func(string) error { return nil }
	dialFunc = func(string) (setupClient, error) { return fake, nil }

	var errOut bytes.Buffer
	_, _, ok := preflightAndSetup(&errOut, api.Policy{}, "curl", api.ModeEnforce, "")
	if ok {
		t.Fatal("expected ok=false when daemon reports Err")
	}
	if !fake.closed {
		t.Fatal("expected client to be closed on setup failure")
	}
}

func TestPreflightAndSetupSuccess(t *testing.T) {
	origPing, origDial := pingFunc, dialFunc
	defer func() { pingFunc, dialFunc = origPing, origDial }()

	fake := &fakeSetupClient{resp: api.SetupResponse{RunID: "r1"}}
	pingFunc = func(string) error { return nil }
	dialFunc = func(string) (setupClient, error) { return fake, nil }

	var errOut bytes.Buffer
	client, resp, ok := preflightAndSetup(&errOut, api.Policy{}, "curl", api.ModeEnforce, "")
	if !ok {
		t.Fatalf("expected ok=true, stderr: %q", errOut.String())
	}
	if resp.RunID != "r1" || client == nil {
		t.Fatalf("unexpected result: resp=%v client=%v", resp, client)
	}
}

func TestRunCmdNeverExecsWhenPreflightFails(t *testing.T) {
	origPing, origExec := pingFunc, execFunc
	defer func() { pingFunc, execFunc = origPing, origExec }()

	pingFunc = func(string) error { return os.ErrPermission }
	execFunc = func(string, []string, []string) error {
		t.Fatal("exec must never be called when preflight fails")
		return nil
	}

	var errOut bytes.Buffer
	code := RunCmd([]string{"--allow", "example.com", "--", "curl", "https://example.com"}, &errOut)
	if code == 0 {
		t.Fatal("expected non-zero exit code")
	}
}

func TestSocketPathEnvOverride(t *testing.T) {
	t.Setenv("NETJAIL_SOCKET", "/tmp/custom.sock")
	if got := SocketPath(); got != "/tmp/custom.sock" {
		t.Fatalf("got %q, want /tmp/custom.sock", got)
	}
	t.Setenv("NETJAIL_SOCKET", "")
	if got := SocketPath(); got != DefaultSocketPath {
		t.Fatalf("got %q, want %q", got, DefaultSocketPath)
	}
}

func TestParseRunFlagsRejectsStrayArg(t *testing.T) {
	// `--allow a b -- cmd`: "b" is a stray token (each entry needs its own --allow).
	// Must error, not silently drop "b" (which would under-allow the policy).
	_, _, err := ParseRunFlags([]string{"--allow", "a.com", "b.com", "--", "curl"})
	if err == nil {
		t.Fatal("expected error on stray argument before --, got nil")
	}
	if !strings.Contains(err.Error(), "b.com") {
		t.Fatalf("error should name the stray arg, got: %v", err)
	}
}
