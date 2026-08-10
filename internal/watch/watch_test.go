package watch

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestTailDestsSinglePass verifies the live feed in one deterministic read: the context
// is already canceled, so tailDests does exactly one read() and returns. It exercises
// dedup, DNS-record skipping, and partial-line safety (the trailing newline-less record
// must be withheld until its line is complete).
func TestTailDestsSinglePass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.jsonl")

	content := "" +
		`{"timestamp":"t","domain":"a.com","ip":"1.1.1.1","port":443,"action":"block"}` + "\n" +
		`{"timestamp":"t","domain":"a.com","ip":"1.1.1.1","port":443,"action":"block"}` + "\n" + // duplicate
		`{"timestamp":"t","domain":"example.com","ips":["1.2.3.4"]}` + "\n" + // DNS record, no action
		`{"timestamp":"t","domain":"b.com","ip":"2.2.2.2","port":80,"action":"block"}` + "\n" +
		`{"timestamp":"t","domain":"c.com","ip":"3.3.3.3","port":443,"action":"block"}` // no trailing newline

	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // one read() happens, then the ctx.Done() branch returns

	var got []string
	tailDests(ctx, path, func(d Dest) { got = append(got, d.Key()) })

	// c.com is excluded: its line has no terminating newline, so it is a partial line.
	want := []string{"a.com:443", "b.com:80"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tailDests emitted %v, want %v", got, want)
	}
}

// TestTailDestsMissingFile confirms the tailer tolerates a log that does not exist yet
// (the daemon may not have created it at first poll) without panicking or emitting.
func TestTailDestsMissingFile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var got []string
	tailDests(ctx, filepath.Join(t.TempDir(), "absent.jsonl"), func(d Dest) { got = append(got, d.Key()) })

	if len(got) != 0 {
		t.Fatalf("expected no dests from a missing log, got %v", got)
	}
}
