//go:build integration

package peer

// Inputs: the standard output of the integration tests. Outputs: the same output, and after
// a failed run the names of the failed tests and their messages once more at its end. A
// failed test logs every line of its nodes, and a job log that is handed on keeps only its
// end, so that the names and messages would be lost. Calls: package testing and os.Pipe.
// A test that panics can end the process before the last lines are copied; the panic
// itself goes to standard error.

import (
	"bufio"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	// summaryLines and summaryLineBytes bound the summary, so that it fits in the end of a log.
	summaryLines     = 30
	summaryLineBytes = 200
)

// failureLine matches the line that names a failed test, and the first line of a message of
// a test. The dumps of node logs begin with "time=" and are left out by isFailureLine.
var failureLine = regexp.MustCompile(`^\s*--- FAIL: |^\s+\w+_test\.go:\d+: `)

// isFailureLine reports whether line belongs in the summary.
func isFailureLine(line string) bool {
	m := failureLine.FindString(line)
	return m != "" && !strings.HasPrefix(line[len(m):], "time=")
}

// printable drops control characters except the tab: the ends of lines, and the marks that
// package testing puts into its output for -v and -json.
func printable(r rune) rune {
	if r < ' ' && r != '\t' {
		return -1
	}
	return r
}

// copyKeepingFailures copies src to dst line by line, and returns the last lines that
// belong in the summary.
func copyKeepingFailures(dst io.Writer, src io.Reader) []string {
	var kept []string
	r := bufio.NewReader(src)
	for {
		line, err := r.ReadString('\n')
		_, _ = io.WriteString(dst, line)
		if text := strings.Map(printable, line); isFailureLine(text) {
			kept = append(kept, text[:min(len(text), summaryLineBytes)])
			if len(kept) > summaryLines {
				kept = kept[1:]
			}
		}
		if err != nil {
			return kept
		}
	}
}

// TestMain runs the tests, and repeats the failures at the end of the output.
func TestMain(m *testing.M) {
	stdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		os.Exit(m.Run())
	}
	os.Stdout = w
	kept := make(chan []string, 1)
	go func() { kept <- copyKeepingFailures(stdout, r) }()
	code := m.Run()
	os.Stdout = stdout
	_ = w.Close()
	lines := <-kept
	if code != 0 {
		_, _ = io.WriteString(stdout, "\n=== failed tests and their messages ===\n"+strings.Join(lines, "\n")+"\n")
	}
	os.Exit(code)
}

// TestCopyKeepingFailures checks that every byte is copied, and that the summary holds the
// names and messages of failures without the dumps of node logs, within its bounds.
func TestCopyKeepingFailures(t *testing.T) {
	in := "\x16--- FAIL: TestA (1.00s)\n" +
		"    --- FAIL: TestA/sub (1.00s)\r\n" +
		"        \x0fa_integration_test.go:10: ping within 1m0s: dial: timeout\x0e\n" +
		"        a_integration_test.go:20: time=2027-01-01T00:00:00Z level=DEBUG msg=tsnet\n" +
		"            time=2027-01-01T00:00:00Z level=DEBUG msg=tsnet\n" +
		"FAIL"
	var out strings.Builder
	got := copyKeepingFailures(&out, strings.NewReader(in))
	if out.String() != in {
		t.Fatalf("copied %q, want %q", out.String(), in)
	}
	want := []string{
		"--- FAIL: TestA (1.00s)",
		"    --- FAIL: TestA/sub (1.00s)",
		"        a_integration_test.go:10: ping within 1m0s: dial: timeout",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("summary %q, want %q", got, want)
	}

	long := "    a_test.go:1: " + strings.Repeat("x", 10000) + "\n"
	got = copyKeepingFailures(io.Discard, strings.NewReader(strings.Repeat(long, summaryLines+5)))
	if len(got) != summaryLines || len(got[0]) != summaryLineBytes {
		t.Fatalf("summary of %d lines of %d bytes, want %d of %d", len(got), len(got[0]), summaryLines, summaryLineBytes)
	}
}
