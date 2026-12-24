package util

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestCommandDiagnostic_3D: a failed command's standard error is trimmed and appended with err
// still reachable through errors.Is; blank stderr returns err itself; stderr at the cap is kept
// whole and one byte more is cut and marked.
func TestCommandDiagnostic_3D(t *testing.T) {
	base := errors.New("exit status 128")
	got := CommandDiagnostic(base, []byte("  error: a.txt: unsupported file type\n"))
	if !errors.Is(got, base) || got.Error() != "exit status 128: error: a.txt: unsupported file type" {
		t.Fatalf("CommandDiagnostic = %v, want git's reason appended to the wrapped error", got)
	}
	if got := CommandDiagnostic(base, []byte(" \n\t")); !errors.Is(got, base) || got.Error() != base.Error() {
		t.Fatalf("blank stderr changed the error to %v", got)
	}
	exact := strings.Repeat("e", maxCommandDiagnosticBytes)
	if got := CommandDiagnostic(base, []byte(exact)).Error(); got != base.Error()+": "+exact {
		t.Fatalf("stderr at the cap was not kept whole: %d bytes", len(got))
	}
	over := CommandDiagnostic(base, []byte("start"+exact+"the reason")).Error()
	if !strings.HasPrefix(over, base.Error()+": start") || !strings.HasSuffix(over, "the reason") || !strings.Contains(over, outputCut) ||
		len(over) != len(base.Error()+": ")+maxCommandDiagnosticBytes+len(outputCut) {
		t.Fatalf("stderr over the cap was not cut in the middle and marked: %d bytes", len(over))
	}
}

// TestTruncateOutput_3D: a text at the limit stays whole, a longer one keeps its first quarter and its end, and a limit of zero cuts nothing.
func TestTruncateOutput_3D(t *testing.T) {
	for _, c := range []struct {
		text, want string
		limit      int
	}{
		{"12345678", "12345678", 8},
		{"123456789", "12" + outputCut + "456789", 8},
		{"0123456789", outputCut + "9", 1},
		{"0123456789", "0123456789", 0},
		{"", "", 8},
		// A cut never splits a rune: the bytes of a split rune are left out, a whole one at the cut stays.
		{"a€" + strings.Repeat("x", 20), "a" + outputCut + "xxxxxx", 8},
		{strings.Repeat("x", 20) + "€abcde", "xx" + outputCut + "abcde", 8},
		{strings.Repeat("é", 20), "é" + outputCut + "ééé", 8},
		// Output that is no UTF-8 yields none that is not, once it is cut.
		{"\xff" + strings.Repeat("z", 20) + "\xc3", "z" + outputCut + "zzzzz", 8},
		{"\xff\xfe", "\xff\xfe", 8},
	} {
		if got := TruncateOutput(c.text, c.limit); got != c.want {
			t.Errorf("TruncateOutput(%q, %d) = %q, want %q", c.text, c.limit, got, c.want)
		}
	}
}

// TestFailureText_3D: a reader of markers gets the whole captured standard error of a failed command, through any
// wrapping, while the error text leaves its middle out; an error that carries none reads as its own text, nil as "".
func TestFailureText_3D(t *testing.T) {
	base := errors.New("exit status 1")
	long := strings.Repeat("e", maxCommandDiagnosticBytes) + " MARKER " + strings.Repeat("e", 4*maxCommandDiagnosticBytes)
	failed := fmt.Errorf("probe: %w", CommandDiagnostic(base, []byte(long)))
	if !errors.Is(failed, base) || strings.Contains(failed.Error(), "MARKER") {
		t.Fatalf("want a cut error text that keeps its cause, got %d bytes", len(failed.Error()))
	}
	if got := FailureText(failed); !strings.HasPrefix(got, "probe: exit status 1: e") || !strings.Contains(got, long) {
		t.Errorf("FailureText lost the standard error: %d bytes", len(got))
	}
	if got := FailureText(base); got != base.Error() {
		t.Errorf("FailureText(plain) = %q, want %q", got, base.Error())
	}
	if got := FailureText(nil); got != "" {
		t.Errorf("FailureText(nil) = %q, want empty", got)
	}
}
