// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package readmegovernance

import (
	"errors"
	"strings"
	"testing"
)

// renderBaseline renders the block of a README with a recorded baseline, with or without the
// range ignore.
func renderBaseline(t *testing.T, rangeIgnore bool) (string, State) {
	t.Helper()
	state := State{BaselineKnown: true, RangeIgnore: rangeIgnore}
	rendered, _, err := Reconcile("# Demo\n", state)
	if err != nil {
		t.Fatal(err)
	}
	return rendered, state
}

// Positive (#371): with RangeIgnore the range ignore sits directly inside the markers, and the
// block reads back with the flag and converges. Negative: an empty line a formatter puts inside
// a marker is stale.
func TestRangeIgnoreBlock(t *testing.T) {
	rendered, state := renderBaseline(t, true)
	for _, want := range []string{Start + "\n<!-- prettier-ignore-start -->\n", "\n<!-- prettier-ignore-end -->\n" + End + "\n"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered block lacks %q:\n%s", want, rendered)
		}
	}
	got, managed, err := RecordedState(rendered, "acme", "widgets")
	if err != nil || !managed || got != state || !RangeIgnored(rendered) {
		t.Fatalf("read back %+v, managed=%v, err=%v", got, managed, err)
	}
	if again, changed, err := Reconcile(rendered, state); err != nil || changed || again != rendered {
		t.Fatalf("second reconcile changed the block: %v, %v\n%s", changed, err, again)
	}
	spaced := strings.Replace(rendered, Start+"\n", Start+"\n\n", 1)
	if err := Verify(spaced, state); !errors.Is(err, ErrStale) {
		t.Fatalf("a rewritten block verified: %v", err)
	}
}

// Boundary: without the flag the block is the earlier rendering, which still verifies and which
// reconcile upgrades; content without a block reports no range ignore.
func TestRangeIgnoreEarlierBlock(t *testing.T) {
	rendered, state := renderBaseline(t, true)
	earlier, plain := renderBaseline(t, false)
	if RangeIgnored(earlier) || RangeIgnored("# Demo\n") || Verify(earlier, plain) != nil {
		t.Fatalf("the earlier rendering is not accepted as it is:\n%s", earlier)
	}
	upgraded, changed, err := Reconcile(earlier, state)
	if err != nil || !changed || upgraded != rendered {
		t.Fatalf("reconcile did not add the range ignore: %v, %v\n%s", changed, err, upgraded)
	}
}
