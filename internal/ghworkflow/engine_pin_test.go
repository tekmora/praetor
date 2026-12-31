// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	pinnedRel = ".github/workflows/ci.yml"
	oldPin    = "1111111111111111111111111111111111111111"
	newPin    = "2222222222222222222222222222222222222222"
	// pinnedDocument pins the engine twice and one foreign action once, and runs one command.
	pinnedDocument = "on: push\nenv:\n  PRAETOR_REF: DECLARED\njobs:\n" +
		"  adopt:\n    uses: tekmora/praetor/.github/workflows/praetor-adopt.yml@CALLED\n" +
		"  test:\n    runs-on: ubuntu-24.04\n    steps:\n" +
		"      - uses: actions/checkout@FOREIGN\n" +
		"      - run: go test ./...\n"
)

// pinned is pinnedDocument with the declared commit, the engine ref and the foreign ref.
func pinned(declared, called, foreign string) string {
	return strings.NewReplacer("DECLARED", declared, "CALLED", called, "FOREIGN", foreign).Replace(pinnedDocument)
}

// pinnedAt is pinnedDocument with the engine at commit, released as release.
func pinnedAt(commit, release string) string {
	return pinned(commit, commit+" # "+release, oldPin+" # v4.2.0")
}

// Positive and boundary: what an engine update rewrites leaves the digest.
func TestWindowDigest_Positive_EnginePinMoveKeepsTheDigest(t *testing.T) {
	old, moved := pinnedAt(oldPin, "v1.2.3"), pinnedAt(newPin, "v1.10.0")
	composite := "jobs:\n  a:\n    steps:\n      - uses: 'cordanaLLM/Praetor/.github/actions/praetor-adopt@PIN' # RELEASE\n"
	shell := "jobs:\n  a:\n    steps:\n      - run: |\n          PRAETOR_COMMIT=\"PIN\"\n          PRAETOR_REF=PIN\n"
	// named writes the release as the step's name too, between the ref and the comment that
	// names it: the comment's text is blanked, the name is not.
	named := func(commit, release string) string {
		return "jobs:\n  a:\n    steps:\n      - { uses: tekmora/praetor/.github/actions/praetor-adopt@" + commit +
			", name: v1.0.0 } # " + release + "\n"
	}
	for name, pair := range map[string][2]string{
		"declaration and uses ref": {old, moved},
		"release text twice":       {named(oldPin, "v1.0.0"), named(newPin, "v1.2.0")},
		"short commit to full one": {pinned("1111111", oldPin+" # v1.2.3", oldPin), pinned(newPin, oldPin+" # v1.2.3", oldPin)},
		"two pins of one file":     {old, pinned(newPin, oldPin+" # v1.2.3", oldPin+" # v4.2.0")},
		"two declarations":         {shell, strings.ReplaceAll(shell, "PIN", newPin)},
		"quoted composite action": {
			strings.NewReplacer("PIN", oldPin, "RELEASE", "v1").Replace(composite),
			strings.NewReplacer("PIN", newPin, "RELEASE", "v2.0.0").Replace(composite),
		},
		"CRLF checkout": {old, strings.ReplaceAll(moved, "\n", "\r\n")},
	} {
		before := strings.ReplaceAll(pair[0], "PIN", oldPin)
		if WindowDigest(pinnedRel, []byte(before)) != WindowDigest(pinnedRel, []byte(pair[1])) {
			t.Errorf("%s: the digest changed:\n%s\n%s", name, before, pair[1])
		}
	}
}

// Negative: the same pin move with one further change, on the pin's own line included, and a
// value that is no commit with its version, change the digest.
func TestWindowDigest_Negative_AnyOtherChangeVoids(t *testing.T) {
	old, moved := pinnedAt(oldPin, "v1.2.3"), pinnedAt(newPin, "v1.3.0")
	called, foreign := newPin+" # v1.3.0", oldPin+" # v4.2.0"
	// flow writes the engine ref and a foreign one on one line of a flow list, the comment after both.
	flow := func(engine, other, version string) string {
		return "jobs:\n  a:\n    steps: [ {\n      uses: tekmora/praetor/.github/actions/praetor-adopt@" + engine +
			" }, { uses: foreign/x@" + other + " } # " + version + "\n      ]\n"
	}
	for name, changed := range map[string]string{
		"flow line, foreign commit":  flow(oldPin, newPin, "v1.0.0"),
		"flow line, foreign version": flow(oldPin, oldPin, "v2.0.0"),
		"flow line, own commit":      flow(newPin, oldPin, "v1.0.0"),
	} {
		if WindowDigest(pinnedRel, []byte(flow(oldPin, oldPin, "v1.0.0"))) == WindowDigest(pinnedRel, []byte(changed)) {
			t.Errorf("%s: the digest held:\n%s", name, changed)
		}
	}
	for name, changed := range map[string]string{
		"one more character":          strings.Replace(moved, "./...", "./.../", 1),
		"comment on the pin line":     strings.Replace(moved, "PRAETOR_REF: "+newPin, "PRAETOR_REF: "+newPin+" # x", 1),
		"quotes on the pin line":      pinned(`"`+newPin+`"`, called, foreign),
		"key of the uses line":        strings.Replace(moved, "    uses: tekmora", "    uses:  tekmora", 1),
		"foreign action commit":       pinned(newPin, called, newPin+" # v4.2.0"),
		"foreign action version":      pinned(newPin, called, oldPin+" # v4.3.0"),
		"declared release tag":        pinned("v1.3.0", called, foreign),
		"declared branch":             pinned("main", called, foreign),
		"declared value emptied":      pinned("", called, foreign),
		"declared 41 digits":          pinned(newPin+"2", called, foreign),
		"declared 6 digits":           pinned("222222", called, foreign),
		"engine ref at a tag":         pinned(newPin, "v1.3.0", foreign),
		"engine ref without version":  pinned(newPin, newPin, foreign),
		"engine ref with other note":  pinned(newPin, newPin+" # latest", foreign),
		"engine ref to another path":  strings.Replace(moved, "/.github/workflows/praetor-adopt.yml", "/other", 1),
		"engine ref of a fork":        strings.Replace(moved, "tekmora/praetor", "someone/praetor", 1),
		"engine ref at a short value": pinned(newPin, "2222222 # v1.3.0", foreign),
	} {
		if WindowDigest(pinnedRel, []byte(old)) == WindowDigest(pinnedRel, []byte(changed)) {
			t.Errorf("%s: the digest held:\n%s", name, changed)
		}
	}
}

// Boundary: only the launcher's reading of a pin counts, only in a workflow, and uses: refs only
// in a document that reads as YAML.
func TestWindowDigest_Boundary_OnlyPinsTheEngineMoves(t *testing.T) {
	short := func(value string) string { return "env:\n  PRAETOR_COMMIT: " + value + "\n" }
	other := func(value string) string { return "env:\n  OTHER_REF: " + value + "\n" }
	text := func(value string) string {
		return "jobs:\n  a:\n    steps:\n      - run: |\n          uses: tekmora/praetor/.github/workflows/x.yml@" + value + " # v1\n"
	}
	broken := func(value string) string { return pinnedAt(value, "v1") + "jobs: [\n" }
	ref := func(commit, comment string) string { return pinned(oldPin, commit+comment, oldPin) }
	// A commit written with an escape (no run of its 40 letters stands in the file), and a version
	// comment above the line of its commit, have no bytes to blank, so nothing of such a ref is.
	escaped := func(slug string) string {
		return "jobs:\n  a:\n    steps:\n      - uses: \"" + slug + `/.github/actions/praetor-adopt@\x61` + strings.Repeat("a", 39) + "\" # v1\n"
	}
	folded := func(key string) string {
		return "jobs:\n  a:\n    uses: >- # v1.0.0\n      tekmora/praetor/.github/workflows/x.yml@" + oldPin + "\n" + key + ": 1\n"
	}
	for name, pair := range map[string][2]string{
		"escaped commit":           {escaped("tekmora/praetor"), escaped("Tekmora/Praetor")},
		"version above its ref":    {folded("x1"), folded("x2")},
		"short PRAETOR_COMMIT":     {short("1111111"), short("2222222")},
		"ref without a version":    {ref(oldPin, ""), ref(newPin, "")},
		"ref with another note":    {ref(oldPin, " # latest"), ref(newPin, " # latest")},
		"another variable":         {other(oldPin), other(newPin)},
		"uses text in a run block": {text(oldPin), text(newPin)},
		"unreadable document":      {broken(oldPin), broken(newPin)},
	} {
		if WindowDigest(pinnedRel, []byte(pair[0])) == WindowDigest(pinnedRel, []byte(pair[1])) {
			t.Errorf("%s: the digest held", name)
		}
	}
	makefile := func(value string) string { return "PRAETOR_REF=" + value + "\ntest:\n\tgo test ./...\n" }
	want, _ := util.CheckoutTextDigest([]byte(makefile(oldPin)))
	if got := WindowDigest("Makefile", []byte(makefile(oldPin))); got != want {
		t.Errorf("Makefile digest = %s; want the digest of its text %s", got, want)
	}
	if WindowDigest("Makefile", []byte(makefile(newPin))) == want {
		t.Error("a pin outside the workflows was blanked")
	}
}

// Two refs of the engine on one LF line (a bare CR or U+2028 breaks the line for YAML alone, or one
// mapping repeats its uses key) can find one version text: no panic, and the line behind the pins
// stays in the digest.
func TestWindowDigest_Boundary_OneVersionTextFoundTwice(t *testing.T) {
	const step = "tekmora/praetor/.github/actions/praetor-adopt@" + oldPin
	ref := func(release string) string { return "uses: " + step + " # " + release }
	steps := "jobs:\n  a:\n    steps:\n      - "
	for name, document := range map[string]string{
		"bare CR":                steps + ref("v1.0.0") + "\r      - " + ref("v1.0.0") + "\n",
		"bare CR, with and no v": steps + ref("1.0.0") + "\r      - " + ref("v1.0.0") + "\n",
		"U+2028":                 steps + ref("v1.0.0") + "\u2028      - " + ref("v1.0.0") + "\n",
		"repeated uses key":      steps + "{ uses: " + step + ", uses: " + step + " } # v1.0.0\n",
	} {
		if WindowDigest(pinnedRel, []byte(document+"x: 1\n")) == WindowDigest(pinnedRel, []byte(document+"y: 1\n")) {
			t.Errorf("%s: the line behind the pins left the digest", name)
		}
	}
}
