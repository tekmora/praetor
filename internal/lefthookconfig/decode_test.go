// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Negative (third review of 2399): one value lefthook refuses fails every hook, so it is named wherever it stands. A section is a hook when
// any of the files gives it jobs, a key that only starts with one of the three words included, and a key that is no text hides no job.
func TestMisread_Negative_NamesTheHookLefthookRefuses(t *testing.T) {
	const jobs = "custom: {commands: {t: {run: make t}}}\n"
	for name, c := range map[string]struct {
		files map[string]string
		place string
	}{
		"job here, value in the local file":   {map[string]string{"lefthook.yml": jobs, "lefthook-local.yml": "custom: {parallel: bad}\n"}, "custom"},
		"value here, job in the local file":   {map[string]string{"lefthook.yml": "custom: {follow: sure}\n", "lefthook-local.yml": jobs}, "custom"},
		"job here, value in an extended file": {map[string]string{"lefthook.yml": jobs + "extends: [more.yml]\n", "more.yml": "custom: {exclude_tags: {a: b}}\n"}, "custom"},
		"jobs without an entry":               {map[string]string{"lefthook.yml": "custom:\n  jobs:\n  parallel: bad\n"}, "custom"},
		"commands without an entry":           {map[string]string{"lefthook.yml": "custom:\n  commands:\n  parallel: bad\n"}, "custom"},
		"a key that starts like jobs":         {map[string]string{"lefthook.yml": "custom: {jobs_off: [a], parallel: bad}\n"}, "custom"},
		"a number as a key of the job":        {map[string]string{"lefthook.yml": "pre-push: {jobs: [{run: a}, {run: b, timeout: bad, 1: x}]}\n"}, "pre-push"},
		"a number as a key of the hook":       {map[string]string{"lefthook.yml": "pre-push: {parallel: bad, 1: x}\n"}, "pre-push"},
		"both spellings of a key":             {map[string]string{"lefthook.yml": "pre-push: {Parallel: bad, parallel: true}\n"}, "pre-push"},
		"both spellings, one with a tag":      {map[string]string{"lefthook.yml": "pre-push: {Exclude: [a], exclude: {a: b}}\n"}, "pre-push"},
		"a date in a list in a list":          {map[string]string{"lefthook.yml": "pre-push: {jobs: [{run: a, env: [[{2024-01-02: x}]]}]}\n"}, "pre-push"},
		"jobs under a key with a dot":         {map[string]string{"lefthook.yml": "custom.jobs: x\ncustom: {parallel: bad}\n"}, "custom"},
		"a key the decoder panics on":         {map[string]string{"lefthook.yml": "custom: {commands: {t: {run: a, env: [[{.nan: x}]]}}}\n"}, "custom/commands/t"},
		"a number in a group":                 {map[string]string{"lefthook.yml": "pre-push: {jobs: [{group: {jobs: [{run: b, timeout: bad, 1: x}]}}]}\n"}, "pre-push"},
		"another spelling alone":              {map[string]string{"lefthook.yml": "pre-push: {PARALLEL: bad}\n"}, "pre-push"},
		"a job of its own":                    {map[string]string{"lefthook.yml": "custom: {commands: {t: {run: make t, timeout: long}}}\n"}, "custom/commands/t"},
	} {
		t.Run(name, func(t *testing.T) {
			read, _ := load(t, c.files)
			want := "lefthook may not read a value of " + c.place + ", and then fails every hook"
			if got := read.Misread(); !slices.Equal(got, []string{want}) {
				t.Fatalf("Misread = %q, want %q", got, want)
			}
		})
	}
}

// Positive: a section without jobs in any file is no hook for lefthook, and it decodes none of it. Boundary: text that lefthook converts, and
// jobs that a number as a key stands beside, load.
func TestMisread_Boundary_LeavesWhatLefthookLoads(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no hook in any file": {"lefthook.yml": "custom: {parallel: bad}\n", "lefthook-local.yml": "custom: {follow: sure}\n"},
		"a longer name":       {"lefthook.yml": "custom: {parallel: bad}\ncustom-two: {jobs: [{run: a}]}\n"},
		"converted text":      {"lefthook.yml": "pre-push: {parallel: \"true\", jobs: [{run: a, timeout: 5s, 1: x}]}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			read, _ := load(t, files)
			if got := read.Misread(); len(got) > 0 {
				t.Fatalf("Misread = %q, want nothing", got)
			}
		})
	}
}

// Boundary: a file that holds two keys with one text is not read, since lefthook keeps either of the two.
func TestLoad_Boundary_TwoKeysWithOneText(t *testing.T) {
	read, _ := load(t, map[string]string{"lefthook.yml": "pre-push: {jobs: [{run: a, 1: x, 1.0: y}]}\n"})
	if !strings.Contains(strings.Join(read.Hidden, "\n"), "twice") {
		t.Fatalf("hidden %q names no key that stands there twice", read.Hidden)
	}
}

// Negative: a setting the decoder panics on is named as one that lefthook may not read, and the audit goes on.
func TestMisread_Negative_SettingTheDecoderPanicsOn(t *testing.T) {
	read, _ := load(t, map[string]string{"lefthook.yml": "templates: [[{.nan: x}]]\n", "lefthook-local.yml": "templates: {a: b}\n"})
	want := []string{"lefthook may not read a setting of lefthook.yml, and then fails every hook"}
	if got := read.Misread(); !slices.Equal(got, want) {
		t.Fatalf("Misread = %q, want %q", got, want)
	}
}

// Positive: a mapping in a list and in a mapping gets text for its keys, at any depth. Negative: one in a list directly in a list stays as it
// is. Boundary: as many lists and mappings as the limit are read, and one more is an error.
func TestStringKeys_Boundary_DepthAndLimit(t *testing.T) {
	deep, direct := map[string]any{"group": map[any]any{1: "x"}}, map[any]any{2: "y"}
	doc := map[string]any{"a": []any{deep, []any{direct}}}
	if err := stringKeys(doc, 4); err != nil {
		t.Fatal(err)
	}
	if got := asMap(deep["group"]); got == nil || got["1"] != "x" {
		t.Errorf("group = %v, want text for its key", deep["group"])
	}
	if direct[2] != "y" {
		t.Errorf("the mapping of a list in a list became %v", direct)
	}
	if err := stringKeys(doc, 3); err == nil {
		t.Error("one list or mapping over the limit is read")
	}
}

// Boundary: the embedded schema is the one of the pinned release, byte for byte, and it compiles.
func TestHookSchema_Boundary_IsThePinnedOne(t *testing.T) {
	if _, err := hookSchema(); err != nil {
		t.Fatal(err)
	}
	_, dir := pinnedLefthook(t)
	want, err := os.ReadFile(filepath.Join(dir, "schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(upstreamSchema, want) {
		t.Fatal("upstream/lefthook.schema.json is not schema.json of the pinned release: copy it")
	}
}
