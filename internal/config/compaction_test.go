package config

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestCompactionSettingsDefaults: a document without the section keeps the zero value, so its
// digest does not move, and Effective answers the built-in values (boundary).
func TestCompactionSettingsDefaults(t *testing.T) {
	plain, err := loadOperatorDocs(t, "hooks:\n  scope: all\n", "")
	if err != nil {
		t.Fatal(err)
	}
	empty := plain.OperatorSettings().Hooks.Compaction
	if !reflect.DeepEqual(empty, CompactionSettings{}) {
		t.Fatalf("unset section %+v", empty)
	}
	want := CompactionSettings{SummaryMaxChars: 16000, StartFillPercent: 60, Consecutive: 3, RestoreMaxRows: 10}
	if got := empty.Effective(); !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults %+v, want %+v", got, want)
	}
}

// TestCompactionSettingsConfigured: every key of a configured section is read (positive), and
// a relative instructions file resolves against the file that set it.
func TestCompactionSettingsConfigured(t *testing.T) {
	set, err := loadOperatorDocs(t, "hooks:\n  compaction:\n    instructions_file: rules.txt\n    summary_max_chars: 12000\n"+
		"    start_fill_percent: 50\n    consecutive: 2\n    window_tokens: 200000\n    restore_max_rows: 25\n"+
		"    escalate_command: [notify, --line, '{line}']\n", "")
	if err != nil {
		t.Fatal(err)
	}
	want := CompactionSettings{InstructionsFile: "rules.txt", SummaryMaxChars: 12000, StartFillPercent: 50, Consecutive: 2,
		WindowTokens: 200000, RestoreMaxRows: 25, EscalateCommand: []string{"notify", "--line", "{line}"}}
	if got := set.OperatorSettings().Hooks.Compaction.Effective(); !reflect.DeepEqual(got, want) {
		t.Fatalf("configured %+v, want %+v", got, want)
	}
	resolved, err := set.ResolveOperatorPath("hooks.compaction.instructions_file", "rules.txt")
	if err != nil || !filepath.IsAbs(resolved) || filepath.Base(resolved) != "rules.txt" {
		t.Fatalf("instructions_file resolved to %q, %v", resolved, err)
	}
}

// TestCompactionSettingsRefusals: values outside their range, a command that is no command, a
// list without the placeholder and host data outside the workstation layer are refused.
func TestCompactionSettingsRefusals(t *testing.T) {
	absPath := filepath.Join(t.TempDir(), "x")
	quoted := "'" + strings.ReplaceAll(absPath, "'", "''") + "'"
	for body, want := range map[string]string{
		"summary_max_chars: 0":                                 "summary_max_chars",
		"start_fill_percent: 101":                              "start_fill_percent",
		"consecutive: 0":                                       "consecutive",
		"window_tokens: -1":                                    "window_tokens",
		"restore_max_rows: 26":                                 "restore_max_rows",
		"instructions_file: a/../b":                            "instructions_file",
		"escalate_command: ['sh -c x', '{line}']":              "bare name",
		"escalate_command: [notify.CmD, '{line}']":             "batch",
		"escalate_command: [notify.bat, '{line}']":             "batch",
		"escalate_command: [notify]":                           "{line}",
		"escalate_command: ['{line}']":                         "bare name",
		"escalate_command: [notify, '$HOME', '{line}']":        "literals",
		"escalate_command: [notify, " + quoted + ", '{line}']": "workstation layer",
		"surprise: 1":                                          "unknown setting",
	} {
		_, err := loadOperatorDocs(t, "hooks:\n  compaction:\n    "+body+"\n", "")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", body, err, want)
		}
	}
	// Boundary: the same absolute path is accepted in the workstation layer, and the range
	// ends are inside.
	policy, err := loadOperatorDocs(t, "", "hooks:\n  compaction:\n    start_fill_percent: 100\n    restore_max_rows: 1\n"+
		"    escalate_command: [notify, "+quoted+", '{line}']\n")
	if err != nil {
		t.Fatal(err)
	}
	got := policy.OperatorSettings().Hooks.Compaction
	if got.StartFillPercent != 100 || got.RestoreMaxRows != 1 || len(got.EscalateCommand) != 3 || got.EscalateCommand[1] != absPath {
		t.Fatalf("%+v", got)
	}
}
