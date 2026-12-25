// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package rules_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/tools/secrets"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

var testToday = time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC)

func TestCategoryDays_3D(t *testing.T) {
	cases := []struct {
		cat  string
		want int
		ok   bool
	}{
		{"A", 90, true},
		{"B", 3, true},
		{"C", 10, true},
		{"D", 120, true},
		{"E", 0, false},
		{"", 0, false},
	}
	for _, tc := range cases {
		days, ok := rules.CategoryDays(tc.cat)
		if ok != tc.ok || days != tc.want {
			t.Errorf("CategoryDays(%q) = (%d, %v), want (%d, %v)", tc.cat, days, ok, tc.want, tc.ok)
		}
	}
}

// TestResolveCategory_3D proves the one category parser praetorctl audit, the adoption renderer and the emitted gate
// share: the field wins, a "category X" reason prefix names X in any case with trailing punctuation, anything else
// names no category (order engine-secrets-category-prefix-shared-20261130).
func TestResolveCategory_3D(t *testing.T) {
	cases := []struct{ name, category, reason, want string }{
		{"field wins over the prefix", "D", "category C: fixture waiver", "D"},
		{"field kept even when invalid (the expiry check refuses it)", "E", "category C: fixture waiver", "E"},
		{"prefix with a colon", "", "category C: fixture waiver", "C"},
		{"prefix in any case with a comma", "", "Category b, short waiver", "B"},
		{"prefix after spaces with a period", "", "  CATEGORY a. stated interval", "A"},
		{"unknown prefixed category", "", "category E: fixture waiver", ""},
		{"prefix word alone", "", "category", ""},
		{"prefix glued to its letter", "", "categoryC fixture waiver", ""},
		{"prefix not first", "", "waiver category C", ""},
		{"empty reason", "", "", ""},
	}
	for _, tc := range cases {
		if got := rules.ResolveCategory(tc.category, tc.reason); got != tc.want {
			t.Errorf("%s: ResolveCategory(%q, %q) = %q, want %q", tc.name, tc.category, tc.reason, got, tc.want)
		}
	}
}

func TestExpiryProblem_3D(t *testing.T) {
	// Positive: within 90 days
	valid := testToday.AddDate(0, 0, 30).Format(rules.DateLayout)
	if prob := rules.ExpiryProblem(valid, testToday); prob != "" {
		t.Errorf("expected valid expiry %q, got: %s", valid, prob)
	}

	// Boundary: exactly 90 days
	boundary := testToday.AddDate(0, 0, 90).Format(rules.DateLayout)
	if prob := rules.ExpiryProblem(boundary, testToday); prob != "" {
		t.Errorf("expected boundary 90 days %q, got: %s", boundary, prob)
	}

	// Negative: 91 days
	pastBoundary := testToday.AddDate(0, 0, 91).Format(rules.DateLayout)
	if prob := rules.ExpiryProblem(pastBoundary, testToday); prob == "" {
		t.Errorf("expected error on 91 days, got empty")
	}

	// Negative: invalid date string
	if prob := rules.ExpiryProblem("not-a-date", testToday); prob == "" {
		t.Errorf("expected error on bad date string, got empty")
	}
}

func TestCategoryExpiryProblem_3D(t *testing.T) {
	// Category B: entered 2026-10-18 + 3 days = 2026-10-21
	entered := "2026-10-18"
	expB := "2026-10-21"
	if prob := rules.CategoryExpiryProblem("B", entered, expB, testToday); prob != "" {
		t.Errorf("expected valid B expiry, got: %s", prob)
	}

	// Category B mismatch
	if prob := rules.CategoryExpiryProblem("B", entered, "2026-10-22", testToday); prob == "" {
		t.Errorf("expected mismatch error on B, got empty")
	}

	// Unknown category
	if prob := rules.CategoryExpiryProblem("Z", entered, expB, testToday); prob == "" {
		t.Errorf("expected error on category Z, got empty")
	}

	// Uncategorized with entered retains the 90-day interval
	if prob := rules.CategoryExpiryProblem("", entered, expB, testToday); prob != "" {
		t.Errorf("expected uncategorized expiry anchored to entered, got: %s", prob)
	}
}

func TestValidateHISS12Target_3D(t *testing.T) {
	// Positive
	if prob := rules.ValidateHISS12Target("pkg/secrets.go", "generic-api-key", "fp123", ""); prob != "" {
		t.Errorf("expected valid target, got: %s", prob)
	}

	// Negative: glob given
	if prob := rules.ValidateHISS12Target("pkg/secrets.go", "generic-api-key", "", "*.py"); prob == "" {
		t.Errorf("expected error on glob, got empty")
	}

	// Negative: missing path
	if prob := rules.ValidateHISS12Target("", "generic-api-key", "", ""); prob == "" {
		t.Errorf("expected error on missing path, got empty")
	}

	// Negative: glob in path
	if prob := rules.ValidateHISS12Target("pkg/*.go", "generic-api-key", "", ""); prob == "" {
		t.Errorf("expected error on glob in path, got empty")
	}

	// Negative: missing rule id
	if prob := rules.ValidateHISS12Target("pkg/secrets.go", "", "", ""); prob == "" {
		t.Errorf("expected error on missing rule id, got empty")
	}

	// Negative: whitespace in rule id
	if prob := rules.ValidateHISS12Target("pkg/secrets.go", "rule with spaces", "", ""); prob == "" {
		t.Errorf("expected error on whitespace in rule id, got empty")
	}

	// Boundary: 512 byte fingerprint
	boundaryFp := strings.Repeat("a", 512)
	if prob := rules.ValidateHISS12Target("pkg/secrets.go", "generic-api-key", boundaryFp, ""); prob != "" {
		t.Errorf("expected 512-byte fingerprint to pass, got: %s", prob)
	}
	if prob := rules.ValidateHISS12Target("pkg/secrets.go", "generic-api-key", boundaryFp+"a", ""); prob == "" {
		t.Errorf("expected 513-byte fingerprint to fail, got empty")
	}
}

func TestJudge_3D(t *testing.T) {
	finding := rules.Finding{
		File:        "creds.py",
		RuleID:      "generic-api-key",
		Fingerprint: "fp123",
		Commit:      "c1",
	}

	t.Run("positive unexpired entry excuses finding", func(t *testing.T) {
		entry := rules.Entry{
			Path:    "creds.py",
			RuleID:  "generic-api-key",
			Expires: "2026-11-01",
		}
		res := rules.Judge([]rules.Finding{finding}, []rules.Entry{entry}, "", testToday)
		if res.Failed() {
			t.Errorf("expected pass, got failed")
		}
		if len(res.Allowed) != 1 || len(res.Blocking) != 0 || len(res.Stale) != 0 || len(res.Expired) != 0 {
			t.Errorf("unexpected counts: %+v", res)
		}
	})

	t.Run("negative expired entry excuses nothing", func(t *testing.T) {
		entry := rules.Entry{
			Path:    "creds.py",
			RuleID:  "generic-api-key",
			Expires: "2026-10-01",
		}
		res := rules.Judge([]rules.Finding{finding}, []rules.Entry{entry}, "", testToday)
		if !res.Failed() {
			t.Errorf("expected failed, got pass")
		}
		if len(res.Blocking) != 1 || len(res.Expired) != 1 {
			t.Errorf("unexpected counts: %+v", res)
		}
	})

	t.Run("negative stale entry fails", func(t *testing.T) {
		entry := rules.Entry{
			Path:    "other.py",
			RuleID:  "generic-api-key",
			Expires: "2026-11-01",
		}
		res := rules.Judge([]rules.Finding{finding}, []rules.Entry{entry}, "", testToday)
		if !res.Failed() {
			t.Errorf("expected failed on stale, got pass")
		}
		if len(res.Stale) != 1 {
			t.Errorf("expected 1 stale entry, got %d", len(res.Stale))
		}
	})
}

// scanWithTrace lets the scanner fixture control the trace while returning a valid canary.
func scanWithTrace(t *testing.T, prepare func(string)) error {
	t.Helper()
	git := func(_, _ string, args ...string) (string, error) {
		if slices.Equal(args, []string{"rev-parse", "--is-shallow-repository"}) {
			return "false", nil
		}
		return "fixture", nil
	}
	_, err := rules.ScanHistory(t.TempDir(), git, func(_ string, env []string) ([]rules.Finding, error) {
		for _, setting := range env {
			if trace, ok := strings.CutPrefix(setting, "GIT_TRACE2_EVENT="); ok {
				prepare(trace)
				return []rules.Finding{{
					Commit: "fixture", File: rules.CanaryFile, RuleID: "generic-api-key", StartLine: 1,
				}}, nil
			}
		}
		return nil, errors.New("scanner received no trace destination")
	})
	return err
}

const successfulLog = `{"event":"cmd_name","name":"log","sid":"test"}
{"event":"exit","code":0,"sid":"test"}
`

// writeTrace puts the fixture at the exact destination supplied to Git.
func writeTrace(t *testing.T, trace, data string) {
	t.Helper()
	if err := os.WriteFile(trace, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestScanHistoryTrace checks completion and both bounds with a successful exit before the padding.
func TestScanHistoryTrace(t *testing.T) {
	const oversized = "incomplete git log: missing successful exit or oversized trace"
	kibLine := "{}" + strings.Repeat(" ", 1021) + "\n"
	for _, tc := range []struct{ name, data, want string }{
		{"present", successfulLog, ""},
		{"missing", "", "missing git log completion trace"},
		{"line limit", successfulLog + strings.Repeat("{}\n", 99998), ""},
		{"too many lines", successfulLog + strings.Repeat("{}\n", 99999), oversized},
		{"too many bytes", successfulLog + strings.Repeat(kibLine, 16<<10), oversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := scanWithTrace(t, func(trace string) {
				if tc.data != "" {
					writeTrace(t, trace, tc.data)
				}
			})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("ScanHistory error = %v, want %q", err, tc.want)
			}
		})
	}
}

// replaceTraceWithLink uses a relative link inside the directory so Root.Open alone would follow it.
func replaceTraceWithLink(t *testing.T, trace string, outside bool) {
	t.Helper()
	writeTrace(t, trace, successfulLog)
	target := filepath.Join(filepath.Dir(trace), "valid-log")
	if outside {
		target = filepath.Join(t.TempDir(), "valid-log")
	}
	if err := os.Rename(trace, target); err != nil {
		t.Fatal(err)
	}
	if !outside {
		target = filepath.Base(target)
	}
	if err := os.Symlink(target, trace); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

// TestScanHistoryTraceSymlink rejects a redirected trace even when the target proves a successful exit.
func TestScanHistoryTraceSymlink(t *testing.T) {
	for _, name := range []string{"outside", "inside"} {
		t.Run(name, func(t *testing.T) {
			err := scanWithTrace(t, func(trace string) {
				replaceTraceWithLink(t, trace, name == "outside")
			})
			if err == nil || !strings.HasPrefix(err.Error(), "missing git log completion trace") {
				t.Fatalf("ScanHistory accepted linked trace or returned wrong error: %v", err)
			}
		})
	}
}

// TestParseScanReport distinguishes a findings exit from a failed or interrupted scan.
func TestParseScanReport(t *testing.T) {
	finding := []byte(`[{"Fingerprint":"found"}]`)
	for _, tc := range []struct {
		status    error
		log       string
		wantError bool
	}{
		{nil, "INF scan completed", false},
		{secrets.ScannerExit(1), "WRN leaks found", false},
		{secrets.ScannerExit(2), "", true},
		{errors.Join(secrets.ScannerExit(1), context.DeadlineExceeded), "", true},
		{nil, "ERR [git] fatal: bad object", true},
		{secrets.ScannerExit(1), "ERR stderr is not empty", true},
	} {
		got, err := rules.ParseScanReport(finding, tc.status, tc.log)
		if (err != nil) != tc.wantError || (!tc.wantError && len(got) != 1) {
			t.Errorf("exit %v log %q: %v, %v", tc.status, tc.log, got, err)
		}
	}
	if _, err := rules.ParseScanReport([]byte("[]"), secrets.ScannerExit(1), ""); err == nil {
		t.Error("empty report excused a failure")
	}
}
