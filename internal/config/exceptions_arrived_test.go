// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/rulearrival"
)

var arrivalDay = time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

// arrivedEntry is the entry adoption writes on arrivalDay under the seeded row.
func arrivedEntry() Exception {
	return Exception{Rule: ExceptionRuleTestTimeout, Path: ".github/workflows/ci.yml", Reason: "arrived with the pin",
		Category: "C", Entered: "2026-12-26", Expires: "2027-01-05", Arrived: "test-timeout-verifiable",
		SHA256: strings.Repeat("0123456789abcdef", 4)}
}

// Positive and boundary: the row's window, its last day, and a shorter category are accepted.
func TestExceptionArrived_Positive_WindowOfTheRow(t *testing.T) {
	shorter := arrivedEntry()
	shorter.Category, shorter.Expires = "B", "2026-12-29"
	for name, entry := range map[string]Exception{"row window": arrivedEntry(), "shorter category": shorter} {
		if err := ValidateExceptions([]Exception{entry}, arrivalDay); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Negative: an unknown row, another rule, a longer category and every day that does not bound the
// window are each refused, naming the arrival.
func TestExceptionArrived_Negative_UnboundedEntries(t *testing.T) {
	const name = `arrived "test-timeout-verifiable"`
	cases := map[string]struct {
		change func(*Exception)
		want   string
	}{
		"unknown row":  {func(e *Exception) { e.Arrived = "no-such-row" }, `no row of the arrival register: "no-such-row"`},
		"another rule": {func(e *Exception) { e.Rule = ExceptionRuleJobTimeout }, "is an arrival of rule test-timeout"},
		// A register that shortened a category refuses the entries written before, naming the way out.
		"longer category": {func(e *Exception) { e.Category = "D" }, name + ": rule test-timeout has category C in " +
			"internal/rulearrival/arrivals.yaml; set category C with expires at most 10 days after entered, or delete the entry and fix the file"},
		"category A":       {func(e *Exception) { e.Category = "A" }, name + ": rule test-timeout has category C"},
		"no category":      {func(e *Exception) { e.Category = "" }, name + ": rule test-timeout has category C"},
		"no digest":        {func(e *Exception) { e.SHA256 = "" }, name + " requires sha256"},
		"short digest":     {func(e *Exception) { e.SHA256 = e.SHA256[1:] }, name + " requires sha256"},
		"upper digest":     {func(e *Exception) { e.SHA256 = strings.ToUpper(e.SHA256) }, name + " requires sha256"},
		"digest, ordinary": {func(e *Exception) { e.Arrived = "" }, "sha256 is only valid for an arrived entry"},
		"no start day":     {func(e *Exception) { e.Entered = "" }, name + " requires entered"},
		"unread entered":   {func(e *Exception) { e.Entered = "today" }, name + " requires entered"},
		"entered tomorrow": {func(e *Exception) { e.Entered, e.Expires = "2026-12-27", "2027-01-06" },
			name + ": entered 2026-12-27 is later than today"},
		"dated far ahead": {func(e *Exception) { e.Entered, e.Expires = "2099-01-01", "2099-01-11" },
			name + ": entered 2099-01-01 is later than today"},
		"a day too long": {func(e *Exception) { e.Expires = "2027-01-06" },
			name + ": expires 2027-01-06 is more than 10 days after entered 2026-12-26; the last day allowed is 2027-01-05"},
		"longer than its shorter category": {func(e *Exception) { e.Category, e.Expires = "B", "2026-12-30" },
			name + ": expires 2026-12-30 is more than 3 days after entered"},
		"unread expires": {func(e *Exception) { e.Expires = "soon" }, name + `: expires "soon" must be a YYYY-MM-DD date`},
		"no expires":     {func(e *Exception) { e.Expires = "" }, name + `: expires "" must be a YYYY-MM-DD date`},
	}
	for label, tc := range cases {
		entry := arrivedEntry()
		tc.change(&entry)
		if err := ValidateExceptions([]Exception{entry}, arrivalDay); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v; want %q", label, err, tc.want)
		}
	}
}

// Boundary: the adopter's own day counts, however late the update; today is the UTC day.
func TestExceptionArrived_Boundary_AdoptersOwnDay(t *testing.T) {
	late := arrivedEntry()
	late.Entered, late.Expires = "2028-03-01", "2028-03-11"
	if err := ValidateExceptions([]Exception{late}, time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Errorf("an update long after the rule: %v", err)
	}
	// 00:30 on the 27th, one hour east of UTC, is still the 26th.
	east := time.Date(2026, 12, 27, 0, 30, 0, 0, time.FixedZone("east", 3600))
	ahead := arrivedEntry()
	ahead.Entered, ahead.Expires = "2026-12-27", "2027-01-06"
	if err := ValidateExceptions([]Exception{ahead}, east); err == nil || !strings.Contains(err.Error(), "later than today") {
		t.Errorf("a day ahead of UTC: %v; want it refused", err)
	}
	if err := ValidateExceptions([]Exception{arrivedEntry()}, east); err != nil {
		t.Errorf("the UTC day: %v", err)
	}
}

// The manifest keeps the field; an arrival entry and an ordinary one may name one file, two of a
// kind may not.
func TestExceptionArrived_Boundary_ManifestRoundTrip(t *testing.T) {
	body := "version: 1\nexceptions:\n  - rule: test-timeout\n    path: .github/workflows/ci.yml\n" +
		"    reason: arrived with the pin\n    category: C\n    entered: \"2026-12-26\"\n    expires: \"2027-01-05\"\n" +
		"    arrived: test-timeout-verifiable\n    sha256: " + arrivedEntry().SHA256 + "\n"
	manifest, err := ParseManifest(ManifestFileName, []byte(body))
	if err != nil || len(manifest.Exceptions) != 1 || manifest.Exceptions[0].Arrived != "test-timeout-verifiable" ||
		manifest.Exceptions[0].SHA256 != arrivedEntry().SHA256 {
		t.Fatalf("ParseManifest = %+v, %v; want the arrived and sha256 fields kept", manifest, err)
	}
	ordinary := arrivedEntry()
	ordinary.Arrived, ordinary.SHA256 = "", ""
	if err := ValidateExceptions([]Exception{arrivedEntry(), ordinary}, arrivalDay); err != nil {
		t.Fatalf("an arrival and an ordinary entry of one file: %v", err)
	}
	far := arrivedEntry()
	far.Entered, far.Expires = "2099-01-01", "2099-01-11"
	written := strings.NewReplacer(arrivedEntry().Entered, far.Entered, arrivedEntry().Expires, far.Expires).Replace(body)
	if _, err := ParseManifest(ManifestFileName, []byte(written)); err == nil || !strings.Contains(err.Error(), "later than today") {
		t.Fatalf("a manifest dated 2099: %v; want the audit's parse to refuse it", err)
	}
	for name, pair := range map[string][]Exception{"two arrivals": {arrivedEntry(), arrivedEntry()}, "two ordinary": {ordinary, ordinary}} {
		if err := ValidateExceptions(pair, arrivalDay); err == nil || !strings.Contains(err.Error(), "repeats") {
			t.Errorf("%s: err = %v; want the repeated entry refused", name, err)
		}
	}
}

// Every row of the register names a rule an entry may name.
func TestExceptionArrived_Positive_EveryRowNamesAKnownRule(t *testing.T) {
	rows, err := rulearrival.Rows()
	if err != nil || len(rows) == 0 {
		t.Fatalf("Rows() = %v, %v", rows, err)
	}
	for _, row := range rows {
		if !slices.Contains(exceptionRules, row.Rule) {
			t.Errorf("row %s names rule %s, which no gate reads from the exceptions list", row.ID, row.Rule)
		}
	}
}

// The deadline text names the row, the days left, the wanted change and the day.
func TestExceptionArrivalNotice(t *testing.T) {
	got := arrivedEntry().ArrivalNotice(arrivalDay)
	row, err := rulearrival.Find("test-timeout-verifiable")
	if err != nil {
		t.Fatal(err)
	}
	want := "rule test-timeout-verifiable arrived with an engine pin update (10 days left): " + row.Change +
		" before 2027-01-05, after which this fails"
	if got != want {
		t.Fatalf("ArrivalNotice = %q; want %q", got, want)
	}
	broken := arrivedEntry()
	broken.Arrived, broken.Expires = "gone", "soon"
	if got := broken.ArrivalNotice(arrivalDay); !strings.Contains(got, "unreadable last day") || !strings.Contains(got, broken.Reason) {
		t.Fatalf("ArrivalNotice of an unknown row = %q", got)
	}
}
