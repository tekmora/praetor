// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"strings"
	"testing"
	"time"
)

// readDay is the day a case is read on: today, or the entered date when that is later, since a date after today is refused.
func readDay(entered string, today time.Time) time.Time {
	if day, err := time.Parse(ExceptionDateLayout, entered); err == nil && day.After(today) {
		return day
	}
	return today
}

// TestValidateExceptionsEnteredAfterToday: the expiry cap counts from entered, so a date after today must not move it.
func TestValidateExceptionsEnteredAfterToday(t *testing.T) {
	today := time.Date(2026, 10, 21, 18, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ entered, expires, want string }{
		{"2026-10-21", "2026-10-24", ""},
		{"2026-10-22", "2026-10-25", ""}, // the writer's day can be one ahead of the runner's
		{"2026-10-23", "2026-10-24", "entered 2026-10-23 lies after today, 2026-10-21"},
		{"2027-10-21", "2027-10-24", "entered 2027-10-21 lies after today, 2026-10-21"},
	} {
		entry := validException()
		entry.Category, entry.Entered, entry.Expires = "B", tc.entered, tc.expires
		err := ValidateExceptions([]Exception{entry}, today)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("entered %s, expires %s: %v, want %q", tc.entered, tc.expires, err, tc.want)
		}
	}
}

// TestValidateExceptionsCategoryCaps holds each category to its interval from the entry date, or from today without one; the
// category field wins over one that the reason names.
func TestValidateExceptionsCategoryCaps(t *testing.T) {
	today := time.Date(2026, 10, 21, 18, 0, 0, 0, time.UTC)
	cases := []struct{ name, category, reason, entered, expires, want string }{
		{"D 120 days", "D", "gap", "", "2027-02-18", ""},
		{"D 121 days", "D", "gap", "", "2027-02-19", "category D requires expires on or before 2027-02-18 (120 days"},
		{"C 10 days", "C", "gap", "", "2026-10-31", ""},
		{"C 11 days", "C", "gap", "", "2026-11-01", "category C requires expires on or before 2026-10-31 (10 days"},
		{"B 3 days", "B", "gap", "", "2026-10-24", ""},
		{"B 4 days", "B", "gap", "", "2026-10-25", "category B requires expires on or before 2026-10-24 (3 days"},
		{"reason D", "", "category D: upstream boilerplate", "", "2027-02-18", ""},
		{"reason mixed case", "", "CaTeGoRy d, upstream boilerplate", "", "2027-02-18", ""},
		{"reason D exceeded", "", "category D: gap", "", "2027-02-19", "category D requires expires on or before 2027-02-18 (120 days"},
		{"field wins", "B", "category D: gap", "", "2026-10-25", "category B"},
		{"uncategorized no entered grace boundary", "", "gap", "", "2026-11-28", ""},
		{"uncategorized no entered past grace", "", "gap", "", "2026-11-29", "category is required (entered is omitted and expires 2026-11-29 is after 2026-11-28"},
		{"embedded category ignored", "", "gap category D", "2026-10-20", "2027-02-18", "more than 90 days"},
		{"noncategory word ignored", "", "category Debt", "2026-10-20", "2027-02-18", "more than 90 days"},
		{"entered D boundary", "D", "gap", "2026-10-20", "2027-02-17", ""},
		{"entered D exceeded", "D", "gap", "2026-10-20", "2027-02-18", "category D requires expires on or before 2027-02-17 (120 days"},
		{"shorter interval", "C", "gap", "2026-10-21", "2026-10-25", ""},
		{"entered uncategorized", "", "gap", "2026-10-20", "2027-01-18", ""},
		{"entered uncategorized exceeded", "", "gap", "2026-10-20", "2027-01-19", "more than 90 days"},
		{"entered before cutoff uncategorized", "", "gap", "2026-10-28", "2027-01-19", ""},
		{"entered cutoff without category", "", "gap", "2026-10-29", "2026-11-01", "category is required (entered 2026-10-29 is on or after 2026-10-29"},
		{"entered cutoff with field category", "B", "gap", "2026-10-29", "2026-11-01", ""},
		{"entered cutoff with B + 4", "B", "gap", "2026-10-29", "2026-11-02", "category B requires expires on or before 2026-11-01 (3 days"},
		{"entered cutoff with reason prefix category", "", "category B: gap", "2026-10-29", "2026-11-01", ""},
		{"A stated date", "A", "gap", "2026-10-21", "2027-01-19", ""},
		{"A beyond 90 days", "A", "gap", "2026-10-21", "2027-01-20", "category A requires expires on or before 2027-01-19 (90 days"},
		{"A no entered", "A", "gap", "", "2027-01-19", ""},
		{"A missing expiry", "A", "gap", "", "", "must be a YYYY-MM-DD date"},
		{"invalid entered", "D", "gap", "yesterday", "2027-02-18", "entered"},
		{"invalid expiry", "D", "gap", "", "tomorrow", "must be a YYYY-MM-DD date"},
		{"invalid category", "Z", "category D: gap", "", "2027-02-18", "must be A, B, C or D"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := validException()
			entry.Category, entry.Reason, entry.Entered, entry.Expires = tc.category, tc.reason, tc.entered, tc.expires
			err := ValidateExceptions([]Exception{entry}, readDay(tc.entered, today))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validation = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestExceptionWarningDaysReasonCategory(t *testing.T) {
	entry := Exception{Reason: "category C: gap"}
	if got := entry.WarningDays(); got != 5 {
		t.Fatalf("reason category warning = %d, want 5", got)
	}
	entry.Category = "B"
	if got := entry.WarningDays(); got != 1 {
		t.Fatalf("explicit category warning = %d, want 1", got)
	}
}

// TestValidateExceptionsHISS18CategoryCutoff asks for a category from the cutoff date on, also for a workflow trigger exception.
func TestValidateExceptionsHISS18CategoryCutoff(t *testing.T) {
	today := time.Date(2026, 10, 21, 18, 0, 0, 0, time.UTC)
	cases := []struct {
		name, category, entered, expires, want string
	}{
		{"positive categorized past cutoff", "A", "2026-10-29", "2026-12-31", ""},
		{"boundary uncategorized entered before cutoff", "", "2026-10-28", "2027-01-19", ""},
		{"boundary uncategorized without entered within grace", "", "", "2026-11-28", ""},
		{"negative uncategorized entered on cutoff", "", "2026-10-29", "2026-11-01", "category is required (entered 2026-10-29 is on or after 2026-10-29"},
		{"negative uncategorized without entered past grace", "", "", "2026-11-29", "category is required (entered is omitted and expires 2026-11-29 is after 2026-11-28"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := Exception{
				Rule:     ExceptionRuleWorkflowTriggers,
				Path:     ".github/workflows/release.yml",
				Category: tc.category,
				Entered:  tc.entered,
				Reason:   "workflow must run on every branch push",
				Expires:  tc.expires,
			}
			err := ValidateExceptions([]Exception{entry}, readDay(tc.entered, today))
			if tc.want == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("ValidateExceptions = %v, want %q", err, tc.want)
			}
		})
	}
}
