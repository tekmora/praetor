// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"path/filepath"
	"testing"
)

// SaveWaivedSuite saves waivedSuiteWithFailure as the report of its run and returns that file and the checkout of the waived
// case, for the tests of this folder that need a package which imports this one, such as the repair status reader. reword changes
// the reason of every recorded entry and saves the report again.
func SaveWaivedSuite(t *testing.T) (reportPath, checkout string, reword func()) {
	t.Helper()
	report := waivedSuiteWithFailure(t)
	reportPath = filepath.Join(runFolder(report), "report.json")
	save := func() {
		t.Helper()
		publicWrite(t, reportPath, string(marshalReport(t, report)), 0o600)
	}
	save()
	item := &report.Cases[0].Public.Results[0]
	return reportPath, item.Checkout, func() {
		t.Helper()
		for i := range item.Attempts {
			item.Attempts[i].Verification.UnreadDecision.Exceptions[0].Reason = "other words"
		}
		save()
	}
}
