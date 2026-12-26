// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/dogfood"
)

// The line dogfood repairs prints names the cases the plan could not prove, says nothing of them when there is none, and a write
// that fails is an error.
func TestWriteRepairSummary_3D(t *testing.T) {
	plan := &dogfood.RepairPlan{Status: "ready_for_review", Jobs: []dogfood.RepairJob{{}}}
	var out bytes.Buffer
	if err := writeRepairSummary(&out, plan); err != nil || strings.Contains(out.String(), "unproven") {
		t.Errorf("without an unproven case: %q %v", out.String(), err)
	}
	out.Reset()
	plan.Unproven = []dogfood.RepairUnprovenCase{{CaseID: "public-a", Reason: "checkout gone"}}
	want := `"unproven":[{"case_id":"public-a","reason":"checkout gone"}]`
	if err := writeRepairSummary(&out, plan); err != nil || !strings.Contains(out.String(), want) {
		t.Errorf("with an unproven case: %q %v", out.String(), err)
	}
	if err := writeRepairSummary(failingWriter{}, plan); err == nil {
		t.Error("a failed write passed")
	}
}
