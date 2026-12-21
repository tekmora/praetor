//go:build secretsgate

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"io"
	"testing"
)

// TestReportGateResultWriteFailure checks that a lost report cannot produce a complete verdict.
func TestReportGateResultWriteFailure(t *testing.T) {
	reader, broken := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	blocked := Result{Blocking: []Finding{{File: "sample.go"}}}
	for _, tc := range []struct {
		result Result
		writer io.Writer
		want   int
	}{
		{Result{}, io.Discard, exitPass},
		{blocked, io.Discard, exitFinding},
		{Result{}, broken, exitIncomplete},
		{blocked, broken, exitIncomplete},
	} {
		if got := reportGateResult(tc.result, tc.writer, tc.writer); got != tc.want {
			t.Errorf("failed=%t writer=%T: exit %d, want %d", tc.result.Failed(), tc.writer, got, tc.want)
		}
	}
}
