// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// Each stage command that fails after a long output quotes its first line and its last, where the reason stands,
// and stays bounded: one case per place that quotes the output.
func TestFailedStageCommandsQuoteBothEndsOfTheOutput(t *testing.T) {
	const first, reason = "first line of the run", "Failed: planted_case"
	out := first + "\n" + strings.Repeat("filler\n", util.MaxErrorBodyBytes) + reason
	run := func(context.Context, string, string, ...string) (string, error) {
		return out, errors.New("exit status 2")
	}
	cfg := &stageConfig{run: run}
	tc := toolchain{run: run, have: func(context.Context, string, string) error { return nil }}
	ctx := t.Context()
	for _, c := range []struct {
		name  string
		limit int
		fail  func() error
	}{
		{"cargo suite", maxCargoOutputBytes, func() error {
			return runCargoSuite(ctx, cfg, time.Minute, "dir", nil, []string{"test", "--locked"}, nil)
		}},
		{"node audit", maxNodeOutputBytes, func() error {
			return handleAuditError(ctx, ctx, nodeManagerNpm, "npm audit", out, errors.New("exit status 2"))
		}},
		{"node script", maxNodeOutputBytes, func() error {
			return runNodeScript(ctx, cfg, time.Minute, "dir", nodeManagerNpm, "test")
		}},
		{"node install", maxNodeOutputBytes, func() error {
			return runNodeWorktreeScripts(ctx, cfg, time.Minute, "dir", nodeManagerNpm, []string{"ci"}, false, false)
		}},
		{"test_prepare", MaxTestPrepareOutputBytes, func() error {
			return runOneTestPrepare(ctx, tc, nil, []string{"make", "fixtures"}, time.Minute, "dir")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := c.fail()
			if err == nil {
				t.Fatal("a failing command reported success")
			}
			message := err.Error()
			if !strings.Contains(message, first) || !strings.Contains(message, reason) {
				t.Errorf("want both ends of the output, got %d bytes starting %q", len(message), message[:min(len(message), 120)])
			}
			if len(message) > c.limit+500 {
				t.Errorf("error of %d bytes is not bounded by %d", len(message), c.limit)
			}
		})
	}
}

// Positive and negative: a network marker is found in the middle of a standard error so long that the error text
// leaves it out; the same error without the marker names no network failure.
func TestAuditNetworkFailureReadsTheWholeStandardError(t *testing.T) {
	filler := strings.Repeat("e", 2*util.MaxErrorBodyBytes)
	for _, c := range []struct {
		marker string
		want   bool
	}{{" ENOTFOUND ", true}, {" resolved ", false}} {
		err := util.CommandDiagnostic(errors.New("exit status 1"), []byte(filler+c.marker+filler+filler))
		if strings.Contains(err.Error(), c.marker) {
			t.Fatal("the fixture does not reach past the cut of the error text")
		}
		if got := isAuditNetworkFailure(nodeManagerNpm, "", err); got != c.want {
			t.Errorf("isAuditNetworkFailure with %q in the middle = %v, want %v", c.marker, got, c.want)
		}
	}
}
