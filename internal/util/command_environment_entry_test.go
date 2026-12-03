// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const testLeaseMarker = "PRAETOR_ADMIT_LOCAL_LEASE_PID"

// markedCommandContext installs the admission marker without mutating the parent.
func markedCommandContext(t *testing.T, ctx context.Context) context.Context {
	t.Helper()
	marked, err := WithCommandEnvironmentEntry(ctx, testLeaseMarker, "42")
	if err != nil {
		t.Fatal(err)
	}
	return marked
}

// constructedEnvironment inspects the real command constructor without starting a child.
func constructedEnvironment(t *testing.T, ctx context.Context, dir string) []string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	cmd, err := boundedCommand(ctx, dir, self, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cmd.Env
}

// TestLeaseMarkerAmbientPWD checks both inherited PWD and the child's working directory,
// late ambient changes, marker replacement and the ambient repository-variable filter.
func TestLeaseMarkerAmbientPWD(t *testing.T) {
	t.Setenv(testLeaseMarker, "old")
	t.Setenv("PWD", t.TempDir())
	t.Setenv("GIT_DIR", "/planted-hook-dir")
	marked := markedCommandContext(t, t.Context())
	t.Setenv("PRAETOR_LATE_ENV_FIXTURE", "late")
	for _, dir := range []string{"", t.TempDir()} {
		base := constructedEnvironment(t, t.Context(), dir)
		want := FilterEnvironment(base, func(name string) bool { return name == testLeaseMarker })
		got := constructedEnvironment(t, marked, dir)
		if !slices.Equal(got, append(want, testLeaseMarker+"=42")) {
			t.Errorf("adding the marker changed the inherited command environment for Dir=%q", dir)
		}
		if slices.Contains(got, "GIT_DIR=/planted-hook-dir") {
			t.Error("ambient repository binding reached the marked command")
		}
	}
}

// TestLeaseMarkerFullAmbient keeps a supported ambient environment of at least 256 entries.
func TestLeaseMarkerFullAmbient(t *testing.T) {
	for i := range 256 {
		t.Setenv(fmt.Sprintf("PRAETOR_ADMIT_FIXTURE_%03d", i), "keep")
	}
	ctx := markedCommandContext(t, t.Context())
	env := constructedEnvironment(t, ctx, "")
	if !slices.Contains(env, "PRAETOR_ADMIT_FIXTURE_255=keep") || !slices.Contains(env, testLeaseMarker+"=42") {
		t.Fatal("full ambient environment lost a retained variable or the marker")
	}
}

// TestLeaseMarkerFullExplicit preserves exactly 256 caller-selected entries and isolation.
func TestLeaseMarkerFullExplicit(t *testing.T) {
	t.Setenv("PRAETOR_PARENT_ONLY", "private")
	entries := []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "PWD=/explicit"}
	for i := len(entries); i < 256; i++ {
		entries = append(entries, fmt.Sprintf("PRAETOR_ADMIT_FIXTURE_%03d=keep", i))
	}
	isolated, err := WithCommandEnvironment(t.Context(), entries)
	if err != nil {
		t.Fatal(err)
	}
	marked := markedCommandContext(t, isolated)
	got := constructedEnvironment(t, marked, t.TempDir())
	if !slices.Equal(got, append(entries, testLeaseMarker+"=42")) {
		t.Fatal("full explicit environment changed or inherited ambient variables")
	}
}

// TestWithCommandEnvironmentEntry_Refusals refuses a nil context, an empty name, a name with "=" or NUL and a value
// with NUL, returning no context.
func TestWithCommandEnvironmentEntry_Refusals(t *testing.T) {
	cases := []struct {
		label       string
		ctx         context.Context
		name, value string
	}{
		{"nil context", nil, "PRAETOR_ENTRY", "v"},
		{"empty name", t.Context(), "", "v"},
		{"name with equals", t.Context(), "PRAETOR=ENTRY", "v"},
		{"name with NUL", t.Context(), "PRAETOR\x00ENTRY", "v"},
		{"value with NUL", t.Context(), "PRAETOR_ENTRY", "a\x00b"},
	}
	for _, tc := range cases {
		if got, err := WithCommandEnvironmentEntry(tc.ctx, tc.name, tc.value); err == nil || got != nil {
			t.Errorf("%s: got (%v, %v), want a refusal", tc.label, got, err)
		}
	}
}

// TestWithCommandEnvironmentEntry_OverrideCap keeps 256 distinct overrides, refuses a 257th and still replaces an
// existing name at the cap.
func TestWithCommandEnvironmentEntry_OverrideCap(t *testing.T) {
	ctx := t.Context()
	for i := range maxEnvironmentEntries {
		next, err := WithCommandEnvironmentEntry(ctx, fmt.Sprintf("PRAETOR_OVERRIDE_%03d", i), "v")
		if err != nil {
			t.Fatalf("override %d: %v", i, err)
		}
		ctx = next
	}
	if _, err := WithCommandEnvironmentEntry(ctx, "PRAETOR_OVERRIDE_EXTRA", "v"); err == nil {
		t.Fatal("override past the cap accepted")
	}
	replaced, err := WithCommandEnvironmentEntry(ctx, "PRAETOR_OVERRIDE_000", "w")
	if err != nil {
		t.Fatalf("replacing an override at the cap: %v", err)
	}
	var entries []string
	for _, entry := range constructedEnvironment(t, replaced, "") {
		if strings.HasPrefix(entry, "PRAETOR_OVERRIDE_000=") {
			entries = append(entries, entry)
		}
	}
	if !slices.Equal(entries, []string{"PRAETOR_OVERRIDE_000=w"}) {
		t.Fatalf("replaced override in the child environment: got %q, want exactly PRAETOR_OVERRIDE_000=w", entries)
	}
}

// TestWithCommandEnvironment_DropsEarlierOverrides: an isolated environment installed after an override starts from its
// own entries only, so a parent's override cannot leak into it.
func TestWithCommandEnvironment_DropsEarlierOverrides(t *testing.T) {
	marked := markedCommandContext(t, t.Context())
	entries := []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "PWD=/explicit"}
	isolated, err := WithCommandEnvironment(marked, entries)
	if err != nil {
		t.Fatal(err)
	}
	if got := constructedEnvironment(t, isolated, t.TempDir()); !slices.Equal(got, entries) {
		t.Fatalf("isolated environment after an override: got %q, want %q", got, entries)
	}
}
