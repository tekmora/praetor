// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"strings"
	"testing"
)

// Positive, negative and boundary: inside an outer admission the load limit and the landing mark are the outer ones, and
// of each memory and swap bound the lower one counts.
func TestPolicyWithin(t *testing.T) {
	host := Policy{MinAvailableBytes: 2 * gib, MinSwapFreeBytes: 2 * gib, MaxLoad1: 40}
	for _, tc := range []struct {
		name              string
		host, outer, want Policy
	}{
		{"higher load, higher bounds", host, Policy{MinAvailableBytes: 12 * gib, MinSwapFreeBytes: 15 * gib, MaxLoad1: 90},
			Policy{MinAvailableBytes: 2 * gib, MinSwapFreeBytes: 2 * gib, MaxLoad1: 90}},
		{"lower load, lower bounds", host, Policy{MinAvailableBytes: gib, MinSwapFreeBytes: 0, MaxLoad1: 10},
			Policy{MinAvailableBytes: gib, MaxLoad1: 10}},
		{"no load limit, landing", host, Policy{MinAvailableBytes: 2 * gib, MinSwapFreeBytes: 2 * gib, Landing: true},
			Policy{MinAvailableBytes: 2 * gib, MinSwapFreeBytes: 2 * gib, Landing: true}},
		{"a landing mark of the host side stays", Policy{MaxLoad1: 40, Landing: true}, Policy{MaxLoad1: 40},
			Policy{MaxLoad1: 40, Landing: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.host.Within(tc.outer); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Positive and boundary: the log text names every bound, and says when there is no load limit.
func TestPolicyLimitsText(t *testing.T) {
	for want, p := range map[string]Policy{
		"load 40.0, available 12.0 GiB, swap free 15.0 GiB":            {MinAvailableBytes: 12 * gib, MinSwapFreeBytes: 15 * gib, MaxLoad1: 40},
		"no load limit, available 0.0 GiB, swap free 0.0 GiB, landing": {Landing: true},
	} {
		if got := p.LimitsText(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// The record reads back as written, and anything else is refused.
func TestLeasePolicyRecord(t *testing.T) {
	for _, p := range []Policy{
		{MinAvailableBytes: 12 * gib, MinSwapFreeBytes: 15 * gib, MaxLoad1: 40.5, Landing: true},
		{},
		// The largest bounds admit accepts still fit the file's bound.
		{MinAvailableBytes: (1 << 20) * gib, MinSwapFreeBytes: (1 << 20) * gib, MaxLoad1: 1.7976931348623157e308},
	} {
		data, err := encodeLeasePolicy(p)
		if err != nil || len(data) > maxLeasePolicyBytes {
			t.Fatalf("encode %+v: %d bytes, %v", p, len(data), err)
		}
		if got, err := decodeLeasePolicy(data); err != nil || got != p {
			t.Fatalf("decode %s: %+v, %v", data, got, err)
		}
	}
	const rest = `"min_available_bytes":1,"min_swap_free_bytes":1,"landing":false`
	for name, data := range map[string]string{
		"empty":             "",
		"missing member":    `{` + rest + `}`,
		"null member":       `{` + rest + `,"max_load1":null}`,
		"unknown member":    `{` + rest + `,"max_load1":1,"slots":9}`,
		"repeated member":   `{` + rest + `,"max_load1":1,"max_load1":9}`,
		"negative load":     `{` + rest + `,"max_load1":-0.5}`,
		"negative memory":   `{"min_available_bytes":-1,"min_swap_free_bytes":1,"landing":false,"max_load1":1}`,
		"load out of range": `{` + rest + `,"max_load1":1e400}`,
		"two documents":     `{` + rest + `,"max_load1":1}{}`,
		"oversized":         `{` + rest + `,"max_load1":1` + strings.Repeat(" ", maxLeasePolicyBytes) + `}`,
	} {
		if got, err := decodeLeasePolicy([]byte(data)); err == nil || !strings.Contains(err.Error(), "unreadable") {
			t.Errorf("%s: got %+v, %v; want a refusal", name, got, err)
		}
	}
}

// Negative: without a marker that can name a process there is nothing to take, and the error says which case it is.
func TestInheritedLocalPolicy_NoUsableMarker(t *testing.T) {
	if CheckLocalPlatform() != nil {
		if _, err := InheritedLocalPolicy(context.Background(), "12"); err == nil {
			t.Fatal("a platform without local admission inherited limits")
		}
		return
	}
	for marker, want := range map[string]string{
		"": LocalLeaseEnv + " is unset", "-4": "names no process", "07": "names no process",
		"999999990": "is not a running ancestor",
	} {
		if _, err := InheritedLocalPolicy(context.Background(), marker); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("marker %q: %v, want %q", marker, err, want)
		}
	}
}
