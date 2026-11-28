// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilityverify

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	repairPackage = "github.com/cordanaLLM/praetor/internal/repairrun"
	realRepair    = "TestRunRealBubblewrapRepairAndReadback"
	rejectInit    = "TestRunRejectsInitExitZeroAsVerification"
)

// TestVerifyEvents asserts Verify accepts only the legitimate repair stream and rejects
// missing, failed, skipped, duplicate, reordered, wrong-package, malformed-trailing and
// oversized cases.
func TestVerifyEvents(t *testing.T) {
	type event struct {
		Action  string
		Package string
		Test    string `json:",omitempty"`
		Output  string `json:",omitempty"`
	}
	start := event{Action: "start"}
	end := event{Action: "pass"}
	runA, passA := event{Action: "run", Test: realRepair}, event{Action: "pass", Test: realRepair}
	runB, passB := event{Action: "run", Test: rejectInit}, event{Action: "pass", Test: rejectInit}
	subRun := event{Action: "run", Test: realRepair + "/child"}
	subFail := event{Action: "fail", Test: subRun.Test}
	skipB := event{Action: "skip", Test: rejectInit}
	wrong := runB
	wrong.Package = repairPackage + "/other"
	large := event{Action: "output", Test: realRepair, Output: strings.Repeat("x", (256<<10)+1)}
	good := []event{start, runA, passA, runB, passB, end}

	for _, tc := range []struct {
		name   string
		events []event
		tail   string
		accept bool
	}{
		{"legitimate", good, "", true},
		{"missing test", []event{start, runA, passA, end}, "", false},
		{"failed subtest", []event{start, runA, subRun, subFail, passA, runB, passB, end}, "", false},
		{"skipped test", []event{start, runA, passA, runB, skipB, end}, "", false},
		{"duplicate run", []event{start, runA, runA, passA, runB, passB, end}, "", false},
		{"reordered pass", []event{start, passA, runA, runB, passB, end}, "", false},
		{"wrong package", []event{start, runA, passA, wrong, passB, end}, "", false},
		{"malformed trailing input", good, "{\n", false},
		{"oversized event", []event{start, runA, large, passA, runB, passB, end}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			for _, e := range tc.events {
				if e.Package == "" {
					e.Package = repairPackage
				}
				if err := enc.Encode(e); err != nil {
					t.Fatal(err)
				}
			}
			buf.WriteString(tc.tail)
			if err := Verify(repairPackage, &buf); (err == nil) != tc.accept {
				t.Fatalf("Verify() error = %v, want acceptance = %t", err, tc.accept)
			}
		})
	}
}

// TestFixtureFilter asserts FixtureFilter returns the anchored test-name regex for the
// repair and sandbox packages and an empty string with an error for others.
func TestFixtureFilter(t *testing.T) {
	for _, tc := range []struct{ name, pkg, want string }{
		{"repair", RepairPackage, "^(TestRunRealBubblewrapRepairAndReadback|TestRunRejectsInitExitZeroAsVerification)$"},
		{"sandbox", SandboxPackage, "^(TestSandboxRealNetworkRefusal|TestSandboxPublishReachesContainerPorts)$"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FixtureFilter(tc.pkg)
			if err != nil || got != tc.want {
				t.Fatalf("FixtureFilter(%q) = %q, %v; want %q, nil", tc.pkg, got, err, tc.want)
			}
		})
	}
	for _, tc := range []struct{ name, pkg string }{
		{"host ordinary", OrdinaryPackage},
		{"unknown", RepairPackage + "/other"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FixtureFilter(tc.pkg)
			if err == nil || got != "" {
				t.Fatalf("FixtureFilter(%q) = %q, %v; want empty string and error", tc.pkg, got, err)
			}
		})
	}
}

// TestVerifyOrdinaryPackage asserts Verify accepts a passing event stream for the ordinary
// package's test.
func TestVerifyOrdinaryPackage(t *testing.T) {
	data := encodeEvents(t, OrdinaryPackage, passingEvents(OrdinaryTest))
	if err := Verify(OrdinaryPackage, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
}
