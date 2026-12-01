// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilityverify

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// repairPackage, realRepair and rejectInit are shared with verify_test.go.
const (
	sandboxPackage = "github.com/cordanaLLM/praetor/internal/sandbox"
	sandboxRefusal = "TestSandboxRealNetworkRefusal"
	sandboxPublish = "TestSandboxPublishReachesContainerPorts"
)

type streamEvent struct {
	Action  string
	Package string
	Test    string `json:",omitempty"`
}

// encodeEvents encodes events as JSON lines, filling an empty Package with pkg, and fails
// the test on an encode error.
func encodeEvents(t *testing.T, pkg string, events []streamEvent) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, e := range events {
		if e.Package == "" {
			e.Package = pkg
		}
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// passingEvents builds a start event, a run/pass pair for each named test, and a final
// package pass event.
func passingEvents(tests ...string) []streamEvent {
	events := []streamEvent{{Action: "start"}}
	for _, name := range tests {
		events = append(events, streamEvent{Action: "run", Test: name}, streamEvent{Action: "pass", Test: name})
	}
	return append(events, streamEvent{Action: "pass"})
}

// exited returns a ChildExit reporting that the child exited with the given code.
func exited(code int) ChildExit { return ChildExit{Exited: true, Code: code} }

// child builds a Child whose event stream reads from data and whose exit status is exit.
func child(data []byte, exit ChildExit) Child {
	return Child{Events: bytes.NewReader(data), Exit: exit}
}

// repairData returns a passing event stream for the repair package covering both required
// repair tests.
func repairData(t *testing.T) []byte {
	return encodeEvents(t, repairPackage, passingEvents(realRepair, rejectInit))
}

// sandboxData returns a passing event stream for the sandbox package covering both required
// sandbox tests.
func sandboxData(t *testing.T) []byte {
	return encodeEvents(t, sandboxPackage, passingEvents(sandboxRefusal, sandboxPublish))
}

// TestVerifyFacility runs each VerifyFacility case as a subtest.
func TestVerifyFacility(t *testing.T) {
	for _, tc := range testVerifyFacilityCases() {
		t.Run(tc.name, func(t *testing.T) {
			testVerifyFacilityCheck(t, tc)
		})
	}
}

type testVerifyFacilityCase struct {
	name        string
	build       func(t *testing.T) (repair, sandbox Child)
	wantRepair  bool // Expect a failure reported for the repairrun slot.
	wantSandbox bool // Expect a failure reported for the sandbox slot.
}

// testVerifyFacilityCheck asserts VerifyFacility reports failures for exactly the expected
// repairrun and sandbox slots, and returns nil only when none are expected.
func testVerifyFacilityCheck(t *testing.T, tc testVerifyFacilityCase) {
	t.Helper()
	repair, sandbox := tc.build(t)
	err := VerifyFacility(repair, sandbox)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if got := strings.Contains(msg, "repairrun slot:"); got != tc.wantRepair {
		t.Errorf("repairrun slot failure = %t, want %t (error: %v)", got, tc.wantRepair, err)
	}
	if got := strings.Contains(msg, "sandbox slot:"); got != tc.wantSandbox {
		t.Errorf("sandbox slot failure = %t, want %t (error: %v)", got, tc.wantSandbox, err)
	}
	if accepted := err == nil; accepted != (!tc.wantRepair && !tc.wantSandbox) {
		t.Errorf("VerifyFacility() error = %v, inconsistent with expected slots", err)
	}
}

// testVerifyFacilityCases combines the exit, stream and event cases for VerifyFacility.
func testVerifyFacilityCases() []testVerifyFacilityCase {
	var cases []testVerifyFacilityCase
	cases = append(cases, testVerifyFacilityExitCases()...)
	cases = append(cases, testVerifyFacilityStreamCases()...)
	cases = append(cases, testVerifyFacilityEventCases()...)
	return cases
}

// testVerifyFacilityExitCases covers acceptance of clean exits and per-slot failures for
// nonzero, unreported and negative exit codes.
func testVerifyFacilityExitCases() []testVerifyFacilityCase {
	return []testVerifyFacilityCase{
		{"legitimate", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(0)), child(sandboxData(t), exited(0))
		}, false, false},
		{"repair nonzero exit", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(1)), child(sandboxData(t), exited(0))
		}, true, false},
		{"sandbox nonzero exit", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(0)), child(sandboxData(t), exited(2))
		}, false, true},
		{"repair exit not reported", func(t *testing.T) (Child, Child) {
			return child(repairData(t), ChildExit{}), child(sandboxData(t), exited(0))
		}, true, false},
		{"sandbox exit not reported", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(0)), child(sandboxData(t), ChildExit{})
		}, false, true},
		{"negative exit code", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(-1)), child(sandboxData(t), exited(0))
		}, true, false},
		{"both fail", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(1)), child(sandboxData(t), exited(1))
		}, true, true},
	}
}

// testVerifyFacilityStreamCases covers per-slot failures for absent, nil, empty, swapped,
// duplicated and concatenated event streams.
func testVerifyFacilityStreamCases() []testVerifyFacilityCase {
	return []testVerifyFacilityCase{
		{"absent repair package", func(t *testing.T) (Child, Child) {
			return Child{}, child(sandboxData(t), exited(0))
		}, true, false},
		{"absent sandbox package", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(0)), Child{}
		}, false, true},
		{"both absent", func(t *testing.T) (Child, Child) {
			return Child{}, Child{}
		}, true, true},
		{"nil stream with clean exit", func(t *testing.T) (Child, Child) {
			return Child{Exit: exited(0)}, child(sandboxData(t), exited(0))
		}, true, false},
		{"empty stream", func(t *testing.T) (Child, Child) {
			return child(nil, exited(0)), child(sandboxData(t), exited(0))
		}, true, false},
		{"swapped streams", func(t *testing.T) (Child, Child) {
			return child(sandboxData(t), exited(0)), child(repairData(t), exited(0))
		}, true, true},
		{"repair stream in both slots", func(t *testing.T) (Child, Child) {
			return child(repairData(t), exited(0)), child(repairData(t), exited(0))
		}, false, true},
		{"sandbox stream in both slots", func(t *testing.T) (Child, Child) {
			return child(sandboxData(t), exited(0)), child(sandboxData(t), exited(0))
		}, true, false},
		{"concatenated streams in one slot", func(t *testing.T) (Child, Child) {
			both := bytes.Join([][]byte{repairData(t), sandboxData(t)}, nil)
			return child(both, exited(0)), child(sandboxData(t), exited(0))
		}, true, false},
	}
}

// testVerifyFacilityEventCases covers per-slot failures for missing, skipped or failed
// required tests, duplicate runs and a duplicate package pass.
func testVerifyFacilityEventCases() []testVerifyFacilityCase {
	return []testVerifyFacilityCase{
		{"repair missing required test", func(t *testing.T) (Child, Child) {
			data := encodeEvents(t, repairPackage, passingEvents(realRepair))
			return child(data, exited(0)), child(sandboxData(t), exited(0))
		}, true, false},
		{"sandbox missing required test", func(t *testing.T) (Child, Child) {
			data := encodeEvents(t, sandboxPackage, passingEvents(sandboxRefusal))
			return child(repairData(t), exited(0)), child(data, exited(0))
		}, false, true},
		{"sandbox skipped test", func(t *testing.T) (Child, Child) {
			data := encodeEvents(t, sandboxPackage, []streamEvent{
				{Action: "start"},
				{Action: "run", Test: sandboxRefusal}, {Action: "pass", Test: sandboxRefusal},
				{Action: "run", Test: sandboxPublish}, {Action: "skip", Test: sandboxPublish},
				{Action: "pass"},
			})
			return child(repairData(t), exited(0)), child(data, exited(0))
		}, false, true},
		{"sandbox failed test", func(t *testing.T) (Child, Child) {
			data := encodeEvents(t, sandboxPackage, []streamEvent{
				{Action: "start"},
				{Action: "run", Test: sandboxRefusal}, {Action: "fail", Test: sandboxRefusal},
				{Action: "fail"},
			})
			return child(repairData(t), exited(0)), child(data, exited(0))
		}, false, true},
		{"repair duplicate run", func(t *testing.T) (Child, Child) {
			data := encodeEvents(t, repairPackage, []streamEvent{
				{Action: "start"},
				{Action: "run", Test: realRepair}, {Action: "run", Test: realRepair}, {Action: "pass", Test: realRepair},
				{Action: "run", Test: rejectInit}, {Action: "pass", Test: rejectInit},
				{Action: "pass"},
			})
			return child(data, exited(0)), child(sandboxData(t), exited(0))
		}, true, false},
		{"duplicate package pass", func(t *testing.T) (Child, Child) {
			events := append(passingEvents(realRepair, rejectInit), streamEvent{Action: "pass"})
			data := encodeEvents(t, repairPackage, events)
			return child(data, exited(0)), child(sandboxData(t), exited(0))
		}, true, false},
	}
}
