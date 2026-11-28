// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

// Package facilityverify checks the structure and results of a trusted runner's
// Go test2json streams and independently reported child exits.
package facilityverify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
)

const (
	maxStreamBytes = 8 << 20
	maxEventBytes  = 256 << 10 // Includes the newline, if present.
)

// Verify checks one package's newline-delimited test2json events. expectedPackage
// must be the full import path of a supported package. All required tests must
// run and pass by exact name; only their subtests may also run.
// The caller must separately verify the child's exit and runtime provenance.
func Verify(expectedPackage string, r io.Reader) error {
	required := requiredTests(expectedPackage)
	if required == nil {
		return fmt.Errorf("unsupported expected package import path %q", expectedPackage)
	}
	if r == nil {
		return errors.New("nil test2json reader")
	}

	limited := &io.LimitedReader{R: r, N: maxStreamBytes + 1}
	reader := bufio.NewReaderSize(limited, maxEventBytes+1)
	v := verifier{required: required, tests: make(map[string]*testState)}
	var total int
	for line := 1; line <= maxStreamBytes+1; line++ {
		data, err := reader.ReadSlice('\n')
		total += len(data)
		if readErr := verifyReadCheck(line, total, data, err); readErr != nil {
			return readErr
		}
		if len(data) != 0 {
			if lineErr := verifyAcceptLine(&v, expectedPackage, line, data); lineErr != nil {
				return lineErr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return verifyFinish(&v, expectedPackage)
}

func verifyReadCheck(line, total int, data []byte, err error) error {
	if total > maxStreamBytes {
		return fmt.Errorf("line %d: stream exceeds %d bytes", line, maxStreamBytes)
	}
	if len(data) > maxEventBytes || errors.Is(err, bufio.ErrBufferFull) {
		return fmt.Errorf("line %d: event exceeds %d bytes", line, maxEventBytes)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("line %d: reading test2json: %w", line, err)
	}
	return nil
}

func verifyAcceptLine(v *verifier, expectedPackage string, line int, data []byte) error {
	e, parseErr := decodeEvent(data)
	if parseErr != nil {
		return fmt.Errorf("line %d: malformed test2json event: %w", line, parseErr)
	}
	if e.pkg != expectedPackage {
		return fmt.Errorf("line %d: event package %q, want %q", line, e.pkg, expectedPackage)
	}
	if checkErr := v.accept(e); checkErr != nil {
		return fmt.Errorf("line %d: %w", line, checkErr)
	}
	return nil
}

func verifyFinish(v *verifier, expectedPackage string) error {
	if !v.started {
		return fmt.Errorf("missing package start for %q", expectedPackage)
	}
	if !v.completed {
		return fmt.Errorf("missing package pass for %q", expectedPackage)
	}
	return nil
}

func requiredTests(pkg string) []string {
	switch pkg {
	case RepairPackage:
		return []string{"TestRunRealBubblewrapRepairAndReadback", "TestRunRejectsInitExitZeroAsVerification"}
	case SandboxPackage:
		return []string{"TestSandboxRealNetworkRefusal", "TestSandboxPublishReachesContainerPorts"}
	case OrdinaryPackage:
		return []string{OrdinaryTest}
	default:
		return nil
	}
}

const (
	OrdinaryPackage = gomanifest.EngineModulePath + "/internal/gating"
	OrdinaryTest    = "TestGoRaceRealNamespacePlanted"
)

// FixtureFilter returns the exact top-level test selection for one of the two
// offline fixture packages, RepairPackage and SandboxPackage. Any other
// package, including the host-only OrdinaryPackage, is rejected.
func FixtureFilter(pkg string) (string, error) {
	switch pkg {
	case RepairPackage, SandboxPackage:
		return "^(" + strings.Join(requiredTests(pkg), "|") + ")$", nil
	default:
		return "", fmt.Errorf("unsupported offline fixture package import path %q", pkg)
	}
}

type event struct {
	action, pkg, test, failedBuild string
}

func decodeEvent(data []byte) (event, error) {
	var e event
	if !utf8.Valid(data) {
		return e, errors.New("invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := decodeEventExpectDelim(d, '{', "expected a JSON object"); err != nil {
		return e, err
	}
	if err := decodeEventFields(d, &e); err != nil {
		return e, err
	}
	if err := decodeEventExpectDelim(d, '}', "expected end of JSON object"); err != nil {
		return e, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return e, errors.New("trailing data after JSON object")
	}
	if e.action == "" || e.pkg == "" {
		return e, errors.New("event fields Action and Package must be nonempty strings")
	}
	return e, nil
}

func decodeEventExpectDelim(d *json.Decoder, want json.Delim, msg string) error {
	tok, err := d.Token()
	if err != nil || tok != want {
		return errors.New(msg)
	}
	return nil
}

func decodeEventFields(d *json.Decoder, e *event) error {
	seen := make(map[string]bool)
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("expected a JSON field name")
		}
		if seen[key] {
			return fmt.Errorf("duplicate field %q", key)
		}
		seen[key] = true
		if err := decodeEventField(d, e, key); err != nil {
			return err
		}
	}
	return nil
}

func decodeEventField(d *json.Decoder, e *event, key string) error {
	var raw json.RawMessage
	if err := d.Decode(&raw); err != nil {
		return fmt.Errorf("field %q: %w", key, err)
	}
	dst := e.field(key)
	if dst == nil {
		return nil
	}
	if bytes.Equal(raw, []byte("null")) {
		return fmt.Errorf("field %q must not be null", key)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("field %q: %w", key, err)
	}
	return nil
}

func (e *event) field(key string) any {
	switch key {
	case "Action":
		return &e.action
	case "Package":
		return &e.pkg
	case "Test":
		return &e.test
	case "FailedBuild":
		return &e.failedBuild
	case "Output":
		return new(string)
	case "Time":
		return new(time.Time)
	case "Elapsed":
		return new(float64)
	default:
		return nil
	}
}

type phase uint8

const (
	running phase = iota
	paused
	resumed
	passed
)

type testState struct {
	phase    phase
	children int // Number of unfinished subtests, on the top-level test only.
}

type verifier struct {
	required  []string
	tests     map[string]*testState
	started   bool
	completed bool
	open      int
}

func (v *verifier) accept(e event) error {
	if err := v.acceptPreflight(e); err != nil {
		return err
	}
	if e.action == "start" {
		v.started = true
		return nil
	}
	if !v.started {
		return fmt.Errorf("event %q before package start", e.action)
	}
	// Output is not evidence of a run or pass and does not change state.
	if e.action == "output" {
		return nil
	}
	if e.action == "fail" || e.action == "skip" {
		return acceptFailure(e)
	}
	if e.test == "" {
		return v.acceptPackagePass(e)
	}
	return v.acceptTest(e)
}

func (v *verifier) acceptPreflight(e event) error {
	if v.completed {
		return fmt.Errorf("event %q after package pass", e.action)
	}
	if e.action == "start" {
		if e.test != "" {
			return fmt.Errorf("package start names test %q", e.test)
		}
		if v.started {
			return fmt.Errorf("duplicate package start")
		}
	}
	if e.failedBuild != "" {
		return fmt.Errorf("event reports failed build %q", e.failedBuild)
	}
	return nil
}

func acceptFailure(e event) error {
	if e.test == "" {
		return fmt.Errorf("package reported %s", e.action)
	}
	return fmt.Errorf("test %q reported %s", e.test, e.action)
}

func (v *verifier) acceptPackagePass(e event) error {
	if e.action != "pass" {
		return fmt.Errorf("unexpected package action %q", e.action)
	}
	for _, name := range v.required {
		if s := v.tests[name]; s == nil || s.phase != passed {
			return fmt.Errorf("premature package pass: required test %q has not run and passed", name)
		}
	}
	if v.open != 0 {
		return fmt.Errorf("premature package pass: %d unfinished test(s)", v.open)
	}
	v.completed = true
	return nil
}

func (v *verifier) acceptTest(e event) error {
	root, _, _ := strings.Cut(e.test, "/")
	if !slices.Contains(v.required, root) {
		return fmt.Errorf("unexpected test %q", e.test)
	}
	s := v.tests[e.test]
	if e.action == "run" {
		return v.acceptTestRun(e, s)
	}
	if e.action != "pause" && e.action != "cont" && e.action != "pass" {
		return fmt.Errorf("unexpected action %q for test %q", e.action, e.test)
	}
	if s == nil {
		return fmt.Errorf("test %q reported %s before run", e.test, e.action)
	}
	switch e.action {
	case "pause":
		return acceptTestPause(e, s)
	case "cont":
		return acceptTestCont(e, s)
	default:
		return v.acceptTestPass(e, s)
	}
}

func (v *verifier) acceptTestRun(e event, s *testState) error {
	if s != nil {
		return fmt.Errorf("duplicate run for test %q", e.test)
	}
	// A subtest's own name can contain slashes, so intermediate prefixes
	// need not be tests. The first component is always the top-level test.
	if root, _, sub := strings.Cut(e.test, "/"); sub {
		p := v.tests[root]
		if p == nil || (p.phase != running && p.phase != resumed) {
			return fmt.Errorf("subtest %q ran without active top-level test %q", e.test, root)
		}
		p.children++
	}
	v.tests[e.test] = &testState{phase: running}
	v.open++
	return nil
}

func acceptTestPause(e event, s *testState) error {
	if s.phase != running {
		return fmt.Errorf("out-of-order pause for test %q", e.test)
	}
	s.phase = paused
	return nil
}

func acceptTestCont(e event, s *testState) error {
	if s.phase != paused {
		return fmt.Errorf("out-of-order cont for test %q", e.test)
	}
	s.phase = resumed
	return nil
}

func (v *verifier) acceptTestPass(e event, s *testState) error {
	if s.phase == passed {
		return fmt.Errorf("duplicate pass for test %q", e.test)
	}
	if s.phase == paused {
		return fmt.Errorf("test %q passed while paused", e.test)
	}
	if s.children != 0 {
		return fmt.Errorf("test %q passed with %d unfinished subtest(s)", e.test, s.children)
	}
	s.phase = passed
	v.open--
	if root, _, sub := strings.Cut(e.test, "/"); sub {
		v.tests[root].children--
	}
	return nil
}
