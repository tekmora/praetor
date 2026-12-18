package clientsetup

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/clientid"
	"github.com/cordanaLLM/praetor/internal/clientjson"
)

// testCheckout is a host-native absolute checkout path: "/work/controller-checkout" on POSIX,
// "C:\work\controller-checkout" on Windows, where the POSIX spelling is not absolute and the
// planner refuses it (hostAbsolute, hostpath_test.go).
var testCheckout = hostAbsolute("work", "controller-checkout")

// jsonString encodes value as one JSON string with the encoder the planner uses, so an
// expected document carries the escapes of a host path (a Windows backslash is "\\" there).
func jsonString(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode %q: %v", value, err)
	}
	return string(encoded)
}

// envOf decodes the environment member of a settings candidate.
func envOf(t *testing.T, content []byte) map[string]string {
	t.Helper()
	var root map[string]jsontext.Value
	if err := json.Unmarshal(content, &root); err != nil {
		t.Fatalf("candidate is not strict JSON: %v: %s", err, content)
	}
	var env map[string]string
	if err := json.Unmarshal(root["env"], &env); err != nil {
		t.Fatalf("env member is not a string map: %v: %s", err, content)
	}
	return env
}

// TestPlanControllerEnv_Positive_WritesVariableAndKeepsForeignKeys verifies that the variable
// lands in the env object of a settings file, with every other member, variable and byte kept.
func TestPlanControllerEnv_Positive_WritesVariableAndKeepsForeignKeys(t *testing.T) {
	existing := []byte("{\n  \"theme\": \"dark\",\n  \"env\": {\"API_TIMEOUT_MS\": \"1200000\"},\n  \"permissions\": {\"allow\": [\"Bash(git status)\"], \"big\": 9007199254740993}\n}\n")
	plan, err := PlanControllerEnv(t.Context(), Claude, existing, testCheckout)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Changed || plan.Mode != "environment" || plan.RelativePath != "settings.json" || plan.SourceSHA256 != digest(existing) {
		t.Fatalf("unexpected plan metadata: %+v", plan)
	}
	env := envOf(t, plan.Content)
	if env[ControllerEnvName] != testCheckout || env["API_TIMEOUT_MS"] != "1200000" || len(env) != 2 {
		t.Fatalf("env = %v", env)
	}
	for _, kept := range []string{`"theme": "dark"`, `"big": 9007199254740993`, `"allow": ["Bash(git status)"]`} {
		if !bytes.Contains(plan.Content, []byte(kept)) {
			t.Errorf("foreign setting %q changed: %s", kept, plan.Content)
		}
	}
}

// TestPlanControllerEnv_Positive_SecondRunIsByteIdentical verifies idempotence: planning over
// the candidate of a first run changes nothing and returns the same bytes.
func TestPlanControllerEnv_Positive_SecondRunIsByteIdentical(t *testing.T) {
	for name, existing := range map[string][]byte{
		"absent":      nil,
		"empty root":  []byte(`{}`),
		"other keys":  []byte(`{"theme":"dark"}`),
		"empty env":   []byte(`{"env":{}}`),
		"foreign env": []byte(`{"env":{"A":"1"}}`),
	} {
		first, err := PlanControllerEnv(t.Context(), Claude, existing, testCheckout)
		if err != nil || !first.Changed {
			t.Fatalf("%s: first run = %+v, %v", name, first, err)
		}
		second, err := PlanControllerEnv(t.Context(), Claude, first.Content, testCheckout)
		if err != nil || second.Changed || !bytes.Equal(second.Content, first.Content) || len(second.Added) != 0 {
			t.Errorf("%s: second run changed %q to %q (changed=%v, err=%v)", name, first.Content, second.Content, second.Changed, err)
		}
	}
}

// TestPlanControllerEnv_Positive_ReplacesStaleValueOnly verifies that a different value of the
// variable is replaced where it stands and nothing else moves.
func TestPlanControllerEnv_Positive_ReplacesStaleValueOnly(t *testing.T) {
	existing := []byte(`{"env":{"A":"1","` + ControllerEnvName + `":` + jsonString(t, hostAbsolute("old", "checkout")) + `,"B":"2"},"model":"x"}`)
	plan, err := PlanControllerEnv(t.Context(), Claude, existing, testCheckout)
	if err != nil || !plan.Changed {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	want := `{"env":{"A":"1","` + ControllerEnvName + `":` + jsonString(t, testCheckout) + `,"B":"2"},"model":"x"}`
	if string(plan.Content) != want {
		t.Errorf("content = %s, want %s", plan.Content, want)
	}
}

// TestPlanControllerEnv_Negative_UnsupportedClientsNameTheirFinding verifies that a client with
// no documented user-level environment setting is refused with ErrEnvUnsupported and its
// reason, never planned through another channel.
func TestPlanControllerEnv_Negative_UnsupportedClientsNameTheirFinding(t *testing.T) {
	for _, row := range ControllerEnvSupports() {
		if row.Supported {
			continue
		}
		plan, err := PlanControllerEnv(t.Context(), row.Client, nil, testCheckout)
		if plan != nil || !errors.Is(err, ErrEnvUnsupported) || !strings.Contains(err.Error(), string(row.Client)) || !strings.Contains(err.Error(), row.Detail) {
			t.Errorf("%s: plan = %v, err = %v; want ErrEnvUnsupported naming the client and finding", row.Client, plan, err)
		}
	}
	if plan, err := PlanControllerEnv(t.Context(), Client("unknown"), nil, testCheckout); plan != nil || err == nil || errors.Is(err, ErrEnvUnsupported) {
		t.Errorf("unknown client: plan = %v, err = %v; want a plain adapter error", plan, err)
	}
}

// TestPlanControllerEnv_Negative_RefusesUnsafeInputs verifies the fail-closed inputs: a
// checkout that is not a clean absolute literal, settings that are not strict JSON, an env
// member that is not an object, and a settings file over the bound.
func TestPlanControllerEnv_Negative_RefusesUnsafeInputs(t *testing.T) {
	cases := map[string]struct {
		existing []byte
		checkout string
	}{
		"relative checkout":     {nil, "praetor"},
		"empty checkout":        {nil, ""},
		"unclean checkout":      {nil, hostAbsoluteUnclean("work", "..", "controller")},
		"interpolated":          {nil, hostAbsolute("work", "$HOME", "controller")},
		"jsonc comment":         {[]byte("{\n// note\n\"env\":{}}"), testCheckout},
		"trailing comma":        {[]byte(`{"env":{},}`), testCheckout},
		"duplicate env":         {[]byte(`{"env":{},"env":{}}`), testCheckout},
		"array root":            {[]byte(`[]`), testCheckout},
		"env array":             {[]byte(`{"env":[]}`), testCheckout},
		"env null":              {[]byte(`{"env":null}`), testCheckout},
		"duplicate variable":    {[]byte(`{"env":{"` + ControllerEnvName + `":"a","` + ControllerEnvName + `":"b"}}`), testCheckout},
		"over the config bound": {bytes.Repeat([]byte(" "), MaxConfigBytes+1), testCheckout},
	}
	for name, tc := range cases {
		if plan, err := PlanControllerEnv(t.Context(), Claude, tc.existing, tc.checkout); plan != nil || err == nil {
			t.Errorf("%s: plan = %v, err = %v; want a refusal", name, plan, err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, existing := range [][]byte{nil, []byte(`{}`)} {
		if plan, err := PlanControllerEnv(cancelled, Claude, existing, testCheckout); plan != nil || err == nil {
			t.Errorf("cancelled context over %q: plan = %v, err = %v; want an error", existing, plan, err)
		}
	}
}

// TestPlanControllerEnv_Boundary_ExistingShapes covers the smallest and the awkward inputs:
// a zero-byte or blank file is a new file, escapes in the value survive, and the candidate
// stays strict JSON a second parser accepts.
func TestPlanControllerEnv_Boundary_ExistingShapes(t *testing.T) {
	for name, existing := range map[string][]byte{"nil": nil, "empty": {}, "blank": []byte(" \n\t ")} {
		plan, err := PlanControllerEnv(t.Context(), Claude, existing, testCheckout)
		if err != nil || !plan.Changed || envOf(t, plan.Content)[ControllerEnvName] != testCheckout {
			t.Errorf("%s: plan = %+v, %v", name, plan, err)
		}
	}
	plan, err := PlanControllerEnv(t.Context(), Claude, []byte(`{"a":1}`), testCheckout)
	if err != nil || envOf(t, plan.Content)[ControllerEnvName] != testCheckout || !bytes.Contains(plan.Content, []byte(jsonString(t, testCheckout))) {
		t.Fatalf("host path value: plan = %+v, %v", plan, err)
	}
	if err := clientjson.Validate(t.Context(), plan.Content); err != nil {
		t.Errorf("candidate is not strict JSON: %v", err)
	}
}

// TestPlanControllerEnv_Boundary_PosixFileNameCharactersEscape verifies that a double quote and
// a backslash inside a checkout path survive the JSON escape. Both are legal POSIX file name
// characters; Windows allows neither as part of a name (the backslash is its separator, which
// every other case already round-trips), so the case skips there.
func TestPlanControllerEnv_Boundary_PosixFileNameCharactersEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(`a double quote is not a Windows file name character and a backslash is its separator, so the POSIX file name spelling has no Windows counterpart`)
	}
	quoted := hostAbsoluteUnclean("work", `"quoted" \back`)
	plan, err := PlanControllerEnv(t.Context(), Claude, []byte(`{"a":1}`), quoted)
	if err != nil || envOf(t, plan.Content)[ControllerEnvName] != quoted {
		t.Fatalf("escaped value: plan = %+v, %v", plan, err)
	}
	if err := clientjson.Validate(t.Context(), plan.Content); err != nil {
		t.Errorf("candidate is not strict JSON: %v", err)
	}
}

// TestPlanControllerEnv_Negative_RootCheckoutRefused verifies that the POSIX filesystem root is
// refused as a checkout. util.CleanAbsoluteLiteral compares against the bare separator, so a
// Windows volume root such as C:\ is outside what it refuses; the case skips there.
func TestPlanControllerEnv_Negative_RootCheckoutRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(`util.CleanAbsoluteLiteral refuses only the bare separator, not a volume root such as C:\`)
	}
	if plan, err := PlanControllerEnv(t.Context(), Claude, nil, string(filepath.Separator)); plan != nil || err == nil {
		t.Errorf("root checkout: plan = %v, err = %v; want a refusal", plan, err)
	}
}

// paddedSettings returns a strict JSON settings object of exactly size bytes with no env member.
func paddedSettings(size int) []byte {
	const frame = `{"pad":""}`
	return []byte(`{"pad":"` + strings.Repeat("x", size-len(frame)) + `"}`)
}

// TestPlanControllerEnv_Boundary_CandidateStaysWithinInputLimit verifies that a plan never
// returns a candidate the next run would refuse as input: a candidate of exactly MaxConfigBytes
// is planned and a second plan over it returns the same bytes unchanged, one byte more is
// refused, and so is a file at the input limit that has no env member to start from.
func TestPlanControllerEnv_Boundary_CandidateStaysWithinInputLimit(t *testing.T) {
	probe, err := PlanControllerEnv(t.Context(), Claude, paddedSettings(64), testCheckout)
	if err != nil {
		t.Fatal(err)
	}
	growth := len(probe.Content) - 64
	fits, err := PlanControllerEnv(t.Context(), Claude, paddedSettings(MaxConfigBytes-growth), testCheckout)
	if err != nil || len(fits.Content) != MaxConfigBytes {
		t.Fatalf("candidate of exactly %d bytes: err = %v", MaxConfigBytes, err)
	}
	again, err := PlanControllerEnv(t.Context(), Claude, fits.Content, testCheckout)
	if err != nil || again.Changed || !bytes.Equal(again.Content, fits.Content) {
		t.Errorf("second plan over the limit-sized candidate: err = %v; want the same bytes unchanged", err)
	}
	for name, existing := range map[string][]byte{
		"candidate one byte over the limit": paddedSettings(MaxConfigBytes - growth + 1),
		"input at the limit, no env member": paddedSettings(MaxConfigBytes),
	} {
		if plan, err := PlanControllerEnv(t.Context(), Claude, existing, testCheckout); err == nil {
			t.Errorf("%s: planned a candidate of %d bytes (input %d); want a refusal", name, len(plan.Content), len(existing))
		}
	}
}

// TestControllerEnvSupports_Boundary_OneRowPerKnownClient verifies the table has exactly one
// complete row per known client, in clientid.Known() order, that supported rows name a file and
// a member and unsupported rows neither, and that the claude row is the only supported one.
func TestControllerEnvSupports_Boundary_OneRowPerKnownClient(t *testing.T) {
	rows := ControllerEnvSupports()
	known := clientid.Known()
	if len(rows) != len(known) {
		t.Fatalf("rows = %d, known clients = %d", len(rows), len(known))
	}
	supported := []Client{}
	for i, row := range rows {
		assertEnvSupportRow(t, row, known[i])
		if row.Supported {
			supported = append(supported, row.Client)
		}
	}
	if len(supported) != 1 || supported[0] != Claude {
		t.Errorf("supported clients = %v, want only claude", supported)
	}
	if _, ok := ControllerEnvSupportFor(Client("unknown")); ok {
		t.Error("unknown client has a row")
	}
}

// assertEnvSupportRow checks one table row: its client, a finding and a source, the file and
// member of a supported row only, and that ControllerEnvSupportFor returns the same row.
func assertEnvSupportRow(t *testing.T, row EnvSupport, want clientid.ID) {
	t.Helper()
	if row.Client != want || row.Detail == "" || row.Source == "" {
		t.Errorf("row = %+v; want client %s with a finding and a source", row, want)
	}
	if hasLocation := row.File != "" && row.Member != ""; row.Supported != hasLocation || !row.Supported && (row.File != "" || row.Member != "") {
		t.Errorf("%s: supported=%v file=%q member=%q disagree", row.Client, row.Supported, row.File, row.Member)
	}
	if again, ok := ControllerEnvSupportFor(row.Client); !ok || again != row {
		t.Errorf("%s: ControllerEnvSupportFor = %+v, %v", row.Client, again, ok)
	}
}
