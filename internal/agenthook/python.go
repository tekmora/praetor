package agenthook

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The two checkpoint evaluators stay Python after H4 (3.3 of the rollout spec); this file is
// their Go-side caller. It resolves an interpreter from the operator's candidate list, runs
// `.config/lefthook/scripts/{checkpoint,checkpoint_scope}.py` directly (no Lefthook hop), and
// reads back the marker line each script already prints for its one existing caller, the
// Lefthook job. Neither script changes: the marker contract in checkpoint.py's own adapter
// (`.config/agent/hooks/checkpoint.py`, deleted in H4) is replicated here because Go is now
// the caller that contract was written for.

// checkpointScriptDir is where an adopted repository vendors the two evaluators.
const checkpointScriptDir = ".config/lefthook/scripts"

// checkpointOutputLimit mirrors the Python scripts' own LIMIT (1 MiB).
const checkpointOutputLimit = 1 << 20

// Marker lines the scripts print on stdout; see checkpoint.py's MARKER and
// checkpoint_scope.py's PASSED.
const (
	checkpointResultMarker = "PRAETOR_CHECKPOINT_RESULT="
	checkpointScopeMarker  = "PRAETOR_CHECKPOINT_SCOPE_OK"
)

// ErrNoInterpreter reports that no candidate in the search order resolved on this host.
var ErrNoInterpreter = errors.New("no Python interpreter")

// ResolveInterpreter tries each candidate's command in order and returns the first one that
// resolves, with its own literal arguments appended ahead of the caller's. getenv is injected,
// as every other environment read in this package, so resolution never touches process state
// itself and a test can point PATH at a directory of stub executables.
func ResolveInterpreter(getenv func(string) string, candidates [][]string) ([]string, error) {
	if getenv == nil {
		return nil, errors.New("interpreter resolution requires an environment reader")
	}
	for _, candidate := range candidates {
		if len(candidate) == 0 {
			continue
		}
		path, err := lookPath(getenv, candidate[0])
		if err != nil {
			continue
		}
		argv := append([]string{path}, candidate[1:]...)
		return argv, nil
	}
	return nil, ErrNoInterpreter
}

// lookPath resolves name against the injected PATH, mirroring os/exec.LookPath's rule that a
// name already containing a separator is used as-is, without reading the real process
// environment (Getenv is the one source of truth here, as in policy.go's Environment check).
func lookPath(getenv func(string) string, name string) (string, error) {
	if strings.ContainsRune(name, os.PathSeparator) {
		return tryExecutable(getenv, name)
	}
	for _, dir := range filepath.SplitList(getenv("PATH")) {
		if dir == "" {
			dir = "."
		}
		if path, err := tryExecutable(getenv, filepath.Join(dir, name)); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s: %w", name, ErrNoInterpreter)
}

func tryExecutable(getenv func(string) string, path string) (string, error) {
	if runtime.GOOS == "windows" {
		return windowsExecutable(getenv, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s is not an executable regular file", path)
	}
	return path, nil
}

// windowsExecutable matches CreateProcess's own PATHEXT search: an exact match against a
// listed extension, or the first listed extension that exists. Untested on this leg (HISS-21):
// the runner is Linux; the logic is exercised by TestResolveInterpreter's injected-PATH cases
// on every OS, PATHEXT matching itself only by a Windows CI leg.
func windowsExecutable(getenv func(string) string, path string) (string, error) {
	if ext := filepath.Ext(path); ext != "" && hasPathExt(getenv, ext) {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	for _, ext := range pathExtList(getenv) {
		if info, err := os.Stat(path + ext); err == nil && !info.IsDir() {
			return path + ext, nil
		}
	}
	return "", fmt.Errorf("%s: no matching executable extension", path)
}

func pathExtList(getenv func(string) string) []string {
	raw := getenv("PATHEXT")
	if raw == "" {
		raw = ".COM;.EXE;.BAT;.CMD"
	}
	list := make([]string, 0, 4)
	for _, ext := range strings.Split(raw, ";") {
		if ext != "" {
			list = append(list, ext)
		}
	}
	return list
}

func hasPathExt(getenv func(string) string, ext string) bool {
	for _, candidate := range pathExtList(getenv) {
		if strings.EqualFold(candidate, ext) {
			return true
		}
	}
	return false
}

// checkpointScript is the absolute path of one evaluator script vendored under a governed
// repository root.
func checkpointScript(root, name string) string {
	return filepath.Join(root, checkpointScriptDir, name)
}

// runInterpreter executes argv (a resolved interpreter plus the candidate's own arguments)
// against script and scriptArgs, in dir, with stdin delivered verbatim when non-empty. -B (no
// .pyc writes) is always passed, matching every existing Lefthook job registration for these
// two scripts.
func runInterpreter(ctx context.Context, argv []string, dir, script string, scriptArgs []string, stdin []byte) (util.CommandBytes, error) {
	args := make([]string, 0, len(argv)-1+2+len(scriptArgs))
	args = append(args, argv[1:]...)
	args = append(args, "-B", script)
	args = append(args, scriptArgs...)
	if len(stdin) > 0 {
		var err error
		ctx, err = util.WithCommandStdin(ctx, stdin)
		if err != nil {
			return util.CommandBytes{}, err
		}
	}
	return util.RunCommandBytes(ctx, dir, argv[0], checkpointOutputLimit, args...)
}

// extractMarker finds the exactly-one stdout line starting with marker, matching the
// contract the Python adapter enforced on the Lefthook job's output ("shared checkpoint job
// returned no unique execution result"). Zero or more than one match is an error: this is
// what "missing or duplicate marker denies" means in the H2 test table.
func extractMarker(stdout []byte, marker string) (string, error) {
	found, count := "", 0
	for _, line := range strings.Split(string(stdout), "\n") {
		// A Windows interpreter writes text-mode stdout with CRLF line ends; the value ends
		// before the CR, or a hex session hash fails to decode (HISS-21).
		line = strings.TrimSuffix(line, "\r")
		if rest, ok := strings.CutPrefix(line, marker); ok {
			count++
			found = rest
		}
	}
	if count != 1 {
		return "", fmt.Errorf("expected exactly one %s line, found %d", strings.TrimSuffix(marker, "="), count)
	}
	return found, nil
}

// checkpointReport is the subset of checkpoint.py's JSON result this evaluator reads. Shape
// validation replicates `.config/agent/hooks/checkpoint.py:checkpoint()`'s checks (schema
// version, due implies actions); Go is now that function's caller.
type checkpointReport struct {
	SchemaVersion int      `json:"schema_version"`
	Enabled       bool     `json:"enabled"`
	Due           bool     `json:"due"`
	Actions       []string `json:"actions"`
	Error         string   `json:"error"`
}

func decodeCheckpointReport(data string) (checkpointReport, error) {
	var report checkpointReport
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		return checkpointReport{}, fmt.Errorf("checkpoint result: %w", err)
	}
	if report.SchemaVersion != 1 {
		return checkpointReport{}, errors.New("checkpoint result requires schema_version 1")
	}
	if report.Error != "" {
		return checkpointReport{}, fmt.Errorf("checkpoint evaluator: %s", report.Error)
	}
	if report.Due && len(report.Actions) == 0 {
		return checkpointReport{}, errors.New("due checkpoint has no actionable disposition")
	}
	return report, nil
}

// checkpointRefreshCommand is the command named when the adopted checkpoint evaluator lacks
// --prepare-session support.
const checkpointRefreshCommand = "praetorctl adopt --lock-source-root=REVIEWED_PRAETOR_CHECKOUT"

// checkpointInspectBudget bounds the read of the adopted checkpoint script.
const checkpointInspectBudget = 5 * time.Second

// checkpointPrepareSessionArg and checkpointPrepareSessionArgSingle are the exact argparse
// definitions accepted by the allow-list check for --prepare-session support.
const (
	checkpointPrepareSessionArg       = `parser.add_argument("--prepare-session", action="store_true")`
	checkpointPrepareSessionArgSingle = `parser.add_argument('--prepare-session', action='store_true')`
)

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func checkpointRefreshError(script string) error {
	return fmt.Errorf("%s lacks --prepare-session; run %s to refresh", script, checkpointRefreshCommand)
}

func checkpointSupportsPrepareSession(data []byte) bool {
	text := string(data)
	return strings.Contains(text, checkpointPrepareSessionArg) ||
		strings.Contains(text, checkpointPrepareSessionArgSingle)
}

func readAdoptedScript(ctx context.Context, path string) (data []byte, err error) {
	inspectCtx, cancel := context.WithTimeout(ctx, checkpointInspectBudget)
	defer cancel()
	if err := inspectCtx.Err(); err != nil {
		return nil, err
	}
	// #nosec G304 -- path is the adopted evaluator script inside the governed repository.
	file, openErr := os.Open(path)
	if openErr != nil {
		return nil, openErr
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	data, readErr := io.ReadAll(io.LimitReader(contextReader{ctx: inspectCtx, reader: file}, checkpointOutputLimit+1))
	if readErr != nil {
		return nil, readErr
	}
	if len(data) > checkpointOutputLimit {
		return nil, util.ErrFileTooLarge
	}
	return data, inspectCtx.Err()
}

func verifyCheckpointEvaluator(ctx context.Context, script string) error {
	data, err := readAdoptedScript(ctx, script)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return err
		}
		return checkpointRefreshError(script)
	}
	if !checkpointSupportsPrepareSession(data) {
		return checkpointRefreshError(script)
	}
	return nil
}

// checkpointFailureReason retains bounded stderr and the evaluator's result error on
// failure, naming empty diagnostics; otherwise it prefers trimmed stderr over the marker error.
func checkpointFailureReason(runErr, markerErr error, result util.CommandBytes) string {
	if runErr != nil {
		reason := util.CommandDiagnostic(runErr, result.Stderr).Error()
		line, err := extractMarker(result.Stdout, checkpointResultMarker)
		var report checkpointReport
		switch {
		case err != nil && !strings.Contains(string(result.Stdout), checkpointResultMarker):
			reason += "; no checkpoint result marker"
		case err != nil:
			reason += "; no unique checkpoint result marker"
		case strings.TrimSpace(line) == "":
			reason += "; checkpoint result marker empty"
		case json.Unmarshal([]byte(line), &report) != nil:
			reason += "; checkpoint result JSON invalid"
		case report.Error != "":
			reason += "; checkpoint evaluator: " + util.TruncateExcerpt(report.Error, util.MaxErrorBodyBytes)
		default:
			reason += "; checkpoint evaluator error empty"
		}
		if strings.TrimSpace(string(result.Stderr)) == "" {
			reason += "; stderr empty"
		}
		return reason
	}
	if stderr := strings.TrimSpace(string(result.Stderr)); stderr != "" {
		return stderr
	}
	return markerErr.Error()
}

// checkpointBudgetEnv passes the remaining stop-step deadline in seconds to checkpoint.py,
// which bounds its stop HookBudget to min(granted, 30 s) minus a small exit margin
// (engine-stop-checkpoint-timeout-20261206).
const checkpointBudgetEnv = "PRAETOR_CHECKPOINT_BUDGET"

// checkpointBudgetValue formats the remaining context deadline in seconds for stop
// checkpoint evaluation, or empty when non-stop or unbounded (engine-stop-checkpoint-timeout-20261206).
func checkpointBudgetValue(ctx context.Context, event string) string {
	if event != "stop" {
		return ""
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return ""
	}
	remaining := max(0.0, time.Until(deadline).Seconds())
	return strconv.FormatFloat(remaining, 'f', 3, 64)
}

// hasUnrecognizedArguments reports whether stdout or stderr carries an argparse flag error
// (engine-stop-checkpoint-timeout-20261206).
func hasUnrecognizedArguments(result util.CommandBytes) bool {
	return strings.Contains(string(result.Stderr), "unrecognized arguments") ||
		strings.Contains(string(result.Stdout), "unrecognized arguments")
}

// parsePreparedSessionHash extracts and validates the prepared session hash from
// checkpoint.py stdout (engine-stop-checkpoint-timeout-20261206).
func parsePreparedSessionHash(script string, result util.CommandBytes, runErr error) (string, error) {
	line, markerErr := extractMarker(result.Stdout, "PRAETOR_CHECKPOINT_SESSION=")
	if runErr != nil || markerErr != nil {
		if hasUnrecognizedArguments(result) {
			return "", fmt.Errorf("checkpoint session preparation: %w", checkpointRefreshError(script))
		}
		return "", fmt.Errorf("checkpoint session preparation: %s", checkpointFailureReason(runErr, markerErr, result))
	}
	decoded, err := hex.DecodeString(line)
	if err != nil || len(decoded) != 8 || line != strings.ToLower(line) {
		return "", errors.New("checkpoint session preparation returned an invalid hash")
	}
	return line, nil
}

// prepareCheckpointSessionHash runs checkpoint.py --prepare-session when a conversation ID
// is present and validates the returned 16-hex-char session hash (engine-stop-checkpoint-timeout-20261206).
func prepareCheckpointSessionHash(ctx context.Context, argv []string, root, event string, canonical Canonical) (string, error) {
	if strings.TrimFunc(canonical.ConversationID, isPythonSpace) == "" {
		return "", nil
	}
	script := checkpointScript(root, "checkpoint.py")
	if err := verifyCheckpointEvaluator(ctx, script); err != nil {
		return "", fmt.Errorf("checkpoint session preparation: %w", err)
	}
	payload, err := json.Marshal(map[string]any{
		"session_id": canonical.ConversationID, "tool_name": canonical.Tool,
		"tool_input": canonical.CheckpointInput,
	})
	if err != nil {
		return "", fmt.Errorf("checkpoint session payload: %w", err)
	}
	result, runErr := runInterpreter(ctx, argv, root, script,
		[]string{"--event", event, "--prepare-session"}, payload)
	return parsePreparedSessionHash(script, result, runErr)
}

// checkpointSessionContext reuses the Python ownership recorder and passes only its hash
// and any stop deadline budget to the evaluator. InheritedEnvironment retains the canonical
// Git-variable scrub.
func checkpointSessionContext(ctx context.Context, argv []string, root, event string, canonical Canonical) (context.Context, error) {
	hash, err := prepareCheckpointSessionHash(ctx, argv, root, event, canonical)
	if err != nil {
		return nil, err
	}
	return util.WithCommandEnvironment(ctx, util.InheritedEnvironment([]string{
		"PRAETOR_CHECKPOINT_SESSION=" + hash,
		checkpointBudgetEnv + "=" + checkpointBudgetValue(ctx, event),
	}))
}
