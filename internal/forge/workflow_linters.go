// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// maxLinterCandidates bounds the linters checked by one measurement (HISS-02).
const maxLinterCandidates = 64

// maxMakePrereqDepth bounds the recursion depth when following Makefile target prerequisites (HISS-02).
const maxMakePrereqDepth = 4

// maxMakeTargets bounds the total Makefile targets visited during one expansion (HISS-02).
const maxMakeTargets = 64

// maxLogicalLines bounds the logical lines parsed from one Makefile (HISS-02).
const maxLogicalLines = 4096

// WorkflowLinters records the evidence for the declared-linter audit from one workflow scan.
type WorkflowLinters struct {
	Present       map[string]bool
	HookRuns      []HookRun
	GitleaksFault *FaultyGitleaksStep
}

type linterScan struct {
	WorkflowLinters
	candidates   []config.DeclaredLinter
	makeTargets  map[string]*makeTargetDef
	pkgCache     *packageScriptsCache
	golangciRuns bool
}

// MeasureWorkflowLinters reads each workflow once. A binding step can run a declared
// linter directly, through a runner or recipe, or through a mode-specific equivalent.
// Hook runs are returned for the caller to resolve against the repository's hook files.
func MeasureWorkflowLinters(ctx context.Context, repoPath string, candidates []config.DeclaredLinter) (WorkflowLinters, error) {
	if ctx == nil {
		return WorkflowLinters{}, errors.New("measure workflow linters requires a context")
	}
	if err := ctx.Err(); err != nil {
		return WorkflowLinters{}, err
	}
	if len(candidates) == 0 {
		return WorkflowLinters{Present: make(map[string]bool)}, nil
	}
	if len(candidates) > maxLinterCandidates {
		return WorkflowLinters{}, fmt.Errorf("linter candidates count exceeds %d", maxLinterCandidates)
	}
	files, err := readWorkflowFiles(ctx, repoPath)
	if err != nil {
		return WorkflowLinters{}, err
	}
	scan := linterScan{
		WorkflowLinters: WorkflowLinters{Present: make(map[string]bool, len(candidates))},
		candidates:      candidates,
		makeTargets:     readRootMakefile(ctx, repoPath),
		pkgCache:        newPackageScriptsCache(),
	}
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		if err := scan.scanWorkflow(ctx, repoPath, files[i]); err != nil {
			return WorkflowLinters{}, err
		}
	}
	if scan.golangciRuns {
		scan.applyGolangciPresent(ctx, repoPath)
	}
	return scan.WorkflowLinters, nil
}

// scanWorkflow shares one parsed document across all checks, visiting jobs in ID order.
func (scan *linterScan) scanWorkflow(ctx context.Context, repoPath string, file workflowFile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	spec, err := ghworkflow.Parse(file.Data)
	if err != nil {
		return fmt.Errorf("workflow %s: %w", file.Name, err)
	}
	ids := ghworkflow.SortedJobIDs(spec.Jobs)
	for i := 0; i < len(ids) && i < ghworkflow.MaxJobsPerFile; i++ {
		job := spec.Jobs[ids[i]]
		if !BindingWorkflowRun(job.If, job.ContinueOnError) {
			continue
		}
		if err := scan.scanJobSteps(ctx, repoPath, file.Name, job); err != nil {
			return err
		}
	}
	return nil
}

// BindingWorkflowRun reports whether a job or step can run and its failure counts.
func BindingWorkflowRun(condition, continueOnError string) bool {
	return !ghworkflow.NeverRuns(condition) && !advisoryJob(continueOnError)
}

// applyGolangciPresent credits enabled sublinters only after a golangci-lint invocation.
func (scan *linterScan) applyGolangciPresent(ctx context.Context, repoPath string) {
	enabled, ok := readGolangciConfig(ctx, repoPath)
	if !ok {
		return
	}
	for _, candidate := range scan.candidates {
		if enabled[strings.ToLower(candidate.Name)] {
			scan.Present[candidate.Name] = true
		}
	}
}

// scanJobSteps shares each binding step's commands with the hook and Gitleaks checks.
func (scan *linterScan) scanJobSteps(ctx context.Context, repoPath, name string, job ghworkflow.Job) error {
	for i := 0; i < len(job.Steps) && i < ghworkflow.MaxStepsPerJob; i++ {
		step := job.Steps[i]
		if !BindingWorkflowRun(step.If, step.ContinueOnError) {
			continue
		}
		commands := linterCommands(step.Run)
		scan.recordHookRuns(step, commands)
		if len(scan.HookRuns) > maxHookRuns {
			return fmt.Errorf("workflows run the hook runner in more than %d steps", maxHookRuns)
		}
		if scan.GitleaksFault == nil && slices.ContainsFunc(commands, isGitleaksHistoryScanWithoutMinusM) {
			scan.GitleaksFault = &FaultyGitleaksStep{WorkflowPath: ghworkflow.Dir + "/" + name, StepName: step.Name, StepIndex: i + 1}
		}
		scripts := scan.pkgCache.get(ctx, repoPath, step.WorkingDirectory)
		scan.scanSingleStep(ctx, step, commands, scripts)
	}
	return nil
}

// scanSingleStep records each declaration once, under its original exception key.
func (scan *linterScan) scanSingleStep(ctx context.Context, step ghworkflow.Step, commands []shellCommand, scripts map[string]string) {
	if !scan.golangciRuns && stepRunsTool(ctx, step, commands, config.DeclaredLinter{Name: "golangci-lint"}, scan.makeTargets, scripts) {
		scan.golangciRuns = true
	}
	for _, candidate := range scan.candidates {
		if !scan.Present[candidate.Name] && stepRunsTool(ctx, step, commands, candidate, scan.makeTargets, scripts) {
			scan.Present[candidate.Name] = true
		}
	}
}

// stepRunsTool checks the action inputs or the commands of one binding step.
func stepRunsTool(ctx context.Context, step ghworkflow.Step, commands []shellCommand, tool config.DeclaredLinter, makeTargets map[string]*makeTargetDef, pkgScripts map[string]string) bool {
	if step.Uses != "" && actionRunsLinter(step, tool) {
		return true
	}
	return scriptRunsTool(ctx, commands, tool, makeTargets, pkgScripts)
}

// actionRunsLinter requires the exact action and both inputs for an equivalent.
func actionRunsLinter(step ghworkflow.Step, tool config.DeclaredLinter) bool {
	if stepActionRunsTool(step.Uses, tool.Name) {
		return true
	}
	action := actionPath(step.Uses)
	for _, eq := range tool.Equivalents {
		if action == eq.Action && stepInput(step, eq.ModeInput) == eq.Mode && stepInput(step, "exit-code") == eq.ExitCode {
			return true
		}
	}
	return false
}

// stepActionRunsTool reports whether step's uses: names tool as a dash-separated word in its repository name.
func stepActionRunsTool(uses, tool string) bool {
	action := strings.TrimPrefix(uses, "docker://")
	action, _, _ = strings.Cut(action, "@")
	parts := strings.Split(action, "/")
	var repo string
	switch {
	case len(parts) >= 2 && parts[0] != "." && parts[0] != "":
		repo = parts[1]
	case len(parts) >= 2:
		repo = parts[len(parts)-1]
	case len(parts) == 1:
		repo = parts[0]
	default:
		return false
	}
	repo, _, _ = strings.Cut(repo, ":")
	return matchesDashWord(strings.ToLower(repo), strings.ToLower(tool))
}

func matchesDashWord(s, t string) bool {
	if s == t {
		return true
	}
	return strings.HasPrefix(s, t+"-") || strings.HasSuffix(s, "-"+t) || strings.Contains(s, "-"+t+"-")
}

// linterCommands parses a run block once for the linter, hook and history checks.
func linterCommands(run string) []shellCommand {
	if run == "" {
		return nil
	}
	fields, err := scriptFields(run)
	if err != nil {
		return nil
	}
	words := scriptCommands(fields)
	commands := make([]shellCommand, len(words))
	for i := 0; i < len(words) && i < maxRunScriptFields; i++ {
		commands[i] = parseShellCommand(words[i])
	}
	return commands
}

// scriptRunsTool matches a declaration against the parsed commands of a step or hook.
func scriptRunsTool(ctx context.Context, commands []shellCommand, tool config.DeclaredLinter, makeTargets map[string]*makeTargetDef, pkgScripts map[string]string) bool {
	tool.Name = strings.ToLower(tool.Name)
	for i := 0; i < len(commands) && i < maxRunScriptFields; i++ {
		if commandRunsTool(ctx, commands[i], tool, makeTargets, pkgScripts) {
			return true
		}
	}
	return false
}

// programArgs keeps the arguments attached to the invocation that established the program.
func programArgs(cmd shellCommand, program string) ([]string, bool) {
	if cmd.program == program {
		return cmd.args, true
	}
	if cmd.program == "docker" || cmd.program == "podman" {
		return containerToolArgs(cmd.args, program)
	}
	return nil, false
}

// directProgramRunsTool checks equivalents only when the program arguments are known.
func directProgramRunsTool(cmd shellCommand, tool config.DeclaredLinter, pkgScripts map[string]string) bool {
	if _, ok := programArgs(cmd, tool.Name); ok {
		return true
	}
	for _, eq := range tool.Equivalents {
		if args, ok := programArgs(cmd, eq.Program); ok && equivalentArgs(args, eq) {
			return true
		}
	}
	return checkRunnerTool(cmd, tool.Name, pkgScripts) || checkScriptTool(cmd, tool.Name)
}

// equivalentArgs requires the mode and a binding exit code on the same invocation.
func equivalentArgs(args []string, eq config.LinterEquivalent) bool {
	if len(args) == 0 || args[0] != eq.Mode {
		return false
	}
	if end := slices.Index(args, "--"); end >= 0 {
		args = args[:end]
	}
	values := flagValues(args, "--exit-code")
	return len(values) == 1 && values[0] == eq.ExitCode
}

// directCommandRunsTool follows bounded wrappers and find execution clauses.
func directCommandRunsTool(cmd shellCommand, tool config.DeclaredLinter, pkgScripts map[string]string) bool {
	curr := cmd
	for step := 0; step < maxCommandUnwraps; step++ {
		if directProgramRunsTool(curr, tool, pkgScripts) {
			return true
		}
		if curr.program == "find" {
			return findExecRunsTool(curr.args, tool, pkgScripts)
		}
		words, ok := unwrapWrapper(curr)
		if !ok || len(words) == 0 {
			break
		}
		curr = parseShellCommand(words)
	}
	return false
}

// commandRunsTool also follows repository make targets and package scripts.
func commandRunsTool(ctx context.Context, cmd shellCommand, tool config.DeclaredLinter, makeTargets map[string]*makeTargetDef, pkgScripts map[string]string) bool {
	if directCommandRunsTool(cmd, tool, pkgScripts) {
		return true
	}
	if cmd.program == "make" && makeTargets != nil {
		return makeRunsTool(ctx, cmd, tool, makeTargets)
	}
	if len(pkgScripts) > 0 && packageScriptRunsTool(ctx, cmd, tool, pkgScripts, makeTargets) {
		return true
	}
	return false
}

func checkGoRunner(args []string, toolLower string) bool {
	if len(args) == 0 {
		return false
	}
	if toolLower == "govet" && args[0] == "vet" {
		return true
	}
	if args[0] == "tool" || args[0] == "run" {
		target := firstGoTarget(args[1:])
		clean := cleanRunnerSpec(target)
		cleanLower := strings.ToLower(clean)
		cleanTrim := strings.TrimPrefix(cleanLower, "./")
		cleanTrim = strings.TrimSuffix(cleanTrim, "/")
		if toolLower == "gitleaks" && (cleanTrim == "tools/secrets/gate" || strings.HasPrefix(cleanTrim, "tools/secrets/gate/")) {
			return true
		}
		return cleanLower == toolLower || strings.HasSuffix(cleanLower, "/"+toolLower)
	}
	return false
}

func checkCargoRunner(args []string, toolLower string) bool {
	if toolLower != "clippy" || len(args) == 0 {
		return false
	}
	if args[0] == "clippy" {
		return true
	}
	return strings.HasPrefix(args[0], "+") && len(args) > 1 && args[1] == "clippy"
}

// checkRunnerTool recognizes package and language runners that name the primary tool.
func checkRunnerTool(cmd shellCommand, toolLower string, pkgScripts map[string]string) bool {
	switch cmd.program {
	case "go":
		return checkGoRunner(cmd.args, toolLower)
	case "cargo":
		return checkCargoRunner(cmd.args, toolLower)
	case "npx", "bunx", "uvx":
		return checkJsOrUvxRunner(cmd.program, cmd.args, toolLower)
	case "pipx":
		return checkPipxRunner(cmd.args, toolLower)
	case "pnpm":
		return checkPnpmRunner(cmd.args, toolLower)
	case "npm":
		return checkNpmRunner(cmd.args, toolLower)
	case "yarn":
		return checkYarnRunner(cmd.args, toolLower, pkgScripts)
	case "bun":
		return checkBunRunner(cmd.args, toolLower)
	default:
		return false
	}
}

func firstGoTarget(args []string) string {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && isGoFlagWithValue(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		return arg
	}
	return ""
}

func isGoFlagWithValue(flag string) bool {
	switch flag {
	case "-modfile", "-mod", "-C", "-tags", "-overlay", "-pkgdir", "-p":
		return true
	}
	return false
}

func checkScriptTool(cmd shellCommand, toolLower string) bool {
	isInterp := isInterpreter(cmd.program)
	isRepoPath := strings.ContainsAny(cmd.word, "/\\")
	if !isInterp && !isRepoPath {
		return false
	}
	if hasToolOption(cmd.args, toolLower) {
		return true
	}
	var scriptPath string
	if isInterp {
		scriptPath = firstNonFlagArg(cmd.args)
	} else {
		scriptPath = cmd.word
	}
	if scriptPath == "" {
		return false
	}
	return scriptPathMatchesTool(scriptPath, toolLower)
}

func hasToolOption(args []string, toolLower string) bool {
	target := "--" + toolLower
	prefix := target + "="
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := strings.ToLower(args[i])
		if arg == target || strings.HasPrefix(arg, prefix) {
			return true
		}
	}
	return false
}

// IsInterpreter reports whether prog is a known script interpreter.
func IsInterpreter(prog string) bool {
	switch prog {
	case "python", "python3", "node", "deno", "bun", "bash", "sh", "ruby", "perl", "pwsh":
		return true
	}
	return false
}

func isInterpreter(prog string) bool {
	return IsInterpreter(prog)
}

// ScriptPathMatchesTool reports whether scriptPath matches toolLower: either a directory
// component equals toolLower, or its basename holds toolLower as consecutive words separated
// by '-', '_', or '.'. A hyphenated tool matches consecutive words (run-clang-tidy.py, clang_tidy_run.sh).
// A tool name inside a longer word does not match (clang-tidyx).
func ScriptPathMatchesTool(scriptPath, toolLower string) bool {
	normalized := filepath.ToSlash(scriptPath)
	parts := strings.Split(normalized, "/")
	toolLower = strings.ToLower(toolLower)
	toolUnder := strings.ReplaceAll(toolLower, "-", "_")
	for i := 0; i < len(parts)-1 && i < maxRunScriptFields; i++ {
		comp := strings.ToLower(parts[i])
		if comp == "." || comp == "" {
			continue
		}
		if comp == toolLower || comp == toolUnder {
			return true
		}
	}
	base := parts[len(parts)-1]
	return BasenameMatchesTool(base, toolLower)
}

func scriptPathMatchesTool(scriptPath, toolLower string) bool {
	return ScriptPathMatchesTool(scriptPath, toolLower)
}

func isToolWordSeparator(r rune) bool {
	return r == '-' || r == '_'
}

func isBasenameWordSeparator(r rune) bool {
	return r == '-' || r == '_' || r == '.'
}

func matchesToolWordsAt(words, toolWords []string, offset int) bool {
	for j := 0; j < len(toolWords) && j < maxRunScriptFields; j++ {
		if !strings.EqualFold(words[offset+j], toolWords[j]) {
			return false
		}
	}
	return true
}

// BasenameMatchesTool reports whether base holds toolLower as consecutive words separated by
// '-', '_', or '.'. A tool name inside a longer word does not match.
func BasenameMatchesTool(base, toolLower string) bool {
	toolWords := strings.FieldsFunc(toolLower, isToolWordSeparator)
	if len(toolWords) == 0 {
		return false
	}
	words := strings.FieldsFunc(base, isBasenameWordSeparator)
	if len(words) < len(toolWords) {
		return false
	}
	maxStart := len(words) - len(toolWords)
	for i := 0; i <= maxStart && i < maxRunScriptFields; i++ {
		if matchesToolWordsAt(words, toolWords, i) {
			return true
		}
	}
	return false
}

func firstNonFlagArg(args []string) string {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

func argsAfterWord(args []string, word string) []string {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		if args[i] == word && i+1 < len(args) {
			return args[i+1:]
		}
	}
	return nil
}

func cleanRunnerSpec(raw string) string {
	s := unquoter.Replace(raw)
	s = stripVarRefs(s)
	s = stripVersionSuffix(s)
	return strings.TrimSpace(s)
}

func stripVarRefs(s string) string {
	for i := 0; i < maxRunScriptFields; i++ {
		start := strings.Index(s, "${")
		if start < 0 {
			break
		}
		end := strings.Index(s[start:], "}")
		if end < 0 {
			break
		}
		s = s[:start] + s[start+end+1:]
	}
	return s
}

func stripVersionSuffix(spec string) string {
	cutIdx := -1
	for _, sep := range []string{"==", ">=", "~="} {
		if idx := strings.Index(spec, sep); idx >= 0 {
			if cutIdx < 0 || idx < cutIdx {
				cutIdx = idx
			}
		}
	}
	if cutIdx >= 0 {
		spec = spec[:cutIdx]
	}
	if atIdx := strings.LastIndex(spec, "@"); atIdx > 0 {
		spec = spec[:atIdx]
	}
	if colonIdx := strings.LastIndex(spec, ":"); colonIdx > 0 {
		lastSlash := strings.LastIndex(spec, "/")
		if colonIdx > lastSlash {
			spec = spec[:colonIdx]
		}
	}
	return spec
}

func checkJsOrUvxRunner(prog string, args []string, toolLower string) bool {
	t := firstRunnerTarget(args)
	if t == "" {
		return false
	}
	clean := cleanRunnerSpec(t)
	base := programName(clean)
	if prog == "uvx" {
		return base == toolLower
	}
	return base == toolLower || matchesDashWord(base, toolLower)
}

func firstRunnerTarget(args []string) string {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			if isJsRunnerValOption(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		if arg == "run" && i+1 < len(args) {
			return firstNonFlagArg(args[i+1:])
		}
		return arg
	}
	return ""
}

func isJsRunnerValOption(opt string) bool {
	switch opt {
	case "-p", "--package", "-c", "--from", "--with":
		return true
	}
	return false
}

func checkPipxRunner(args []string, toolLower string) bool {
	rest := argsAfterWord(args, "run")
	if len(rest) == 0 {
		return false
	}
	t := firstPipxTarget(rest)
	if t == "" {
		return false
	}
	clean := cleanRunnerSpec(t)
	base := programName(clean)
	return base == toolLower
}

func firstPipxTarget(args []string) string {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			if isPipxValOption(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		return arg
	}
	return ""
}

func isPipxValOption(opt string) bool {
	switch opt {
	case "--spec", "--index-url", "--pip-args", "--python":
		return true
	}
	return false
}

func checkPnpmRunner(args []string, toolLower string) bool {
	rest := argsAfterWord(args, "dlx")
	if len(rest) == 0 {
		rest = argsAfterWord(args, "exec")
	}
	if len(rest) == 0 {
		return false
	}
	t := firstNonFlagArg(rest)
	if t == "" {
		return false
	}
	clean := cleanRunnerSpec(t)
	base := programName(clean)
	return base == toolLower || matchesDashWord(base, toolLower)
}

// containerDoubleDashArgs extracts remaining arguments after `-- <image>`.
func containerDoubleDashArgs(rest []string, i int, tool string) ([]string, bool) {
	if i+1 < len(rest) && containerImageMatches(rest[i+1], tool) {
		return rest[i+2:], true
	}
	return nil, false
}

// advanceDockerOption advances the index past a Docker option and any separate value argument.
func advanceDockerOption(rest []string, i int) int {
	if !strings.Contains(rest[i], "=") && isDockerValOption(rest[i]) && i+1 < len(rest) {
		return i + 1
	}
	return i
}

// containerToolArgs returns only arguments after the matching Docker or Podman image.
func containerToolArgs(args []string, tool string) ([]string, bool) {
	rest := argsAfterWord(args, "run")
	for i := 0; i < len(rest) && i < maxRunScriptFields; i++ {
		arg := rest[i]
		if arg == "--" {
			return containerDoubleDashArgs(rest, i, tool)
		}
		if strings.HasPrefix(arg, "-") {
			i = advanceDockerOption(rest, i)
			continue
		}
		if containerImageMatches(arg, tool) {
			return rest[i+1:], true
		}
		return nil, false
	}
	return nil, false
}

func containerImageMatches(image, toolLower string) bool {
	clean := cleanRunnerSpec(image)
	lastSlash := strings.LastIndex(clean, "/")
	lastSegment := clean[lastSlash+1:]
	return strings.ToLower(lastSegment) == toolLower
}

func isDockerValOption(opt string) bool {
	switch opt {
	case "-v", "--volume", "-e", "--env", "--env-file", "-w", "--workdir", "-u", "--user",
		"-p", "--publish", "--name", "--entrypoint", "--network", "--net", "--platform",
		"--mount", "--cpus", "-m", "--memory", "--shm-size", "--pull", "--label",
		"--restart", "--device", "--user-group", "--security-opt", "--log-opt",
		"--log-driver", "--cap-add", "--cap-drop", "-l", "-h", "--hostname",
		"--add-host", "--dns", "--cidfile", "--ipc", "--pid", "--uts", "--cgroup-parent":
		return true
	}
	return false
}

// execSliceRunsTool checks the command after a find execution flag and one optional wrapper.
func execSliceRunsTool(execArgs []string, tool config.DeclaredLinter, pkgScripts map[string]string) bool {
	subCmd := parseShellCommand(execArgs)
	if directProgramRunsTool(subCmd, tool, pkgScripts) {
		return true
	}
	unwrap, ok := unwrapWrapper(subCmd)
	if !ok || len(unwrap) == 0 {
		return false
	}
	innerCmd := parseShellCommand(unwrap)
	return directProgramRunsTool(innerCmd, tool, pkgScripts)
}

func isFindExecArg(arg string) bool {
	return arg == "-exec" || arg == "-execdir"
}

// findExecRunsTool considers each -exec or -execdir clause in the command.
func findExecRunsTool(args []string, tool config.DeclaredLinter, pkgScripts map[string]string) bool {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		if isFindExecArg(args[i]) && i+1 < len(args) {
			if execSliceRunsTool(args[i+1:], tool, pkgScripts) {
				return true
			}
		}
	}
	return false
}

func unwrapWrapper(cmd shellCommand) ([]string, bool) {
	switch cmd.program {
	case "xargs":
		res := unwrapXargs(cmd.args)
		return res, len(res) > 0
	case "env":
		return unwrapEnv(cmd.args)
	case "sudo":
		return unwrapSudo(cmd.args)
	case "time":
		return unwrapTime(cmd.args)
	case "nice":
		return unwrapNice(cmd.args)
	}
	return nil, false
}

func unwrapXargs(args []string) []string {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1:]
			}
			return nil
		}
		if strings.HasPrefix(arg, "-") {
			if isXargsValOption(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		return args[i:]
	}
	return nil
}

func isXargsValOption(opt string) bool {
	switch opt {
	case "-I", "-n", "-P", "-L", "-s", "-d", "-a", "-E":
		return true
	}
	return false
}

func unwrapEnv(args []string) ([]string, bool) {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1:], true
			}
			return nil, false
		}
		if strings.HasPrefix(arg, "-") {
			if isEnvValOption(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		if shellAssignmentWord.MatchString(arg) {
			continue
		}
		return args[i:], true
	}
	return nil, false
}

func isEnvValOption(opt string) bool {
	switch opt {
	case "-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0":
		return true
	}
	return false
}

func unwrapSudo(args []string) ([]string, bool) {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1:], true
			}
			return nil, false
		}
		if strings.HasPrefix(arg, "-") {
			if isSudoValOption(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		return args[i:], true
	}
	return nil, false
}

func isSudoValOption(opt string) bool {
	switch opt {
	case "-C", "--close-from", "-D", "--chdir", "-g", "--group", "-h", "--host",
		"-p", "--prompt", "-R", "--chroot", "-T", "--command-timeout", "-U", "--other-user", "-u", "--user":
		return true
	}
	return false
}

// isTimeValOption reports whether a time option takes a following value argument.
func isTimeValOption(opt string) bool {
	switch opt {
	case "-f", "--format", "-o", "--output":
		return true
	}
	return false
}

func unwrapTime(args []string) ([]string, bool) {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1:], true
			}
			return nil, false
		}
		if strings.HasPrefix(arg, "-") {
			if isTimeValOption(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		return args[i:], true
	}
	return nil, false
}

func unwrapNice(args []string) ([]string, bool) {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1:], true
			}
			return nil, false
		}
		if strings.HasPrefix(arg, "-") {
			if (arg == "-n" || arg == "--adjustment") && i+1 < len(args) {
				i++
			}
			continue
		}
		return args[i:], true
	}
	return nil, false
}

type makeTargetDef struct {
	prerequisites []string
	recipes       []string
}

const maxMakeVariables = 64

func readRootMakefileData(ctx context.Context, repoPath string) ([]byte, bool) {
	if ctx == nil {
		return nil, false
	}
	for _, name := range []string{"Makefile", "makefile"} {
		if err := ctx.Err(); err != nil {
			return nil, false
		}
		if data, err := contextopt.ReadSnapshot(ctx, filepath.Join(repoPath, name)); err == nil {
			return data, true
		}
	}
	return nil, false
}

func readRootMakefile(ctx context.Context, repoPath string) map[string]*makeTargetDef {
	data, ok := readRootMakefileData(ctx, repoPath)
	if !ok {
		return nil
	}
	lines := joinMakefileLines(string(data))
	makeVars := collectMakeVariables(lines)
	targets := make(map[string]*makeTargetDef)
	var currentTargets []string

	for i := 0; i < len(lines) && i < maxLogicalLines; i++ {
		line := lines[i]
		if strings.HasPrefix(line, "\t") {
			recipe := stripMakeRecipePrefixes(line)
			recipe = expandMakeVariables(recipe, makeVars)
			for _, t := range currentTargets {
				targets[t].recipes = append(targets[t].recipes, recipe)
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			currentTargets = nil
			continue
		}
		currentTargets = parseTargetLine(trimmed, makeVars, targets)
	}
	return targets
}

func parseTargetLine(trimmed string, makeVars map[string]string, targets map[string]*makeTargetDef) []string {
	colon := strings.Index(trimmed, ":")
	if colon < 0 || isMakeAssignment(trimmed, colon) {
		return nil
	}
	head := strings.TrimSpace(trimmed[:colon])
	targetNames := strings.Fields(head)
	rest := trimmed[colon+1:]
	inlineRecipe := ""
	if semi := strings.Index(rest, ";"); semi >= 0 {
		inlineRecipe = strings.TrimSpace(rest[semi+1:])
		rest = rest[:semi]
	}
	if commentIdx := strings.Index(rest, "#"); commentIdx >= 0 {
		rest = rest[:commentIdx]
	}
	prereqs := strings.Fields(rest)
	var active []string
	for _, name := range targetNames {
		if strings.HasPrefix(name, ".") {
			continue
		}
		if targets[name] == nil {
			targets[name] = &makeTargetDef{}
		}
		targets[name].prerequisites = append(targets[name].prerequisites, prereqs...)
		if inlineRecipe != "" {
			rec := stripMakeRecipePrefixes(inlineRecipe)
			rec = expandMakeVariables(rec, makeVars)
			targets[name].recipes = append(targets[name].recipes, rec)
		}
		active = append(active, name)
	}
	return active
}

func recordMakeVariable(vars map[string]string, varName, op, val string) {
	_, exists := vars[varName]
	if op == "?=" {
		if !exists && len(vars) < maxMakeVariables {
			vars[varName] = val
		}
		return
	}
	if exists || len(vars) < maxMakeVariables {
		vars[varName] = val
	}
}

func parseMakeVariableLine(line string) (name, op, val string, ok bool) {
	if strings.HasPrefix(line, "\t") {
		return "", "", "", false
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", "", false
	}
	return parseMakeSimpleAssignment(trimmed)
}

func collectMakeVariables(lines []string) map[string]string {
	vars := make(map[string]string)
	for i := 0; i < len(lines) && i < maxLogicalLines && len(vars) < maxMakeVariables; i++ {
		varName, op, val, ok := parseMakeVariableLine(lines[i])
		if ok {
			recordMakeVariable(vars, varName, op, val)
		}
	}
	return vars
}

func parseMakeSimpleAssignment(line string) (name, op, val string, ok bool) {
	opIdx, opLen, chosenOp := findMakeAssignmentOp(line)
	if opIdx < 0 {
		return "", "", "", false
	}
	head := line[:opIdx]
	if strings.Contains(head, ":") {
		return "", "", "", false
	}
	head = util.StripMakeDirectivePrefixes(head)
	varName := strings.TrimSpace(head)
	if varName == "" || strings.ContainsAny(varName, " \t$(){}") {
		return "", "", "", false
	}
	rawVal := line[opIdx+opLen:]
	if commentIdx := strings.Index(rawVal, "#"); commentIdx >= 0 {
		rawVal = rawVal[:commentIdx]
	}
	return varName, chosenOp, strings.TrimSpace(rawVal), true
}

func findMakeAssignmentOp(line string) (int, int, string) {
	if idx := strings.Index(line, "::="); idx >= 0 {
		return idx, 3, "::="
	}
	if idx := strings.Index(line, ":="); idx >= 0 {
		return idx, 2, ":="
	}
	if idx := strings.Index(line, "?="); idx >= 0 {
		return idx, 2, "?="
	}
	if idx := strings.Index(line, "="); idx >= 0 {
		if idx > 0 && (line[idx-1] == '!' || line[idx-1] == '+') {
			return -1, 0, ""
		}
		return idx, 1, "="
	}
	return -1, 0, ""
}

func matchMakeVarRef(s string) (varName string, consumed int, ok bool) {
	if !strings.HasPrefix(s, "$(") && !strings.HasPrefix(s, "${") {
		return "", 0, false
	}
	closer := byte(')')
	if s[1] == '{' {
		closer = '}'
	}
	end := strings.IndexByte(s[2:], closer)
	if end < 0 {
		return "", 0, false
	}
	return s[2 : 2+end], 2 + end + 1, true
}

func expandMakeVariables(line string, vars map[string]string) string {
	if len(vars) == 0 || (!strings.Contains(line, "$(") && !strings.Contains(line, "${")) {
		return line
	}
	var b strings.Builder
	for i := 0; i < len(line); {
		if strings.HasPrefix(line[i:], "$$") {
			b.WriteString("$$")
			i += 2
			continue
		}
		if varName, consumed, ok := matchMakeVarRef(line[i:]); ok {
			if val, exists := vars[varName]; exists {
				b.WriteString(val)
			} else {
				b.WriteString(line[i : i+consumed])
			}
			i += consumed
			continue
		}
		b.WriteByte(line[i])
		i++
	}
	return b.String()
}

func stripMakeRecipePrefixes(s string) string {
	s = strings.TrimLeft(s, "\t ")
	for len(s) > 0 && (s[0] == '@' || s[0] == '-' || s[0] == '+') {
		s = strings.TrimLeft(s[1:], "\t ")
	}
	return s
}

func isMakeAssignment(line string, colon int) bool {
	rest := line[colon:]
	if strings.HasPrefix(rest, ":=") || strings.HasPrefix(rest, "::=") {
		return true
	}
	head := line[:colon]
	return strings.ContainsAny(head, "=+?!")
}

func joinMakefileLines(content string) []string {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	rawLines := strings.Split(normalized, "\n")
	var lines []string
	var current strings.Builder
	for i := 0; i < len(rawLines) && i < maxLogicalLines; i++ {
		line := rawLines[i]
		if strings.HasSuffix(line, "\\") {
			current.WriteString(strings.TrimSuffix(line, "\\"))
			current.WriteByte(' ')
			continue
		}
		current.WriteString(line)
		lines = append(lines, current.String())
		current.Reset()
	}
	if current.Len() > 0 {
		lines = append(lines, current.String())
	}
	return lines
}

func isSupportedMakeFile(f string) bool {
	switch f {
	case "Makefile", "./Makefile", "makefile", "./makefile":
		return true
	default:
		return false
	}
}

func isSupportedMakeDir(d string) bool {
	return d == "." || d == "./"
}

func consumeMakeOption(args []string, i int) (int, bool, bool) {
	arg := args[i]
	if arg == "-C" {
		if i+1 < len(args) {
			if !isSupportedMakeDir(args[i+1]) {
				return i, false, true
			}
			return i + 1, true, true
		}
		return i, true, true
	}
	if arg == "-f" || arg == "--file" {
		if i+1 < len(args) {
			if !isSupportedMakeFile(args[i+1]) {
				return i, false, true
			}
			return i + 1, true, true
		}
		return i, true, true
	}
	return i, true, false
}

func parseMakeTargets(args []string) []string {
	var targets []string
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		newI, valid, consumed := consumeMakeOption(args, i)
		if !valid {
			return nil
		}
		if consumed {
			i = newI
			continue
		}
		arg := args[i]
		if strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") {
			continue
		}
		targets = append(targets, arg)
	}
	return targets
}

type makeQueueItem struct {
	target string
	depth  int
}

// recipeRunsTool checks direct commands without following another make invocation.
func recipeRunsTool(recipe string, tool config.DeclaredLinter) bool {
	for _, shCmd := range linterCommands(recipe) {
		if directCommandRunsTool(shCmd, tool, nil) {
			return true
		}
	}
	return false
}

// targetRecipesRunTool checks the expanded recipes of a single make target.
func targetRecipesRunTool(recipes []string, tool config.DeclaredLinter) bool {
	for _, recipe := range recipes {
		if recipeRunsTool(recipe, tool) {
			return true
		}
	}
	return false
}

func enqueuePrerequisites(queue []makeQueueItem, prereqs []string, depth int, visited map[string]bool) []makeQueueItem {
	if depth >= maxMakePrereqDepth {
		return queue
	}
	for _, prereq := range prereqs {
		if !visited[prereq] {
			queue = append(queue, makeQueueItem{target: prereq, depth: depth + 1})
		}
	}
	return queue
}

func initMakeQueue(targets []string) []makeQueueItem {
	queue := make([]makeQueueItem, 0, len(targets))
	for _, t := range targets {
		queue = append(queue, makeQueueItem{target: t, depth: 1})
	}
	return queue
}

// makeRunsTool follows a bounded queue of targets and prerequisites, visiting each once.
func makeRunsTool(ctx context.Context, cmd shellCommand, tool config.DeclaredLinter, targets map[string]*makeTargetDef) bool {
	initialTargets := parseMakeTargets(cmd.args)
	if len(initialTargets) == 0 {
		return false
	}
	queue := initMakeQueue(initialTargets)
	visited := make(map[string]bool, maxMakeTargets)
	totalVisited := 0

	for len(queue) > 0 && totalVisited < maxMakeTargets {
		if err := ctx.Err(); err != nil {
			return false
		}
		item := queue[0]
		queue = queue[1:]
		if visited[item.target] {
			continue
		}
		visited[item.target] = true
		totalVisited++

		def := targets[item.target]
		if def == nil {
			continue
		}
		if targetRecipesRunTool(def.recipes, tool) {
			return true
		}
		queue = enqueuePrerequisites(queue, def.prerequisites, item.depth, visited)
	}
	return false
}

type golangciLintersConfig struct {
	Linters struct {
		Default    string   `yaml:"default"`
		Enable     []string `yaml:"enable"`
		Disable    []string `yaml:"disable"`
		EnableAll  bool     `yaml:"enable-all"`
		DisableAll bool     `yaml:"disable-all"`
	} `yaml:"linters"`
}

func initialGolangciLinters(cfg golangciLintersConfig) map[string]bool {
	enabled := make(map[string]bool)
	switch {
	case cfg.Linters.Default == "all" || cfg.Linters.EnableAll:
		for _, l := range AllGolangciLinters {
			enabled[l] = true
		}
	case cfg.Linters.Default == "standard" || (cfg.Linters.Default == "" && !cfg.Linters.DisableAll):
		for _, l := range standardGolangciLinters {
			enabled[l] = true
		}
	}
	return enabled
}

func applyGolangciOverrides(enabled map[string]bool, enable, disable []string) {
	for _, l := range enable {
		enabled[strings.ToLower(l)] = true
	}
	for _, l := range disable {
		delete(enabled, strings.ToLower(l))
	}
}

func readGolangciData(ctx context.Context, repoPath string) ([]byte, bool) {
	if ctx == nil {
		return nil, false
	}
	for _, name := range []string{".golangci.yml", ".golangci.yaml"} {
		if err := ctx.Err(); err != nil {
			return nil, false
		}
		if data, err := contextopt.ReadSnapshot(ctx, filepath.Join(repoPath, name)); err == nil {
			return data, true
		}
	}
	return nil, false
}

func readGolangciConfig(ctx context.Context, repoPath string) (map[string]bool, bool) {
	data, ok := readGolangciData(ctx, repoPath)
	if !ok {
		return nil, false
	}
	var cfg golangciLintersConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, false
	}
	enabled := initialGolangciLinters(cfg)
	applyGolangciOverrides(enabled, cfg.Linters.Enable, cfg.Linters.Disable)
	return enabled, true
}

var standardGolangciLinters = []string{
	"errcheck", "gosimple", "govet", "ineffassign", "staticcheck", "unused",
}

// AllGolangciLinters lists known linters that golangci-lint can run.
var AllGolangciLinters = []string{
	"asasalint", "asciicheck", "bidichk", "bodyclose", "canonicalheader",
	"containedctx", "contextcheck", "copyloopvar", "cyclop", "decorder",
	"depguard", "dogsled", "dupl", "dupword", "durationcheck",
	"err113", "errcheck", "errchkjson", "errname", "errorlint",
	"execinquery", "exhaustive", "exhaustivestruct", "exhaustruct", "exportloopref",
	"fatcontext", "forbidigo", "forcetypeassert", "funlen", "gci",
	"ginkgolinter", "gocheckcompilerdirectives", "gochecknoglobals", "gochecknoinits", "gochecksumtype",
	"gocognit", "goconst", "gocritic", "gocyclo", "godot",
	"godox", "goerr113", "gofmt", "gofumpt", "goheader",
	"goimports", "golint", "gomnd", "gomoddirectives", "gomodguard",
	"goprintffuncname", "gosec", "gosimple", "gosmopolitan", "govet",
	"grouper", "ifshort", "importas", "inamedparam", "ineffassign",
	"interfacebloat", "interfacer", "intrange", "ireturn", "lll",
	"loggercheck", "maintidx", "makezero", "maligned", "mirror",
	"misspell", "modernize", "musttag", "nakedret", "nestif",
	"nilerr", "nilnil", "nlreturn", "noctx", "nolintlint",
	"nonamedreturns", "nosnakecase", "nosprintfhostport", "paralleltest", "perfsprint",
	"prealloc", "predeclared", "promlinter", "protogetter", "reassign",
	"revive", "rowserrcheck", "scopelint", "sloglint", "spancheck",
	"sqlclosecheck", "staticcheck", "structcheck", "stylecheck", "tagalign",
	"tagliatelle", "tenv", "testableexamples", "testifylint", "testpackage",
	"thelper", "tparallel", "unconvert", "unparam", "unused",
	"usestdlibvars", "varcheck", "varnamelen", "wastedassign", "whitespace",
	"wrapcheck", "wsl", "zerologlint",
}
