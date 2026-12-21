// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import "strings"

// FaultyGitleaksStep records a workflow step running a gitleaks history scan without -m.
type FaultyGitleaksStep struct {
	WorkflowPath string
	StepName     string
	StepIndex    int
}

func isGitleaksHistoryScanWithoutMinusM(cmd shellCommand) bool {
	args, ok := unwrapCommandToGitleaks(cmd)
	if !ok || len(args) == 0 {
		return false
	}
	if !isGitleaksDetect(args) {
		return false
	}
	return !hasMinusMInLogOpts(args)
}

// extractGitleaksDirectArgs recognizes the executable, a container image or a Go runner.
func extractGitleaksDirectArgs(curr shellCommand) ([]string, bool) {
	if args, ok := programArgs(curr, "gitleaks"); ok {
		return args, true
	}
	if curr.program == "go" {
		return goRunGitleaksArgs(curr.args)
	}
	return nil, false
}

func unwrapCommandToGitleaks(cmd shellCommand) ([]string, bool) {
	curr := cmd
	for w := 0; w < 4; w++ {
		if a, found := extractGitleaksDirectArgs(curr); found {
			return a, true
		}
		words, unwrapped := unwrapWrapper(curr)
		if !unwrapped || len(words) == 0 {
			break
		}
		curr = parseShellCommand(words)
	}
	return nil, false
}

// isGoRunOrTool reports whether the arguments begin with a "run" or "tool" subcommand.
func isGoRunOrTool(args []string) bool {
	return len(args) > 0 && (args[0] == "run" || args[0] == "tool")
}

// advanceGoFlag advances the index past a Go flag and any separate value argument.
func advanceGoFlag(args []string, i int) int {
	if !strings.Contains(args[i], "=") && isGoFlagWithValue(args[i]) && i+1 < len(args) {
		return i + 1
	}
	return i
}

func goRunGitleaksArgs(args []string) ([]string, bool) {
	if !isGoRunOrTool(args) {
		return nil, false
	}
	for i := 1; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			i = advanceGoFlag(args, i)
			continue
		}
		if clean := cleanRunnerSpec(arg); strings.Contains(clean, "gitleaks") {
			return args[i+1:], true
		}
		return nil, false
	}
	return nil, false
}

func isGitleaksDetect(args []string) bool {
	hasDetect := false
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		arg := args[i]
		if arg == "--no-git" || arg == "--pipe" {
			return false
		}
		if arg == "detect" {
			hasDetect = true
		}
	}
	return hasDetect
}

// extractLogOptsValue retrieves the value of a --log-opts flag and advances the index if needed.
func extractLogOptsValue(args []string, i int) (string, int) {
	arg := args[i]
	if arg == "--log-opts" && i+1 < len(args) {
		return args[i+1], i + 1
	}
	if strings.HasPrefix(arg, "--log-opts=") {
		return strings.TrimPrefix(arg, "--log-opts="), i
	}
	return "", i
}

// logOptsContainsMinusM reports whether the log options string includes a "-m" flag.
func logOptsContainsMinusM(val string) bool {
	if val == "" {
		return false
	}
	clean := strings.Trim(val, "\"'")
	fields := strings.Fields(clean)
	for f := 0; f < len(fields) && f < maxRunScriptFields; f++ {
		if fields[f] == "-m" {
			return true
		}
	}
	return false
}

func hasMinusMInLogOpts(args []string) bool {
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		val, nextI := extractLogOptsValue(args, i)
		i = nextI
		if logOptsContainsMinusM(val) {
			return true
		}
	}
	return false
}
