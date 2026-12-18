// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import "strings"

const (
	// processKillMessageKey selects the refusal wording of processKillCommandSource while
	// keeping HISS as the reported invariant.
	processKillMessageKey = "process-kill"
	processKillMessage    = "process-pattern kill refused: full-command-line search risks matching calling shell, killall -r selects process names by regex; record pid at start ($! or pgrep -a, then kill PID) or stop task by id"

	// processPreArgWord matches one option or positional word before `--` so end-of-options
	// stops option scanning (`pkill -- -f` and `killall -- -r` name literal processes).
	processPreArgWord = `(?:\x22(?:[^\x22\\\n]|\\.)*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|--[^ \t\n;&|()\x60\x22\x27]+|-(?:[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)?)`
	processPreArgs    = shellBlank + `(?:` + processPreArgWord + shellBlank + `)*`

	// Value-taking short options of pkill/pgrep (d, F, g, G, O, P, s, t, u, U) are excluded
	// ahead of f so attached option values (-ufred, -Ffoo.pid, -Gstaff) never count as -f.
	pkillFullCore = `(?:--f(?:u(?:l(?:l)?)?)?|-[^- \t\r\n;&|()\x60\x22\x27\x64\x46\x67\x47\x4f\x50\x73\x74\x75\x55]*f[^ \t\r\n;&|()\x60\x22\x27]*)`
	// Valueless short options and signal digits of killall (0-9, e, I, g, i, l, q, v, w, V)
	// may precede r in a short flag cluster (-9r, -ir); --regexp and its prefixes match too.
	killallRegexCore = `(?:--r(?:e(?:g(?:e(?:x(?:p)?)?)?)?)?|-[0-9\x65\x49\x67\x69\x6c\x71\x76\x77\x56]*r[^ \t\r\n;&|()\x60\x22\x27]*)`

	// processStageAtom consumes one non-separator unit inside a pipeline stage.
	processStageAtom = `(?:[^\n;&|()\x60\x22\x27\\]|\\(?s:.)|\x27[^\x27\n]*\x27|\x22(?:[^\x22\\\n]|\\.)*\x22)`
	processPipeTo    = `(?:\|&?|[ \t]+` + processStageAtom + `*\|&?)`
	processPipeStage = `[ \t]*[^ \t\n;&|()\x60\x22\x27\\]` + processStageAtom + `*\|&?`

	// processKillArgAtom consumes one non-matching unit of a kill command's argument list
	// without crossing command separators.
	processKillArgAtom = `(?:[^\n;&|()\x60\x22\x27\\$]|\\(?s:.)|\x27[^\x27\n]*\x27|\x22(?:[^\x22\\\n]|\\.)*\x22|\$\((?:[^\x22\x27\\()]|\\(?s:.)|\x27[^\x27]*\x27|\x22(?:[^\x22\\]|\\(?s:.))*\x22)*\)|\x60(?:[^\x60\\]|\\(?s:.))*\x60|\$[^(])`
	processSubstOpener = `(?:\$\(|\x60|\x22` + privilegeDoubleText + `(?:\$\(|\x60))`
	processSubstPrefix = `(?:(?:[^\x22\x27\\)\x60]|\\(?s:.)|\x27[^\x27]*\x27|\x22` + privilegeDoubleText + `\x22)*[\n;&|(])?`
)

// processKillNames declares the process-pattern rule's necessary-literal prefilter.
var processKillNames = []string{"pkill", "pgrep", "killall"}

var processKillCommandSource = processKillCommandRule()

// quotedOrBareFlag matches a flag core bare or wrapped in matching single or double quotes.
func quotedOrBareFlag(core string) string {
	return `(?:\x22` + core + `\x22|\x27` + core + `\x27|` + core + `)`
}

// processKillCommandRule builds the built-in pattern refusing process-pattern kills at
// command position: pkill with -f/--full, pgrep with -f/--full piped to or substituted
// into kill, and killall with -r/--regexp. Quoted mentions stay data via commandPositionPrefix;
// literal here-document bodies are masked before matching via heredocCommands in policy.go.
func processKillCommandRule() string {
	fullFlag := quotedOrBareFlag(pkillFullCore)
	regexFlag := quotedOrBareFlag(killallRegexCore)
	pipeLaunchers := strings.Join(commandLaunchers([]string{"builtin", "command", "env", "timeout", "xargs"}), `|`)
	substLaunchers := strings.Join(commandLaunchers([]string{"builtin", "command", "env", "timeout"}), `|`)
	pkillBranch := shellProgram("pkill") + processPreArgs + fullFlag + privilegeEnd
	killallBranch := shellProgram("killall") + processPreArgs + regexFlag + privilegeEnd
	pgrepPipeBranch := shellProgram("pgrep") + processPreArgs + fullFlag + processPipeTo +
		`(?:` + processPipeStage + `)*[ \t]*(?:` + shellAssignment + `|` + pipeLaunchers + `)*` +
		shellProgram("kill") + privilegeEnd
	killSubstBranch := shellProgram("kill") + shellBlank + `(?:` + processKillArgAtom + `)*` +
		processSubstOpener + processSubstPrefix +
		`[ \t]*(?:` + shellAssignment + `|` + substLaunchers + `)*` +
		shellProgram("pgrep") + processPreArgs + fullFlag + privilegeEnd
	return commandPositionPrefix() + `(?:` + strings.Join([]string{
		pkillBranch, pgrepPipeBranch, killSubstBranch, killallBranch,
	}, `|`) + `)`
}
