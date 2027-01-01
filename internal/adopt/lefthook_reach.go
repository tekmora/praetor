// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/semver"
	"github.com/cordanaLLM/praetor/internal/util"
)

// maxRunLines bounds the lines of one run entry that are read (HISS-02).
const maxRunLines = 64

// engineLine matches a run line that is one engine call and nothing else: praetorctl or
// standardsctl by name or path, or the hook launcher through sh or bash, then plain argument
// words, then redirections to standard output, standard error or the null device, and at most one
// ";". The shell fails a redirection to any other descriptor that is not open, before the call. Any
// other operator, a quote or an expansion does not match.
var engineLine = regexp.MustCompile(`^((?:sh|bash) (?:\./)?` + regexp.QuoteMeta(engineLauncherFile) +
	`|(?:[A-Za-z0-9_./-]*/)?(?:` + util.PraetorCLI + `|` + util.LegacyCLI + `)(?:\.exe)?)` +
	`((?: [A-Za-z0-9_./=:,-]+)*?)(?: [0-9]?>&[12]| (?:[0-9]?>>?|<) ?/dev/null)*;?$`)

// engineCall returns the program and the arguments of a run entry that is one engine call and
// nothing else (engineLine). Comment lines and a trailing comment change no exit status.
func engineCall(run string) (program string, args []string, sole bool) {
	lines := runLines(run)
	if len(lines) != 1 {
		return "", nil, false
	}
	line, _, _ := strings.Cut(lines[0], " #")
	match := engineLine.FindStringSubmatch(strings.Join(strings.FieldsFunc(line, shellBlank), " "))
	if match == nil {
		return "", nil, false
	}
	return match[1], strings.Fields(match[2]), true
}

// shellBlank reports what separates words for a shell. Any other space is part of a word, a no-break space and a carriage return included: the
// shell looks for a program of that name. A YAML file with CRLF line ends gives a run text without them; a multi-line string of TOML keeps
// them, and lefthook hands them on.
func shellBlank(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n'
}

// runLines returns the lines of run that are neither blank nor a comment, at most maxRunLines+1.
func runLines(run string) []string {
	var lines []string
	for line := range strings.Lines(run) {
		if text := strings.TrimFunc(line, shellBlank); text != "" && !strings.HasPrefix(text, "#") {
			lines = append(lines, text)
		}
		if len(lines) > maxRunLines {
			break
		}
	}
	return lines
}

// launcherDoubt says why the hook launcher of the checkout cannot be taken for the engine, ""
// when it holds a text a Praetor release wrote.
func launcherDoubt(ctx context.Context, rootDir string) string {
	digests, err := checkoutDigests(ctx, rootDir, []string{engineLauncherFile})
	if err != nil {
		return engineLauncherFile + " cannot be read: " + err.Error()
	}
	if _, known := priorEngineLauncherDigests[digests[engineLauncherFile]]; !known {
		return engineLauncherFile + " is missing or holds no text a Praetor release wrote"
	}
	return ""
}

// versionDoubts says which files of read hold a min_version the lefthook on PATH does not meet: one
// above its own version or in another format, under which it fails every hook (checkVersion in
// internal/command/run.go of lefthook 2.2.2). Where none on PATH tells its version, the release
// the audit follows stands for it.
func versionDoubts(ctx context.Context, read *lefthookconfig.Configuration) []string {
	setting := read.Setting("min_version")
	if len(setting) == 0 {
		return nil
	}
	named := "lefthook " + lefthookconfig.Release + " (the release the audit follows, as none on PATH tells its version)"
	installed, _ := semver.Parse(lefthookconfig.Release)
	if out, err := lefthookVersion(ctx); err == nil {
		if version, ok := semver.Parse(out); ok {
			named, installed = "lefthook "+out+" on PATH", version
		}
	}
	var doubts []string
	for _, part := range setting {
		wanted := fmt.Sprint(part.Parsed["min_version"])
		least, _, ok := semver.ParseTag(wanted)
		ok = ok && wanted == strings.TrimSpace(wanted) // lefthook trims nothing
		if wanted != "" && (!ok || semver.Compare(least, installed) > 0) {
			doubts = append(doubts, fmt.Sprintf("min_version %s of %s is not met by %s",
				lefthookconfig.Shown(wanted), lefthookconfig.Shown(part.Name), named))
		}
	}
	return doubts
}

// callsCommand reports whether job is one call of requirement's command, and what about it leaves
// open that a commit runs the command as the generated hooks do; nothing means it does. launcher
// is what launcherDoubt says of this checkout.
func callsCommand(job lefthookconfig.Started, requirement preCommitRequirement, launcher string) (doubts []string, calls bool) {
	program, args, sole := engineCall(job.Run)
	if !sole || len(args) == 0 || args[0] != requirement.word {
		return nil, false
	}
	doubts = slices.Clone(job.Limits)
	switch {
	case strings.HasSuffix(program, engineLauncherFile):
		if launcher != "" {
			doubts = append(doubts, launcher)
		}
	case strings.Contains(program, "/"):
		doubts = append(doubts, "program "+lefthookconfig.Shown(program)+" is called by path and not checked")
	}
	if !requirement.plain(args) {
		doubts = append(doubts, "arguments other than those the generated hooks pass")
	}
	return doubts, true
}
