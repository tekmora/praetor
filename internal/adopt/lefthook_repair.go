// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
)

// The audit names a step only where one file is the whole configuration, the step adds jobs to
// that file, and the audit verifies the file with them. Lefthook combines several files by rules
// of its own, so any other line names the hook and the files in play and points at the guide.

// advise is what the line of a verdict that is not verified ends with.
func advise(at checkout, read *lefthookconfig.Configuration, verdict lefthookVerdict) string {
	files, step := readFiles(read), addedJobs(at, read)
	if fileExists(filepath.Join(at.root, preCommitConfigFile)) {
		files, step = append(files, preCommitConfigFile), ""
	}
	switch {
	case step == "":
		return "Files in play for " + verdict.hook + ": " + strings.Join(files, "; ") + ". See " + lefthookGuide
	case verdict.level == verdictMissing:
		return step + "; or, when the repository owns its hooks, list git-hooks in adoption.decline"
	}
	return step
}

// addedJobs is the step that gives each command not verified a job of its own, "" where the
// audit names none: several files, an unedited file of an earlier release, which adoption
// renews, or a file the audit would not verify with those jobs.
func addedJobs(at checkout, read *lefthookconfig.Configuration) string {
	if at.earlier || !read.Alone() {
		return ""
	}
	runs, jobs := map[string]string{}, []string{}
	for _, reach := range commandReaches(at, read) {
		if !reach.verified {
			name, run := "praetor-"+reach.requirement.word, reach.requirement.runLine(at.launcher)
			runs[name] = run
			jobs = append(jobs, fmt.Sprintf("the job %s with run '%s'", name, run))
		}
	}
	main := read.Main().Name
	edited, ok := lefthookconfig.WithCommands(read.Main().Parsed, preCommitHook, runs)
	after := lefthookconfig.Configuration{Parts: []lefthookconfig.Part{{Name: main, Parsed: edited}}}
	if !ok || slices.ContainsFunc(commandReaches(at, &after), func(reach commandReach) bool { return !reach.verified }) {
		return ""
	}
	return "To be verified, add to " + preCommitHook + ".commands of " + main + " " + strings.Join(jobs, " and ")
}
