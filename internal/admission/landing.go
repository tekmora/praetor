// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// LandingEnv is set to 1 for an admitted step that pushes or lands a change, so that what it admits itself,
// such as the race tests of a pre-push gate, is judged the same way.
const LandingEnv = "PRAETOR_ADMIT_LANDING"

// PushLabelEnv holds the label of a push that asks for admission by an assignment in front of `git push`
// (docs/guides/admission.md, worktree-isolated sessions). The hook admits no other step by it. A step that is
// admitted by praetorctl with the variable set counts as part of that push.
const PushLabelEnv = "PRAETOR_ADMIT"

// LandingEnvironment reports whether this process says that it belongs to a step that pushes or lands a change.
// That is a hint for the order of the queue and the CPU figure, no proof: whoever sets the variables could give
// --landing as well. The slots, the bounds for memory and swap and the checks of a gate do not depend on it.
func LandingEnvironment() bool {
	return os.Getenv(LandingEnv) == "1" || os.Getenv(PushLabelEnv) != ""
}

// LandingStep reports whether the words of a step start `git push`, `git commit` or `gh pr merge`, also behind
// a program such as env, nice or systemd-run. A script that does so needs `praetorctl admit --landing`.
func LandingStep(argv []string) bool {
	for i := range argv {
		rest := argv[i+1:]
		switch filepath.Base(argv[i]) {
		case "git":
			if command := gitCommand(rest); command == "push" || command == "commit" {
				return true
			}
		case "gh":
			if words := ghCommand(rest); len(words) == 2 && words[0] == "pr" && words[1] == "merge" {
				return true
			}
		}
	}
	return false
}

// ghCommand returns the first two words that are no options. gh takes its repository option, the one with a value
// that stands before a command, in any place.
func ghCommand(words []string) []string {
	var command []string
	for i := 0; i < len(words) && len(command) < 2; i++ {
		switch {
		case words[i] == "-R" || words[i] == "--repo":
			i++
		case !strings.HasPrefix(words[i], "-"):
			command = append(command, words[i])
		}
	}
	return command
}

// gitValueOptions are git's own options whose value is a word of its own.
var gitValueOptions = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source"}

// gitCommand returns the command behind git's own options, or "".
func gitCommand(words []string) string {
	for i := 0; i < len(words); i++ {
		switch {
		case slices.Contains(gitValueOptions, words[i]):
			i++
		case !strings.HasPrefix(words[i], "-"):
			return words[i]
		}
	}
	return ""
}
