// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxWrappers bounds the wrappers read through in front of the command of a step.
const maxWrappers = 4

// wrapperForms holds each wrapper that is read through. Its function counts the words of the wrapper, its
// name included, or says why these words keep the step here.
var wrapperForms = map[string]func([]string) (int, string){
	"nice": niceWords, "ionice": ioniceWords, "timeout": timeoutWords, "env": envWords,
}

var (
	// niceness is an adjustment an unprivileged caller can set.
	niceness = regexp.MustCompile(`^1?[0-9]$`)
	// ioClass is best-effort or idle, the classes an unprivileged caller can set, and ioLevel one of their levels.
	ioClass = regexp.MustCompile(`^[23]$`)
	ioLevel = regexp.MustCompile(`^[0-7]$`)
	// plainDuration is one number with at most one unit, as timeout takes it.
	plainDuration = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9})?[smhd]?$`)
	// variableName is the name in a NAME=VALUE word of env. An option of env is none: it starts with a dash.
	variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// secretName is a name that says its value is a credential.
	secretName = regexp.MustCompile(`(?i)token|password|secret|key|auth`)
)

// proxyValue is one proxy as scheme://host:port/path, each part but the host left out at will: no user, password, query or fragment.
const proxyValue = `((https?|socks5h?)://)?(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?`

// envValues holds, for each kind of name, the values env takes along. Each is a form that carries no user and no password.
var envValues = []struct {
	names []string
	value *regexp.Regexp
}{
	{folderNames, regexp.MustCompile(`^[A-Za-z0-9._ +:/-]*$`)},
	{switchNames, regexp.MustCompile(`^[A-Za-z0-9._,-]{0,24}$`)},
	{proxyNames, regexp.MustCompile(`^(` + proxyValue + `([,|]` + proxyValue + `)*)?$`)},
	{hostNames, regexp.MustCompile(`^[A-Za-z0-9.*_,:/-]*$`)},
}

// harmlessValue reports a value of the kind of name. A name of no kind has none.
func harmlessValue(name, value string) bool {
	for _, kind := range envValues {
		if named(kind.names, name) {
			return kind.value.MatchString(value)
		}
	}
	return false
}

const (
	niceForm    = "nice is read only alone, as nice -n N or as nice -N, with N from 0 to 19"
	ioniceForm  = "ionice is read only as ionice -c N -n N, with class 2 or 3 and level 0 to 7"
	timeoutForm = "timeout is read only with a plain duration and no option"
	envForm     = "env is read only with NAME=VALUE words and no option"
	noFolder    = "-C names no folder"
)

// niceWords reads `nice`, `nice -n N` and `nice -N`.
func niceWords(argv []string) (int, string) {
	switch {
	case len(argv) < 2 || !strings.HasPrefix(argv[1], "-"):
		return 1, ""
	case argv[1] == "-n" && len(argv) > 2 && niceness.MatchString(argv[2]):
		return 3, ""
	case niceness.MatchString(argv[1][1:]):
		return 2, ""
	}
	return 0, niceForm
}

// ioniceWords reads `ionice -c N -n N`.
func ioniceWords(argv []string) (int, string) {
	if len(argv) > 4 && argv[1] == "-c" && ioClass.MatchString(argv[2]) && argv[3] == "-n" && ioLevel.MatchString(argv[4]) {
		return 5, ""
	}
	return 0, ioniceForm
}

// timeoutWords reads `timeout DURATION`.
func timeoutWords(argv []string) (int, string) {
	if len(argv) > 1 && plainDuration.MatchString(argv[1]) {
		return 2, ""
	}
	return 0, timeoutForm
}

// envWords reads `env NAME=VALUE...` for names that only place a tool, a cache or a proxy, or bound how much runs, with a value of their
// kind. The value goes along as part of the words of the step, where the process list of an executor shows it, so nothing else is taken. The
// reason names the first name that is not, and never a value.
func envWords(argv []string) (int, string) {
	n := 1
	for ; n < len(argv) && strings.Contains(argv[n], "="); n++ {
		name, value, _ := strings.Cut(argv[n], "=")
		switch {
		case !variableName.MatchString(name):
			return 0, envForm
		case parallelOnly.MatchString(argv[n]):
		case !named(placeNames, name) || secretName.MatchString(name):
			return 0, "env sets " + name + ", which does not go along to an executor"
		case !harmlessValue(name, value):
			return 0, "env sets " + name + " to a value that does not go along to an executor"
		}
	}
	if n == 1 {
		return 0, envForm
	}
	return n, ""
}

// splitWrappers cuts the wrappers off the front of the command they run. why names what is not read through.
func splitWrappers(argv []string) (wrappers [][]string, command []string, why string) {
	for len(argv) > 0 {
		form, wraps := wrapperForms[argv[0]]
		if !wraps {
			return wrappers, argv, ""
		}
		if len(wrappers) == maxWrappers {
			return nil, nil, fmt.Sprintf("more than %d wrappers stand in front of the command", maxWrappers)
		}
		n, refused := form(argv)
		if refused != "" {
			return nil, nil, refused
		}
		wrappers, argv = append(wrappers, argv[:n]), argv[n:]
	}
	return nil, nil, "no command stands behind the wrapper"
}

// folderActions are the go commands that -C is read in front of.
var folderActions = []string{"test", "vet", "list"}

// splitFolder takes the folder out of `go -C DIR` and of `make -C DIR` or `make --directory` and returns the command
// without it. dir is "" for a command that names none.
func splitFolder(argv []string) (dir string, command []string, why string) {
	switch {
	case len(argv) < 2:
	case argv[0] == "go":
		return goFolder(argv)
	case argv[0] == "make":
		return makeFolder(argv)
	}
	return "", argv, ""
}

// goFolder reads `go -C DIR` in front of the commands of folderActions.
func goFolder(argv []string) (string, []string, string) {
	switch {
	case argv[1] != "-C":
		return "", argv, ""
	case len(argv) < 4 || !slices.Contains(folderActions, argv[3]):
		return "", nil, "go -C is read only as go -C DIR test, vet or list"
	}
	return folderCommand(argv[0], argv[2], argv[3:])
}

// makeFolder reads `make -C DIR`, `make --directory DIR` and `make --directory=DIR` in front of the targets.
func makeFolder(argv []string) (string, []string, string) {
	if dir, attached := strings.CutPrefix(argv[1], "--directory="); attached {
		return folderCommand(argv[0], dir, argv[2:])
	}
	switch {
	case argv[1] != "-C" && argv[1] != "--directory":
		return "", argv, ""
	case len(argv) < 3:
		return "", nil, noFolder
	}
	return folderCommand(argv[0], argv[2], argv[3:])
}

// folderCommand refuses an empty folder, which stands for none, and joins the program with the words behind the folder.
func folderCommand(program, dir string, rest []string) (string, []string, string) {
	if dir == "" {
		return "", nil, noFolder
	}
	return dir, append([]string{program}, rest...), ""
}

// stepWords is what the words of a step say.
type stepWords struct {
	rule  stepRule
	dir   string   // the folder of -C, "" when the step names none
	paths []string // the folders and files the step names, seen from dir
}

// readWords reads a step whose every word is on the list, or says why one is not.
func readWords(argv []string) (stepWords, string) {
	if len(argv) > maxRemoteArgs {
		return stepWords{}, fmt.Sprintf("it has more than %d words", maxRemoteArgs)
	}
	_, command, why := splitWrappers(argv)
	if why != "" {
		return stepWords{}, why
	}
	dir, command, why := splitFolder(command)
	if why != "" {
		return stepWords{}, why
	}
	rule, args := matchStep(command)
	if rule.program == "" {
		return stepWords{}, "no rule lists its command"
	}
	paths, why := rule.operands(args)
	return stepWords{rule: rule, dir: dir, paths: paths}, why
}

// readThrough returns the command that the wrappers and the folder in front of it run, for the name of a step.
// Words that are not read through stay.
func readThrough(argv []string) []string {
	_, command, why := splitWrappers(argv)
	if why != "" {
		return argv
	}
	if _, bare, refused := splitFolder(command); refused == "" {
		return bare
	}
	return command
}

// presentOrBare runs the words of a wrapper in front of the rest. Where the executor has no such program it says so and runs the rest alone.
const presentOrBare = `n=$1
shift
if ! command -v "$1" >/dev/null 2>&1; then
    echo "executor: no $1 here, so the step runs without it" >&2
    shift "$n"
fi
exec "$@"`

// executorStep is the words an executor runs for the step argv: a Node step gets its locked packages first, and then
// come the words of the step. nice and ionice only rank the step: where the executor has no such program it is left out with a line. timeout
// and env change what the step does, and the remote command needs timeout itself.
func executorStep(argv []string) []string {
	wrappers, command, why := splitWrappers(argv)
	if why != "" {
		wrappers, command = nil, argv // only --remote sends words that are not read through
	}
	var words []string
	if nodeStep(command) {
		words = []string{"sh", "-c", nodePackages, "praetor-admit-packages", command[0]}
	}
	for _, wrapper := range wrappers {
		if wrapper[0] == "nice" || wrapper[0] == "ionice" {
			words = append(words, "sh", "-c", presentOrBare, "praetor-admit-wrapper", strconv.Itoa(len(wrapper)))
		}
		words = append(words, wrapper...)
	}
	return append(words, command...)
}
