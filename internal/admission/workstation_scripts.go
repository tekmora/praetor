// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/nodemanifest"
)

var (
	// unittestRule lists the words of `python3 -m unittest` that change no file.
	unittestRule = stepRule{switches: "-v -q -f -b --verbose --quiet --failfast --buffer", values: "-p -k --pattern"}
	// pythonModule is a dotted module, class or method name.
	pythonModule = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)
	// pythonTestFile names a script that is a test suite by itself.
	pythonTestFile = regexp.MustCompile(`^(test_[A-Za-z0-9_]+|[A-Za-z0-9_]+_test)\.py$`)
)

// pythonWords accepts a unittest run and a test file that takes no words. It returns the scripts and
// folders that must be in the staged tree. pytest is not on the list: its plugins and the packages
// under test come from an environment the executor does not have.
func pythonWords(args []string) ([]string, bool) {
	if len(args) > 0 && args[0] == "-B" {
		args = args[1:]
	}
	if len(args) > 1 && args[0] == "-m" && args[1] == "unittest" {
		return unittestWords(args[2:])
	}
	return args, len(args) == 1 && pythonTestFile.MatchString(path.Base(args[0]))
}

// unittestWords reads the options of unittest and collects its folders and files. Each word without
// a dash is a folder after discover, and a file or a dotted test name otherwise.
func unittestWords(args []string) ([]string, bool) {
	paths := []string{"."}
	discover := len(args) > 0 && args[0] == "discover"
	if discover {
		args = args[1:]
	}
	for i := 0; i < len(args); i++ {
		switch n := unittestRule.flagWords(args[i:]); {
		case n > 0:
			i += n - 1
		case (args[i] == "-s" || args[i] == "-t") && i+1 < len(args):
			i++
			paths = append(paths, args[i])
		case discover || strings.HasSuffix(args[i], ".py"):
			paths = append(paths, args[i])
		case !pythonModule.MatchString(args[i]):
			return nil, false
		}
	}
	return paths, true
}

// nodeStep reports whether argv runs a script of package.json, which needs the installed packages.
func nodeStep(argv []string) bool {
	return len(argv) > 1 && (argv[0] == "npm" || argv[0] == "pnpm") && (argv[1] == "test" || argv[1] == "run")
}

// nodeScript returns the script that the words of a Node step name, or "".
func nodeScript(args []string) string {
	switch {
	case len(args) == 1 && args[0] == "test":
		return "test"
	case len(args) == 2 && args[0] == "run" &&
		slices.Contains([]string{"test", "check", "lint", "typecheck", "type-check", "format:check", "format-check"}, args[1]):
		return args[1]
	}
	return ""
}

// nodeInputs requires package.json and one lockfile of the manager in the staged tree at the current
// directory. The text of the script is not read: a manager also runs its pre and post scripts and
// whatever those call. The executor finds out instead whether the step wrote into the checkout.
func (tree stagedTree) nodeInputs(program string) bool {
	return tree.regularFile("package.json") && slices.ContainsFunc(nodemanifest.Manager(program).Lockfiles(), tree.regularFile)
}

// regularFile reports a file that is regular here and in the staged tree.
func (tree stagedTree) regularFile(name string) bool {
	info, err := os.Lstat(name)
	return err == nil && info.Mode().IsRegular() && tree[name].RegularBlob()
}

// nodePackages installs the locked packages in the executor's fresh workspace and then becomes the
// step. Its output goes to stderr and a failed install is named, so neither reads as a finding of the
// step. The install scripts of packages stay off. A folder without the lockfile, which only an
// explicit --remote can name, is said and gets no packages.
const nodePackages = `
manager=$1
shift
case $manager in
npm) lock=package-lock.json install='npm ci --ignore-scripts --no-audit --no-fund' ;;
*) lock=pnpm-lock.yaml install='pnpm install --frozen-lockfile --ignore-scripts' ;;
esac
if [ ! -f "$lock" ]; then
    echo "executor: no $lock in this folder, so no Node packages are installed" >&2
elif ! $install >&2; then
    echo "executor: installing the Node packages failed; the step did not start" >&2
    exit 1
fi
exec "$@"
`
