package agenthook

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// How a shell script's sourced path is resolved before the script runs (script_skip.go): an
// allow-list of spellings, read with the quotes removed. A spelling of the script's own
// directory ($(dirname "$0"), $(dirname "${BASH_SOURCE[0]}"), either through readlink -f, the
// same inside $(cd ... && pwd) with a relative tail, ${BASH_SOURCE%/*}, ${0%/*}), the
// repository top ($(git rev-parse --show-toplevel), the nearest folder above the script holding
// .git), $HOME and ~, ${NAME:-default} (the script's own value of NAME, else the default), and
// $NAME or ${NAME} for a variable the script assigned earlier from these. Anything else (a
// command's output, an argument, a variable from the environment) stays unresolved.

const (
	// maxExpandPasses bounds the substitution passes of one value.
	maxExpandPasses = 8
	// maxRepoTopLevels bounds the folders walked up to the repository top.
	maxRepoTopLevels = 64
)

var (
	scriptDirOf = `\$\(dirname (?:-- )?(?:\$0|\$\{0\}|\$BASH_SOURCE|\$\{BASH_SOURCE(?:\[0\])?\}|` +
		`\$\(readlink -f (?:-- )?(?:\$0|\$\{0\}|\$BASH_SOURCE|\$\{BASH_SOURCE(?:\[0\])?\})\))\)`
	// scriptDirSpelling matches a spelling of the script's directory; group 1 is the relative
	// tail of a $(cd ... && pwd) form.
	scriptDirSpelling = regexp.MustCompile(`\$\(cd (?:-- )?` + scriptDirOf + `([^)&;|]*) && pwd(?: -P)?\)|` +
		scriptDirOf + `|\$\{(?:BASH_SOURCE(?:\[0\])?|0)%/\*\}`)
	repoTopSpelling   = regexp.MustCompile(`\$\(git rev-parse --show-toplevel\)`)
	defaultSpelling   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*):?-([^{}$]*)\}`)
	variableSpelling  = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	pathAssignment    = regexp.MustCompile(`(?s)^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	quoteRemover      = strings.NewReplacer(`"`, "", `'`, "")
	unresolvedLetters = "$`"
)

// recordPath records a NAME=value assignment as spelled when its value resolves, and forgets
// NAME when a later value does not.
func (s *shellScript) recordPath(text string) {
	match := pathAssignment.FindStringSubmatch(text)
	if match == nil {
		return
	}
	if value, resolved := s.expand(match[2]); resolved {
		s.vars[match[1]] = value
		return
	}
	delete(s.vars, match[1])
}

// expand resolves a spelled value through the allow-listed spellings; false when an
// expansion is left.
func (s *shellScript) expand(text string) (string, bool) {
	value := scriptDirSpelling.ReplaceAllStringFunc(quoteRemover.Replace(text), s.scriptDirValue)
	if repoTopSpelling.MatchString(value) {
		top, found := repositoryTop(s.dir)
		if !found {
			return value, false
		}
		value = repoTopSpelling.ReplaceAllLiteralString(value, top)
	}
	for i := 0; i < maxExpandPasses && strings.ContainsAny(value, unresolvedLetters); i++ {
		next := variableSpelling.ReplaceAllStringFunc(defaultSpelling.ReplaceAllStringFunc(value, s.defaultValue), s.variableValue)
		if next == value {
			break
		}
		value = next
	}
	return value, !strings.ContainsAny(value, unresolvedLetters)
}

// scriptDirValue is the script's directory for one matched spelling, with a cd form's tail.
func (s *shellScript) scriptDirValue(spelling string) string {
	match := scriptDirSpelling.FindStringSubmatch(spelling)
	if len(match) > 1 && match[1] != "" {
		return filepath.Join(s.dir, match[1])
	}
	return s.dir
}

// defaultValue is ${NAME:-default}: the script's own value of NAME, else the default.
func (s *shellScript) defaultValue(spelling string) string {
	match := defaultSpelling.FindStringSubmatch(spelling)
	if value, known := s.knownValue(match[1]); known {
		return value
	}
	return match[2]
}

// variableValue is $NAME or ${NAME} when the script assigned NAME a resolved value, or HOME.
func (s *shellScript) variableValue(spelling string) string {
	match := variableSpelling.FindStringSubmatch(spelling)
	name := match[1] + match[2]
	if value, known := s.knownValue(name); known {
		return value
	}
	return spelling
}

// knownValue is a variable's resolved value: one the script assigned, or the user's home.
func (s *shellScript) knownValue(name string) (string, bool) {
	if value, known := s.vars[name]; known {
		return value, true
	}
	if name == "HOME" {
		home, err := os.UserHomeDir()
		return home, err == nil && home != ""
	}
	return "", false
}

// repositoryTop is the nearest folder at or above dir holding .git.
func repositoryTop(dir string) (string, bool) {
	for i := 0; i < maxRepoTopLevels; i++ {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
	return "", false
}

// sourcedPath resolves one sourced operand: relative paths against the working directory and
// then the script's directory; false when a spelling outside the allow-list is left.
func (s *shellScript) sourcedPath(operand, workDir string) (string, bool) {
	value, resolved := s.expand(operand)
	if !resolved {
		return "", false
	}
	path, ok := scriptPath(value, workDir)
	if !ok || filepath.IsAbs(value) {
		return path, ok
	}
	if _, err := os.Stat(path); err != nil {
		return scriptPath(value, s.dir)
	}
	return path, true
}
