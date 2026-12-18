package agenthook

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// How a shell script's sourced path is resolved before the script runs (script_skip.go): an
// allow-list of spellings, read with the quotes removed, each resolved as the shell resolves it
// where the script runs it. The spellings: the script's directory ($(dirname "$0"), $(dirname
// "${BASH_SOURCE[0]}"), either through readlink -f, the same inside $(cd ... && pwd) with a
// relative tail, ${BASH_SOURCE%/*}, ${0%/*}); the repository top ($(git rev-parse
// --show-toplevel), the nearest folder holding .git at or above the directory the script runs
// in); $HOME and ~; ${NAME:-default} and ${NAME-default}; $NAME or ${NAME}.
//
// What the shell knows is followed: $0 is the path the script was started by (unknown for a
// file the session's own shell sources), ${BASH_SOURCE[0]} the path the file was run or
// sourced by; readlink -f and pwd -P resolve symbolic links; a relative path is taken from the
// directory the script runs in, which is unknown once it ran cd, pushd or popd. A variable is
// known (the typed command's prefix assignment, or the script assigned it a resolved value),
// unknown (assigned something the reader cannot resolve, read, a loop variable, or unset by an
// expansion) or unset (never assigned, or unset): ${NAME:-default} is the default for an unset
// or empty NAME, ${NAME-default} only for an unset one, and an unknown NAME leaves the operand
// unresolved. A variable the script never assigned is read as the session's environment
// leaves it: unset, but for HOME. An operand left unresolved is named in the notice, never read
// in place of the file the shell would source.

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
	repoTopSpelling = regexp.MustCompile(`\$\(git rev-parse --show-toplevel\)`)
	// defaultSpelling is ${NAME:-default} or ${NAME-default}: name, ":" for the empty test, default.
	defaultSpelling   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:?)-([^{}$]*)\}`)
	variableSpelling  = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	pathAssignment    = regexp.MustCompile(`(?s)^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	shellName         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	literalExpansion  = regexp.MustCompile("'[^']*[$\x60][^']*'|\\\\[$\x60]")
	quoteRemover      = strings.NewReplacer(`"`, "", `'`, "")
	unresolvedLetters = "$`"
)

// shellStart is the state a shell script starts in: the directory it runs in ("" when
// unknown) and its variables. An entry in unknown is true for an unknown value and
// false for an explicit unset.
type shellStart struct {
	cwd     string
	vars    map[string]string
	unknown map[string]bool
}

// typedStart is the state a typed command starts a script in: its directory, and the prefix
// assignments it passes (NAME=value before the program, env's arguments), known when literal.
func typedStart(prefix []string, workDir string) shellStart {
	start := shellStart{cwd: workDir, vars: map[string]string{}, unknown: map[string]bool{}}
	for _, value := range prefix {
		match := shellAssignWord.FindStringSubmatch(value)
		switch {
		case match == nil:
		case match[2] != "" || strings.ContainsAny(match[3], unresolvedLetters):
			start.forget(match[1])
		default:
			start.vars[match[1]] = match[3]
			delete(start.unknown, match[1])
		}
	}
	return start
}

// clone copies the state, for a file sourced at one line of a script.
func (st shellStart) clone() shellStart {
	vars, unknown := maps.Clone(st.vars), maps.Clone(st.unknown)
	if vars == nil {
		vars = map[string]string{}
	}
	if unknown == nil {
		unknown = map[string]bool{}
	}
	return shellStart{cwd: st.cwd, vars: vars, unknown: unknown}
}

// forget makes a variable unknown.
func (st *shellStart) forget(name string) {
	delete(st.vars, name)
	st.unknown[name] = true
}

// unset makes a variable unset.
func (st *shellStart) unset(name string) {
	delete(st.vars, name)
	st.unknown[name] = false
}

// recordPath records a NAME=value assignment as spelled: known when its value resolves,
// unknown when it does not.
func (s *shellScript) recordPath(text string) {
	match := pathAssignment.FindStringSubmatch(text)
	if match == nil {
		return
	}
	if value, resolved := s.expand(match[2]); resolved {
		s.state.vars[match[1]] = value
		delete(s.state.unknown, match[1])
		return
	}
	s.state.forget(match[1])
}

// recordMutation records what a command does to the variables and the directory the
// sourced paths resolve with: cd, pushd and popd leave the directory unknown; unset unsets
// its names (an expansion among them leaves every variable unknown, unset -f unsets
// functions); read, getopts, mapfile, printf -v and a for or select loop leave the names they
// write unknown.
func (s *shellScript) recordMutation(program string, args []string) {
	switch program {
	case "cd", "pushd", "popd":
		s.state.cwd = ""
	case "unset":
		s.recordUnset(args)
	case "read", "getopts", "mapfile", "readarray", "for", "select":
		for _, arg := range args {
			if shellName.MatchString(arg) {
				s.state.forget(arg)
			}
		}
		// read with no name operand, and select, set REPLY.
		s.state.forget("REPLY")
	case "printf":
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-v" {
				s.state.forget(args[i+1])
			}
		}
	}
}

// recordUnset unsets the variables an unset command names.
func (s *shellScript) recordUnset(args []string) {
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "-") && strings.Contains(arg, "f"):
			return
		case strings.HasPrefix(arg, "-"):
		case shellName.MatchString(arg):
			s.state.unset(arg)
		default:
			for name := range s.state.vars {
				s.state.unknown[name] = true
			}
			clear(s.state.vars)
		}
	}
}

// expand resolves a spelled value through the allow-listed spellings; false when an
// expansion is left, or when a $ or a backquote is literal (single-quoted or escaped:
// source '$CFG' reads the file named $CFG), which the quote removal would expand.
func (s *shellScript) expand(text string) (string, bool) {
	if literalExpansion.MatchString(text) {
		return text, false
	}
	value := scriptDirSpelling.ReplaceAllStringFunc(quoteRemover.Replace(text), s.scriptDirValue)
	if repoTopSpelling.MatchString(value) {
		top, found := repositoryTop(s.state.cwd)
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

// scriptDirValue is the value of one matched spelling of the script's directory, or the
// spelling itself (left unresolved) when the shell's value is unknown: $0 for a file the
// session sources, a relative path once the directory is unknown, a link that does not resolve.
func (s *shellScript) scriptDirValue(spelling string) string {
	of := s.zero
	if strings.Contains(spelling, "BASH_SOURCE") {
		of = s.self
	}
	if of == "" {
		return spelling
	}
	if strings.HasPrefix(spelling, "${") {
		if at := strings.LastIndexByte(of, '/'); at >= 0 {
			return of[:at]
		}
		return of
	}
	dir := filepath.Dir(of)
	if strings.Contains(spelling, "readlink -f") {
		real, ok := s.physical(of)
		if !ok {
			return spelling
		}
		dir = filepath.Dir(real)
	}
	if !strings.HasPrefix(spelling, "$(cd ") {
		return dir
	}
	return s.cdValue(spelling, dir)
}

// cdValue is the directory a $(cd DIR/tail && pwd) form prints: absolute, through symbolic
// links for pwd -P; the spelling when the directory it runs in is unknown.
func (s *shellScript) cdValue(spelling, dir string) string {
	match := scriptDirSpelling.FindStringSubmatch(spelling)
	if len(match) < 2 {
		return spelling
	}
	abs, ok := s.absolute(filepath.Join(dir, match[1]))
	if !ok {
		return spelling
	}
	if !strings.HasSuffix(spelling, "pwd -P)") {
		return abs
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return spelling
	}
	return real
}

// absolute is a path taken from the directory the script runs in; false when that is unknown.
func (s *shellScript) absolute(path string) (string, bool) {
	if filepath.IsAbs(path) {
		return filepath.Clean(path), true
	}
	if s.state.cwd == "" {
		return "", false
	}
	return filepath.Join(s.state.cwd, path), true
}

// physical is a path with its symbolic links resolved, as readlink -f prints it.
func (s *shellScript) physical(path string) (string, bool) {
	abs, ok := s.absolute(path)
	if !ok {
		return "", false
	}
	real, err := filepath.EvalSymlinks(abs)
	return real, err == nil
}

// defaultValue is ${NAME:-default} or ${NAME-default}: the spelling (left unresolved) for an
// unknown NAME, NAME's value when set (and, for :-, not empty), else the default.
func (s *shellScript) defaultValue(spelling string) string {
	match := defaultSpelling.FindStringSubmatch(spelling)
	if s.state.unknown[match[1]] {
		return spelling
	}
	if value, set := s.knownValue(match[1]); set && (value != "" || match[2] == "") {
		return value
	}
	return match[3]
}

// variableValue is $NAME or ${NAME} when NAME's value is known, else the spelling.
func (s *shellScript) variableValue(spelling string) string {
	match := variableSpelling.FindStringSubmatch(spelling)
	name := match[1] + match[2]
	if value, known := s.knownValue(name); known && !s.state.unknown[name] {
		return value
	}
	return spelling
}

// knownValue is a variable's resolved value: one the script or the typed command assigned,
// or the process home if HOME was untouched.
func (s *shellScript) knownValue(name string) (string, bool) {
	if value, known := s.state.vars[name]; known {
		return value, true
	}
	if _, recorded := s.state.unknown[name]; name == "HOME" && !recorded {
		home, err := os.UserHomeDir()
		return home, err == nil && home != ""
	}
	return "", false
}

// repositoryTop is the nearest folder at or above dir holding .git; false for an unknown dir.
func repositoryTop(dir string) (string, bool) {
	for i := 0; i < maxRepoTopLevels && dir != ""; i++ {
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

// sourcedPath resolves one sourced operand: the path the shell sources and the operand as
// the shell passes it on (${BASH_SOURCE[0]} of the sourced file); false when a spelling
// outside the allow-list is left or a relative path meets an unknown directory.
func (s *shellScript) sourcedPath(operand string) (string, string, bool) {
	value, resolved := s.expand(operand)
	if !resolved {
		return "", "", false
	}
	path, ok := scriptPath(value, s.state.cwd)
	return path, value, ok
}
