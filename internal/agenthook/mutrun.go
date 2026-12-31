// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

const (
	// linuxInitPIDNamespaceInode is PID_NS_INIT_INO (0xEFFFFFFCU) from Linux UAPI <linux/nsfs.h>.
	// Processes in the host's initial PID namespace resolve /proc/self/ns/pid to pid:[4026531836];
	// unshared child PID namespaces receive dynamically allocated nsfs inodes (>= 0xF0000000).
	linuxInitPIDNamespaceInode uint64 = 0xEFFFFFFC

	mutrunPrefix = "mutrun"
)

// The options that may stand between an interpreter and its script here. Each of them takes no value and leaves the next word the script,
// so any other option ends the reading and the command passes.
var (
	mutrunPythonFlags = regexp.MustCompile(`^-[BEIOSsuv]+$`)
	mutrunShellFlags  = regexp.MustCompile(`^-[eux]+$`)
	mutrunShells      = []string{"sh", "bash", "dash", "zsh", "ksh"}
)

// inOwnPIDNamespace reports whether the hook runs in a child PID namespace, by the function the policy holds or, without one or without a
// policy, by /proc/self/ns/pid. Another system than Linux has no box that praetorctl mutant run could start, so the reminder is quiet there.
func (p *Policy) inOwnPIDNamespace() bool {
	if p != nil && p.ownPIDNamespace != nil {
		return p.ownPIDNamespace()
	}
	return runtime.GOOS != "linux" || isOwnPIDNamespaceLink(func() (string, error) {
		return os.Readlink("/proc/self/ns/pid")
	})
}

// isOwnPIDNamespaceLink reports whether the link names a PID namespace other than the initial one of the host. A nil reader, a failed read
// and an ill-formed link count as the host.
func isOwnPIDNamespaceLink(readLink func() (string, error)) bool {
	if readLink == nil {
		return false
	}
	link, err := readLink()
	if err != nil {
		return false
	}
	trimmed := strings.TrimSpace(link)
	if !strings.HasPrefix(trimmed, "pid:[") || !strings.HasSuffix(trimmed, "]") {
		return false
	}
	numText := trimmed[len("pid:[") : len(trimmed)-1]
	inode, err := strconv.ParseUint(numText, 10, 64)
	if err != nil || inode == 0 || inode == linuxInitPIDNamespaceInode {
		return false
	}
	return true
}

// mutrunRefusal words the refusal of a private mutant runner: it names the target and points to `praetorctl mutant run`.
func mutrunRefusal(target string) string {
	msg := fmt.Sprintf("private mutant runner prohibited outside PID namespace: %s; "+
		"run boxed mutants via: praetorctl mutant run --spec FILE --repo DIR (docs/guides/mutant-runner.md)", target)
	return boundReason(refusal("HISS", msg))
}

// judgeMutrun reminds of the shared runner: it refuses the usual ways to call a file named mutrun while the hook is in the initial PID
// namespace (mutrunCalled), also behind the wrappers that the admission check follows. It is a list of what is refused, so that a command
// which only reads, searches or commits such a file passes: whatever the list does not know passes, a text that the shell reader cannot
// follow included.
func (p *Policy) judgeMutrun(command string) Verdict {
	if !strings.Contains(command, mutrunPrefix) || p.inOwnPIDNamespace() {
		return Verdict{Outcome: Allow}
	}
	segments, ok := commandParts(command)
	if !ok {
		return Verdict{Outcome: Allow}
	}
	for i := 0; i < len(segments) && i < admissionMaxSegments; i++ {
		segment := readAdmissionSegment(segments[i])
		first := admissionPath{at: skipPrelude(segment.source)}
		reason, _ := walkCommandPaths(segment, first, func(cur admissionPath, name string) ([]admissionPath, string, string) {
			if target := mutrunCalled(segment.source[cur.at:], name); target != "" {
				return nil, mutrunRefusal(target), ""
			}
			return wrappedPaths(segment, cur, name), "", ""
		})
		if reason != "" {
			return Verdict{Outcome: Deny, Reason: reason}
		}
	}
	return Verdict{Outcome: Allow}
}

// mutrunCalled returns the mutrun file that the command words call, "" for none: as the first word of `uv run`, or as the script of Python
// or a shell (mutrunScript). name is the base name of the first word.
func mutrunCalled(words []hiss.ShellArgument, name string) string {
	switch {
	case len(words) == 0 || words[0].Data: // a word of an array or a pattern of case calls nothing
		return ""
	case name == "uv" && len(words) > 2 && words[1].Literal() == "run":
		return mutrunFile(words[2])
	case pythonInterpreter.MatchString(name):
		return mutrunScript(words, mutrunPythonFlags)
	case slices.Contains(mutrunShells, name):
		return mutrunScript(words, mutrunShellFlags)
	}
	// A file called by its own path is not looked for. The reader has names of variables, sums, pieces of patterns and the words behind
	// $EDITOR in the same place, and each form that told them apart refused a command that only reads.
	return ""
}

// mutrunScript returns the mutrun file that an interpreter gets as its script behind options that flags knows, or the mutrun module behind
// the -m of Python, "" for anything else.
func mutrunScript(words []hiss.ShellArgument, flags *regexp.Regexp) string {
	for i := 1; i < len(words) && i < admissionMaxWords; i++ {
		word := words[i].Literal()
		if word == "-m" && flags == mutrunPythonFlags && i+1 < len(words) {
			module := words[i+1].Literal()
			return mutrunName(module[strings.LastIndexByte(module, '.')+1:])
		}
		if !flags.MatchString(word) {
			return mutrunFile(words[i])
		}
	}
	return ""
}

// mutrunFile returns the base name of a word that names a file beginning with mutrun, "" for another one and for a folder.
func mutrunFile(word hiss.ShellArgument) string {
	for _, reading := range readings(word) {
		if name := mutrunName(path.Base(strings.ReplaceAll(reading, `\`, "/"))); name != "" && !strings.HasSuffix(reading, "/") {
			return name
		}
	}
	return ""
}

// mutrunName returns name when it begins with mutrun, else "".
func mutrunName(name string) string {
	if strings.HasPrefix(name, mutrunPrefix) {
		return name
	}
	return ""
}
