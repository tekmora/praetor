// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"slices"
	"strings"
)

type optKind uint8

const (
	optUnknown optKind = iota
	optFlag
	optOpt
	optReq
	optAmbiguous
)

// optionSpec defines short and long options for one CLI command or Git subcommand.
type optionSpec struct {
	shortReq         string
	shortOpt         string
	shortFlags       string
	longReq          []string
	longOpt          []string
	longFlags        []string
	positional       int
	exactLong        bool
	allowAssignments bool
	allowBareDash    bool
	allowSignedNum   bool
}

var wrapperSpecs = map[string]optionSpec{
	"builtin": {},
	"chrt": {
		shortReq: "TPD", shortFlags: "bdefiorRamphvV",
		longReq:    []string{"sched-runtime", "sched-period", "sched-deadline"},
		longFlags:  []string{"batch", "deadline", "ext", "fifo", "idle", "other", "rr", "reset-on-fork", "all-tasks", "max", "pid", "verbose", "help", "version"},
		positional: 1,
	},
	"command": {shortFlags: "pvV"},
	"env": {
		shortReq: "auCS", shortFlags: "i0v",
		longReq:          []string{"argv0", "env0-from", "unset", "chdir", "split-string"},
		longOpt:          []string{"block-signal", "default-signal", "ignore-signal"},
		longFlags:        []string{"ignore-environment", "null", "list-signal-handling", "debug", "help", "version"},
		allowAssignments: true,
		allowBareDash:    true,
	},
	"exec": {shortReq: "a", shortFlags: "cl"},
	"flock": {
		shortReq: "Ewl", shortFlags: "sxunoFhV",
		longReq:    []string{"timeout", "wait", "conflict-exit-code", "start", "length"},
		longFlags:  []string{"shared", "exclusive", "unlock", "nb", "nonblocking", "close", "no-fork", "fcntl", "verbose", "help", "version"},
		positional: 1,
	},
	"ionice": {
		shortReq: "cnpPu", shortFlags: "thV",
		longReq:   []string{"class", "classdata", "pid", "pgid", "uid"},
		longFlags: []string{"ignore", "help", "version"},
	},
	"nice": {
		shortReq:       "n",
		longReq:        []string{"adjustment"},
		longFlags:      []string{"help", "version"},
		allowSignedNum: true,
	},
	"nohup":  {longFlags: []string{"help", "version"}},
	"setsid": {shortFlags: "cfwhV", longFlags: []string{"ctty", "fork", "wait", "help", "version"}},
	"stdbuf": {
		shortReq:  "ioe",
		longReq:   []string{"input", "output", "error"},
		longFlags: []string{"help", "version"},
	},
	"sudo": {
		shortReq: "acCDghprRTtUu", shortFlags: "ABbEeHiIKklnNPSsVv",
		longReq:          []string{"apparmor-profile", "auth-type", "class", "close-from", "chdir", "group", "host", "prompt", "chroot", "role", "other-user", "command-timeout", "type", "user"},
		longOpt:          []string{"preserve-env"},
		longFlags:        []string{"askpass", "bell", "background", "edit", "set-home", "help", "login", "intercept", "remove-timestamp", "reset-timestamp", "list", "no-update", "non-interactive", "preserve-groups", "stdin", "shell", "version", "validate"},
		allowAssignments: true,
	},
	"systemd-run": {
		shortReq: "HMCupE", shortFlags: "hrdRtTPqvGS",
		longReq: []string{
			"host", "machine", "capsule", "unit", "property", "description", "slice",
			"expand-environment", "service-type", "uid", "gid", "nice", "working-directory",
			"root-directory", "setenv", "output", "json", "job-mode", "background",
			"path-property", "socket-property", "on-active", "on-boot", "on-startup",
			"on-unit-active", "on-unit-inactive", "on-calendar", "timer-property",
		},
		longFlags: []string{
			"help", "version", "no-ask-password", "user", "system", "scope", "slice-inherit",
			"no-block", "remain-after-exit", "wait", "send-sighup", "same-dir", "same-root-dir",
			"pty", "pty-late", "pipe", "quiet", "verbose", "collect", "shell", "ignore-failure",
			"no-pager", "on-timezone-change", "on-clock-change",
		},
	},
	"taskset": {
		shortFlags: "apchV",
		longFlags:  []string{"all-tasks", "pid", "cpu-list", "help", "version"},
		positional: 1,
	},
	"time": {
		shortReq: "of", shortFlags: "pavqV",
		longReq:   []string{"format", "output"},
		longFlags: []string{"portability", "append", "verbose", "quiet", "help", "version"},
	},
	"timeout": {
		shortReq: "ks", shortFlags: "fpv",
		longReq:    []string{"kill-after", "signal"},
		longFlags:  []string{"foreground", "preserve-status", "verbose", "help", "version"},
		positional: 1,
	},
	"xargs": {
		shortReq: "adEILnPs", shortOpt: "eil", shortFlags: "0oprtx",
		longReq:   []string{"arg-file", "delimiter", "max-args", "max-procs", "process-slot-var", "max-chars"},
		longOpt:   []string{"eof", "replace", "max-lines"},
		longFlags: []string{"null", "open-tty", "interactive", "no-run-if-empty", "show-limits", "verbose", "exit", "help", "version"},
	},
}

var suSpec = optionSpec{
	shortReq: "wgGs", shortFlags: "mplfhPTV",
	longReq:   []string{"whitelist-environment", "group", "supp-group", "shell", "command", "session-command"},
	longFlags: []string{"preserve-environment", "login", "fast", "pty", "no-pty", "help", "version"},
}

// Shell tables contain only options whose arity the guard understands.
// In particular, fish -C runs code and -D, -p and -f cannot be treated as flags.
var bashSpec = optionSpec{
	shortReq:   "oO",
	shortFlags: "ilrsDabefhkmnptuvxBCEHPTc",
	longFlags:  []string{"debug", "login", "noediting", "noprofile", "norc", "posix", "restricted", "verbose"},
}

var bourneSpec = optionSpec{shortReq: "o", shortFlags: "abcefhiklmnprstuvx"}
var zshSpec = optionSpec{shortReq: "o", shortFlags: "abcefhiklmnprstuvxDF"}
var cshSpec = optionSpec{shortFlags: "cefnsVvXx"}
var pwshSpec = optionSpec{longFlags: []string{"noprofile", "nologo", "noninteractive"}}
var fishSpec = optionSpec{
	shortFlags: "cilnNP",
	longFlags:  []string{"interactive", "login", "no-config", "no-execute", "private"},
}

// shellOptions selects an exact basename after removing a numeric version suffix.
func shellOptions(prog string) *optionSpec {
	switch shellVersion.ReplaceAllString(prog, "") {
	case "bash", "rbash":
		return &bashSpec
	case "sh", "dash", "ksh", "ksh93", "mksh", "oksh", "lksh", "posh", "yash", "ash", "hush":
		return &bourneSpec
	case "zsh", "rzsh":
		return &zshSpec
	case "csh", "tcsh":
		return &cshSpec
	case "pwsh":
		return &pwshSpec
	case "fish":
		return &fishSpec
	default:
		return nil
	}
}

var gitGlobalSpec = optionSpec{
	shortReq: "Cc", shortFlags: "vhpP",
	longReq:   []string{"git-dir", "work-tree", "namespace", "super-prefix", "config-env", "attr-source"},
	longOpt:   []string{"exec-path"},
	longFlags: []string{"version", "help", "html-path", "man-path", "info-path", "paginate", "no-pager", "no-replace-objects", "replace-objects", "no-lazy-fetch", "lazy-fetch", "no-optional-locks", "optional-locks", "no-advice", "advice", "bare", "literal-pathspecs", "glob-pathspecs", "noglob-pathspecs", "icase-pathspecs"},
	exactLong: true,
}

var gitSubcommandSpecs = map[string]optionSpec{
	"merge": withNegatedGitFlags(optionSpec{
		shortReq: "sXmF", shortOpt: "S", shortFlags: "nevq",
		longReq: []string{"cleanup", "strategy", "strategy-option", "message", "file", "into-name"},
		longOpt: []string{"log", "gpg-sign"},
		longFlags: []string{
			"stat", "summary", "compact-summary", "squash", "commit", "edit", "ff", "ff-only",
			"rerere-autoupdate", "verify-signatures", "verbose", "quiet", "abort", "quit",
			"continue", "allow-unrelated-histories", "progress", "autostash", "overwrite-ignore",
			"signoff", "no-verify", "verify",
		},
	}, "file", "ff-only", "no-verify", "verify"),
	"pull": withNegatedGitFlags(optionSpec{
		shortReq: "sXo", shortOpt: "rSj", shortFlags: "vqnaftpk46",
		longReq: []string{
			"cleanup", "strategy", "strategy-option", "upload-pack", "depth", "shallow-since",
			"shallow-exclude", "deepen", "refmap", "server-option", "negotiation-restrict",
			"negotiation-tip", "negotiation-include",
		},
		longOpt: []string{"recurse-submodules", "rebase", "log", "signoff", "gpg-sign", "jobs"},
		longFlags: []string{
			"verbose", "quiet", "progress", "stat", "summary", "compact-summary", "squash",
			"commit", "edit", "ff", "ff-only", "verify", "verify-signatures", "autostash",
			"allow-unrelated-histories", "all", "append", "force", "tags", "prune", "dry-run",
			"keep", "unshallow", "update-shallow", "ipv4", "ipv6", "show-forced-updates",
			"set-upstream",
		},
	}, "ff-only", "refmap", "unshallow"),
	"rebase": withNegatedGitFlags(optionSpec{
		shortReq: "sXxC", shortOpt: "Sr", shortFlags: "qvnfmikp",
		longReq: []string{"onto", "trailer", "whitespace", "empty", "exec", "strategy", "strategy-option"},
		longOpt: []string{"gpg-sign", "rebase-merges"},
		longFlags: []string{
			"keep-base", "no-verify", "quiet", "verbose", "no-stat", "signoff",
			"committer-date-is-author-date", "reset-author-date", "ignore-date",
			"ignore-whitespace", "force-rebase", "no-ff", "continue", "skip", "abort", "quit",
			"edit-todo", "show-current-patch", "apply", "merge", "interactive", "preserve-merges",
			"rerere-autoupdate", "keep-empty", "autosquash", "update-refs", "autostash",
			"allow-empty-message", "fork-point", "root", "reschedule-failed-exec",
			"reapply-cherry-picks", "verify", "stat", "ff",
		},
	}, "no-verify", "no-stat", "no-ff", "continue", "skip", "abort", "quit", "edit-todo", "show-current-patch", "apply", "merge", "interactive", "empty", "verify", "stat", "ff"),
	"cherry-pick": withNegatedGitFlags(optionSpec{
		shortReq: "mX", shortOpt: "S", shortFlags: "nesx",
		longReq: []string{"cleanup", "mainline", "strategy", "strategy-option", "empty"},
		longOpt: []string{"gpg-sign"},
		longFlags: []string{
			"quit", "continue", "abort", "skip", "no-commit", "edit", "signoff",
			"rerere-autoupdate", "ff", "allow-empty", "allow-empty-message",
			"keep-redundant-commits", "commit",
		},
	}, "quit", "continue", "abort", "skip", "no-commit", "empty", "commit"),
	"revert": withNegatedGitFlags(optionSpec{
		shortReq: "mX", shortOpt: "S", shortFlags: "nes",
		longReq: []string{"cleanup", "mainline", "strategy", "strategy-option"},
		longOpt: []string{"gpg-sign"},
		longFlags: []string{
			"quit", "continue", "abort", "skip", "no-commit", "edit", "signoff",
			"rerere-autoupdate", "reference", "commit",
		},
	}, "quit", "continue", "abort", "skip", "no-commit", "commit"),
	"checkout": withNegatedGitFlags(optionSpec{
		shortReq: "bBU", shortOpt: "t", shortFlags: "lqmfdp23",
		longReq: []string{"conflict", "orphan", "unified", "inter-hunk-context", "pathspec-from-file"},
		longOpt: []string{"recurse-submodules", "track"},
		longFlags: []string{
			"guess", "overlay", "auto-advance", "quiet", "progress", "merge", "detach",
			"force", "overwrite-ignore", "ignore-other-worktrees", "ours", "theirs", "patch",
			"ignore-skip-worktree-bits", "pathspec-file-nul",
		},
	}, "ours", "theirs", "unified", "inter-hunk-context"),
	"restore": withNegatedGitFlags(optionSpec{
		shortReq: "sU", shortFlags: "SWqmp23",
		longReq: []string{"source", "conflict", "unified", "inter-hunk-context", "pathspec-from-file"},
		longOpt: []string{"recurse-submodules"},
		longFlags: []string{
			"staged", "worktree", "ignore-unmerged", "overlay", "quiet", "progress", "merge",
			"ours", "theirs", "patch", "ignore-skip-worktree-bits", "pathspec-file-nul",
		},
	}, "ours", "theirs", "unified", "inter-hunk-context"),
	"checkout-index": withNegatedGitFlags(optionSpec{
		shortFlags: "afqnuz",
		longReq:    []string{"prefix", "stage"},
		longFlags: []string{
			"all", "ignore-skip-worktree-bits", "force", "quiet", "no-create", "index",
			"stdin", "temp", "create",
		},
	}, "no-create", "stage", "create"),
}

// withNegatedGitFlags adds --no-<name> boolean competitors for every negatable Git option.
func withNegatedGitFlags(spec optionSpec, nonNegatable ...string) optionSpec {
	seen := make(map[string]bool, len(spec.longFlags))
	for _, f := range spec.longFlags {
		seen[f] = true
	}
	for _, list := range [][]string{spec.longReq, spec.longOpt, spec.longFlags} {
		for _, opt := range list {
			if strings.HasPrefix(opt, "no-") || slices.Contains(nonNegatable, opt) {
				continue
			}
			neg := "no-" + opt
			if !seen[neg] {
				seen[neg] = true
				spec.longFlags = append(spec.longFlags, neg)
			}
		}
	}
	return spec
}

// resolveLongOption resolves an option body (without leading "--") by exact match or unambiguous prefix.
func resolveLongOption(spec optionSpec, name string) (string, optKind, bool) {
	if name == "" {
		return "", optUnknown, false
	}
	if canonical, kind, ok := matchExactLong(spec, name); ok {
		return canonical, kind, false
	}
	if spec.exactLong {
		return "", optUnknown, false
	}
	return matchPrefixLong(spec, name)
}

// matchExactLong reports an exact long-option match before prefix resolution.
func matchExactLong(spec optionSpec, name string) (string, optKind, bool) {
	if slices.Contains(spec.longReq, name) {
		return name, optReq, true
	}
	if slices.Contains(spec.longOpt, name) {
		return name, optOpt, true
	}
	if slices.Contains(spec.longFlags, name) {
		return name, optFlag, true
	}
	return "", optUnknown, false
}

// matchPrefixLong resolves unambiguous prefixes and flags mixed-arity ambiguity.
func matchPrefixLong(spec optionSpec, prefix string) (string, optKind, bool) {
	var matched string
	var kind optKind
	count, sawReq, sawOther := 0, false, false
	for _, entry := range spec.longReq {
		if strings.HasPrefix(entry, prefix) {
			matched, kind, sawReq = entry, optReq, true
			count++
		}
	}
	for _, entry := range spec.longOpt {
		if strings.HasPrefix(entry, prefix) {
			matched, kind, sawOther = entry, optOpt, true
			count++
		}
	}
	for _, entry := range spec.longFlags {
		if strings.HasPrefix(entry, prefix) {
			matched, kind, sawOther = entry, optFlag, true
			count++
		}
	}
	if count == 1 {
		return matched, kind, false
	}
	if count > 1 {
		return "", optAmbiguous, sawReq && sawOther
	}
	return "", optUnknown, false
}

// specValueTokens expands spec's required-value short and long options into standalone flag strings.
func specValueTokens(spec optionSpec, excludeLong ...string) []string {
	values := make([]string, 0, len(spec.shortReq)+len(spec.longReq))
	for i := 0; i < len(spec.shortReq); i++ {
		values = append(values, "-"+spec.shortReq[i:i+1])
	}
	var competitors []string
	for _, name := range spec.longReq {
		if slices.Contains(excludeLong, name) {
			competitors = append(competitors, "--"+name)
			continue
		}
		values = append(values, "--"+name)
	}
	for _, name := range spec.longOpt {
		competitors = append(competitors, "--"+name)
	}
	for _, name := range spec.longFlags {
		competitors = append(competitors, "--"+name)
	}
	return getoptValues(values, competitors...)
}

// buildAdmissionWrappers derives admission.go's wrapper table from wrapperSpecs.
func buildAdmissionWrappers() map[string]wrapperSpec {
	out := make(map[string]wrapperSpec, len(wrapperSpecs))
	for name, spec := range wrapperSpecs {
		if name == "sudo" {
			continue
		}
		var exclude []string
		if name == "env" {
			exclude = []string{"split-string"}
		}
		out[name] = wrapperSpec{
			values:     specValueTokens(spec, exclude...),
			positional: spec.positional,
		}
	}
	return out
}
