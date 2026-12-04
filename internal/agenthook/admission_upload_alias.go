// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

type gitUploadInvocation struct {
	dir            string
	index          int
	config         []string
	opaque         bool
	customCheckout bool
	overridePush   bool
}

// inspectGit follows Git aliases in the target checkout while retaining the caller's admission wrapper.
func (s *uploadScan) inspectGit(ctx context.Context, step pushJudgement, args []string) string {
	for depth := 0; depth < maxUploadSources; depth++ {
		git := gitUploadOptions(step.workDir, args)
		if git.index >= len(args) {
			return ""
		}
		name := args[git.index]
		if isGitUpload(name) {
			step.shape, step.args = "git "+name, args
			return s.judgeUpload(ctx, &step)
		}
		alias, err := s.lookupUploadAlias(ctx, git, name)
		if err != nil {
			return uploadUnreadable("cannot read Git alias " + name)
		}
		if alias == "" {
			return ""
		}
		if shell, ok := strings.CutPrefix(alias, "!"); ok {
			return s.inspectGitShellAlias(ctx, step, git, shell, args[git.index+1:])
		}
		args = expandGitUploadAlias(args, git.index, alias)
		if len(args) == 0 || len(args) > admissionMaxWords {
			return uploadUnreadable("Git alias arguments are unreadable or over the word bound")
		}
	}
	return uploadUnreadable("too many Git alias expansions")
}

// lookupUploadAlias filters aliases and lookup errors for real Git built-ins, which take precedence over aliases.
func (s *uploadScan) lookupUploadAlias(ctx context.Context, git gitUploadInvocation, name string) (string, error) {
	alias, err := git.alias(ctx, name)
	if alias == "" && err == nil {
		return "", nil
	}
	if s.gitBuiltins == nil {
		list, listErr := util.RunGitBytes(ctx, "", 8192, "--list-cmds=builtins")
		if listErr == nil {
			s.gitBuiltins = strings.Fields(string(list.Stdout))
		}
	}
	if slices.Contains(s.gitBuiltins, name) {
		return "", nil
	}
	return alias, err
}

// gitUploadOptions locates the subcommand and the configuration Git would read there.
func gitUploadOptions(dir string, args []string) gitUploadInvocation {
	git := gitUploadInvocation{dir: dir}
	for i := 0; i < len(args) && i < admissionMaxWords; i = git.index {
		name, value, end := directoryOption(args, i)
		if !strings.HasPrefix(name, "-") {
			break
		}
		git.index = end + 1
		git.recordOption(name, value)
	}
	return git
}

// recordOption tracks repository selectors and inline aliases without forwarding arbitrary Git configuration.
func (g *gitUploadInvocation) recordOption(name, value string) {
	switch name {
	case "-C":
		if value != "" {
			g.dir = uploadDirectory(g.dir, []string{value})
		}
	case "--git-dir", "--work-tree":
		g.opaque = g.opaque || value == "" || hasUnresolvedTargetSyntax(value)
		g.customCheckout = true
		g.config = append(g.config, name+"="+value)
	case "-c":
		g.recordInlineConfig(value)
	case "--config-env", "--bare":
		g.opaque = true
	}
}

// recordInlineConfig forwards only alias declarations and tracks other options unsafe for a nested upload.
func (g *gitUploadInvocation) recordInlineConfig(value string) {
	key, _, _ := strings.Cut(value, "=")
	section, _, _ := strings.Cut(strings.ToLower(key), ".")
	if section == "alias" {
		g.config = append(g.config, "-c", value)
		return
	}
	g.opaque = g.opaque || section == "include" || section == "includeif"
	g.overridePush = g.overridePush || validateGitPushConfigArg(value) != nil
}

// alias reads matching aliases in Git configuration order with bounded output and without invoking any value.
func (g gitUploadInvocation) alias(ctx context.Context, name string) (string, error) {
	if g.dir == "" || g.opaque || hasUnresolvedTargetSyntax(name) || strings.ContainsAny(name, "\x00\r\n") {
		return "", errors.New("alias lookup requires literal repository and configuration")
	}
	pattern := `^alias\.((` + regexp.QuoteMeta(strings.ToLower(name)) + `)|(` + regexp.QuoteMeta(name) + `\.command))$`
	args := append(slices.Clone(g.config), "config", "--includes", "--null", "--get-regexp", pattern)
	out, err := util.RunGitBytes(ctx, g.dir, MaxInputBytes, args...)
	if util.GitAnsweredUnset(ctx, err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return lastUploadAlias(string(out.Stdout))
}

// lastUploadAlias decodes the final NUL-delimited key/value record, which takes precedence.
func lastUploadAlias(output string) (string, error) {
	records := strings.TrimSuffix(output, "\x00")
	last := records[strings.LastIndexByte(records, 0)+1:]
	_, value, ok := strings.Cut(last, "\n")
	if !ok {
		return "", errors.New("alias has no configuration value")
	}
	return value, nil
}

// expandGitUploadAlias reads an alias as one argument list and preserves the original Git options and operands.
func expandGitUploadAlias(args []string, index int, alias string) []string {
	parsed, ok := hiss.ReadShellCommandSource(alias, admissionMaxLines, nil)
	if !ok || len(parsed.Commands) != 1 || len(parsed.Comments) != 0 || len(parsed.HereDocuments) != 0 {
		return nil
	}
	command := parsed.Commands[0]
	words := uploadWords(command)
	if len(words) == 0 || len(words) != len(command.Words)+len(command.Prefix) || command.Separator != "" {
		return nil
	}
	return slices.Concat(args[:index], uploadValues(words), args[index+1:])
}

// inspectGitShellAlias schedules Git's shell alias from the repository root.
func (s *uploadScan) inspectGitShellAlias(ctx context.Context, step pushJudgement, git gitUploadInvocation, shell string, args []string) string {
	if git.opaque || git.overridePush || git.customCheckout {
		return uploadUnreadable("Git shell alias overrides the repository or push configuration")
	}
	dir, err := uploadAliasRoot(ctx, git.dir)
	if err != nil {
		return uploadUnreadable("cannot resolve the Git shell alias directory")
	}
	if len(args) > 0 {
		if !singleUploadAliasCommand(shell) {
			return uploadUnreadable("Git shell alias arguments require one literal command")
		}
		shell += " " + quoteUploadArguments(args)
	}
	return s.enqueue(uploadLocation{dir, step.apiHost}, shell)
}

// uploadAliasRoot resolves the root Git uses for shell aliases, or retains the directory outside a checkout.
func uploadAliasRoot(ctx context.Context, dir string) (string, error) {
	dir, _, err := uploadScriptPath(dir, ".")
	if err != nil {
		return "", err
	}
	root, err := repositoryRoot(ctx, dir)
	if root == "" {
		root = dir
	}
	return root, err
}

// singleUploadAliasCommand limits Git's implicit argument forwarding to simple commands.
func singleUploadAliasCommand(source string) bool {
	// Anything that could change where Git's appended "$@" lands is refused.
	return !strings.ContainsAny(source, "\n\r;&|()<>#`$\\")
}

// quoteUploadArguments joins literal arguments for the shared shell reader.
func quoteUploadArguments(args []string) string {
	words := make([]string, 0, len(args))
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		words = append(words, util.QuotePOSIXShellArg(args[i]))
	}
	return strings.Join(words, " ")
}
