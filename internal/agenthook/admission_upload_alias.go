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
	if step.gitConfigEnv {
		return uploadUnreadable("Git configuration from environment is ambiguous")
	}
	for depth := 0; depth < maxUploadSources; depth++ {
		next, reason, done := s.stepGitInvocation(ctx, step, args)
		if done {
			return reason
		}
		args = next
	}
	return uploadUnreadable("too many Git alias expansions")
}

// stepGitInvocation inspects one Git argument layer and returns expanded arguments when an alias continues.
func (s *uploadScan) stepGitInvocation(ctx context.Context, step pushJudgement, args []string) ([]string, string, bool) {
	git := gitUploadOptions(step.workDir, args)
	if git.index >= len(args) {
		return nil, "", true
	}
	name := args[git.index]
	if isGitUpload(name) {
		step.shape, step.args = "git "+name, args
		return nil, s.judgeUpload(ctx, &step), true
	}
	if name == "config" {
		s.recordGitConfigWrite(args[git.index+1:])
	}
	alias, err := s.lookupUploadAlias(ctx, git, name)
	if err != nil {
		return nil, uploadUnreadable("cannot read Git alias " + name + ": " + err.Error()), true
	}
	if alias == "" {
		return nil, "", true
	}
	if shell, ok := strings.CutPrefix(alias, "!"); ok {
		return nil, s.inspectGitShellAlias(ctx, step, git, shell, args[git.index+1:]), true
	}
	expanded := expandGitUploadAlias(args, git.index, alias)
	if len(expanded) == 0 || len(expanded) > admissionMaxWords {
		return nil, uploadUnreadable("Git alias arguments are unreadable or over the word bound"), true
	}
	return expanded, "", false
}

// lookupUploadAlias filters aliases and lookup errors for real Git built-ins, which take precedence over aliases.
func (s *uploadScan) lookupUploadAlias(ctx context.Context, git gitUploadInvocation, name string) (string, error) {
	affected := s.writesAffectAlias(name)
	var alias string
	var err error
	if !affected {
		alias, err = git.alias(ctx, name)
		if alias == "" && err == nil {
			return "", nil
		}
	}
	if s.isGitBuiltin(ctx, name) {
		return "", nil
	}
	if affected {
		return "", errors.New("alias depends on an earlier git config write")
	}
	return alias, err
}

// isGitBuiltin loads Git's built-in command list once and reports whether name is a built-in.
func (s *uploadScan) isGitBuiltin(ctx context.Context, name string) bool {
	if s.gitBuiltins == nil {
		list, listErr := util.RunGitBytes(ctx, "", 8192, "--list-cmds=builtins")
		if listErr == nil {
			s.gitBuiltins = strings.Fields(string(list.Stdout))
		}
	}
	return slices.Contains(s.gitBuiltins, name)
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
	path := s.launchPath
	return s.enqueue(uploadLocation{dir: dir, host: step.apiHost, path: &path}, shell)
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

type gitConfigMode int

const (
	gitConfigDefault gitConfigMode = iota
	gitConfigWrite
	gitConfigRename
	gitConfigRead
	gitConfigEdit
	// gitConfigRemoveSection removes the section its first operand names; like an unset key it
	// changes what a later alias lookup resolves, so it is recorded as a write.
	gitConfigRemoveSection
)

// recordGitConfigWrite records alias, include, and edit mutations from a git config invocation.
func (s *uploadScan) recordGitConfigWrite(args []string) {
	mode, positionals := parseGitConfigArgs(gitConfigDefault, args)
	mode, positionals = resolveGitConfigSubcommand(mode, positionals)
	s.applyGitConfigPositionals(mode, positionals)
}

// resolveGitConfigSubcommand handles Git 2.46+ subcommands even when global git config flags precede them.
func resolveGitConfigSubcommand(mode gitConfigMode, positionals []string) (gitConfigMode, []string) {
	if mode != gitConfigDefault || len(positionals) == 0 || strings.ContainsRune(positionals[0], '.') {
		return mode, positionals
	}
	switch positionals[0] {
	case "edit":
		return gitConfigEdit, nil
	case "list", "get":
		return gitConfigRead, nil
	case "set", "unset":
		return gitConfigWrite, positionals[1:]
	case "remove-section":
		return gitConfigRemoveSection, positionals[1:]
	case "rename-section":
		return gitConfigRename, positionals[1:]
	default:
		return gitConfigEdit, nil
	}
}

// applyGitConfigPositionals applies the parsed git config action to the collected positional operands.
func (s *uploadScan) applyGitConfigPositionals(mode gitConfigMode, positionals []string) {
	switch mode {
	case gitConfigEdit:
		s.gitConfigOpaque = true
	case gitConfigRead:
	case gitConfigRename, gitConfigRemoveSection:
		s.recordSectionOperands(mode, positionals)
	case gitConfigWrite:
		if len(positionals) == 0 {
			s.gitConfigOpaque = true
			return
		}
		s.recordGitConfigKey(positionals[0])
	default:
		if len(positionals) >= 2 {
			s.recordGitConfigKey(positionals[0])
		} else if len(positionals) == 1 && hasUnresolvedTargetSyntax(positionals[0]) {
			s.gitConfigOpaque = true
		}
	}
}

// recordSectionOperands records the sections a rename (its source and destination) or a removal
// names; fewer operands than the action takes make configuration opaque.
func (s *uploadScan) recordSectionOperands(mode gitConfigMode, positionals []string) {
	need := 1
	if mode == gitConfigRename {
		need = 2
	}
	if len(positionals) < need {
		s.gitConfigOpaque = true
		return
	}
	for i := 0; i < need; i++ {
		s.recordGitConfigSection(positionals[i])
	}
}

// parseGitConfigArgs scans git config flags and collects positional arguments.
func parseGitConfigArgs(mode gitConfigMode, args []string) (gitConfigMode, []string) {
	var positionals []string
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		arg := args[i]
		if arg == "--" {
			return mode, append(positionals, args[i+1:]...)
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		if hasUnresolvedTargetSyntax(arg) {
			return gitConfigEdit, nil
		}
		nextMode, skipNext := classifyGitConfigFlag(mode, arg, i+1 < len(args))
		mode = nextMode
		if skipNext {
			i++
		}
	}
	return mode, positionals
}

// classifyGitConfigFlag updates the git config mode for one option and reports whether it consumes the next word.
func classifyGitConfigFlag(mode gitConfigMode, arg string, hasNext bool) (gitConfigMode, bool) {
	flag, _, inline := strings.Cut(arg, "=")
	separate := !inline && hasNext
	switch flag {
	case "-e", "--edit":
		return gitConfigEdit, false
	case "--add", "--replace-all", "--unset", "--unset-all":
		return gitConfigWrite, false
	case "--rename-section":
		return gitConfigRename, false
	case "--remove-section":
		return gitConfigRemoveSection, false
	case "--blob", "--get-color", "--get-colorbool":
		return gitConfigRead, separate
	case "-f", "--file", "-t", "--type", "--default", "--comment", "--value", "--scope":
		return mode, separate
	case "--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "-h", "--help":
		return gitConfigRead, false
	default:
		return classifyShortGitConfigFlags(mode, arg, hasNext)
	}
}

// classifyShortGitConfigFlags handles bundled short flags and attached or separate -f/-t operands.
func classifyShortGitConfigFlags(mode gitConfigMode, arg string, hasNext bool) (gitConfigMode, bool) {
	if strings.HasPrefix(arg, "--") {
		return mode, false
	}
	for i := 1; i < len(arg) && i < admissionMaxWords; i++ {
		switch arg[i] {
		case 'e':
			return gitConfigEdit, false
		case 'l', 'h':
			mode = gitConfigRead
		case 'f', 't':
			return mode, i+1 == len(arg) && hasNext
		}
	}
	return mode, false
}

// recordGitConfigSection marks configuration opaque when a renamed or removed section is, or
// becomes, alias or include.
func (s *uploadScan) recordGitConfigSection(name string) {
	if name == "" || hasUnresolvedTargetSyntax(name) {
		s.gitConfigOpaque = true
		return
	}
	section, _, _ := strings.Cut(strings.ToLower(name), ".")
	if section == "alias" || section == "include" || section == "includeif" {
		s.gitConfigOpaque = true
	}
}

// recordGitConfigKey records a written git config key under alias., include., or includeIf.
func (s *uploadScan) recordGitConfigKey(key string) {
	if key == "" || hasUnresolvedTargetSyntax(key) {
		s.gitConfigOpaque = true
		return
	}
	section, rest, hasDot := strings.Cut(key, ".")
	switch strings.ToLower(section) {
	case "include", "includeif":
		s.gitConfigOpaque = true
	case "alias":
		s.recordAliasConfigKey(rest, hasDot)
	}
}

// recordAliasConfigKey records a direct alias.<name> key or an exact-case alias.<name>.command key.
func (s *uploadScan) recordAliasConfigKey(rest string, hasDot bool) {
	if !hasDot || rest == "" {
		s.gitConfigOpaque = true
		return
	}
	if strings.ContainsRune(rest, '.') {
		const suffix = ".command"
		cut := len(rest) - len(suffix)
		if cut > 0 && strings.EqualFold(rest[cut:], suffix) {
			s.writtenExactAliases = append(s.writtenExactAliases, rest[:cut])
		}
		return
	}
	s.writtenAliases = append(s.writtenAliases, strings.ToLower(rest))
}

// writesAffectAlias reports whether an earlier git config write could affect alias resolution for name.
func (s *uploadScan) writesAffectAlias(name string) bool {
	return s.gitConfigOpaque || slices.Contains(s.writtenAliases, strings.ToLower(name)) || slices.Contains(s.writtenExactAliases, name)
}
