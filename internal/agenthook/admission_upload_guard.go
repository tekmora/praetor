// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

// matchPushGuard checks the committed guard path, exact bytes, and prior commands in the chain.
func matchPushGuard(ctx context.Context, dir, path string, body []byte, input uploadInput) (bool, error) {
	root, relPath, wantSum, ok, err := committedPushGuardSpec(ctx, dir)
	if err != nil || !ok {
		return false, err
	}
	if filepath.Clean(joinRepoDir(root, relPath)) != path {
		return false, nil
	}
	digest := sha256.Sum256(body)
	if !strings.EqualFold(wantSum, hex.EncodeToString(digest[:])) {
		return false, fmt.Errorf("declared push guard %q: SHA-256 mismatch", path)
	}
	if err := checkPushGuardChain(dir, path, input); err != nil {
		return false, err
	}
	return true, nil
}

// committedPushGuardSpec resolves the repository root and committed push guard declaration.
func committedPushGuardSpec(ctx context.Context, dir string) (root, relPath, sum string, ok bool, err error) {
	if dir == "" {
		return "", "", "", false, nil
	}
	root, err = repositoryRoot(ctx, dir)
	if err != nil || root == "" {
		return "", "", "", false, err
	}
	manifest, err := committedPushGuardManifest(ctx, root)
	if err != nil || manifest == nil || manifest.Adoption == nil || manifest.Adoption.PushGuard == nil {
		return "", "", "", false, err
	}
	guard := manifest.Adoption.PushGuard
	return root, guard.Path, guard.SHA256, true, nil
}

// checkPushGuardChain refuses a guard invocation preceded by a command or redirection that may write the guard.
func checkPushGuardChain(dir, guardPath string, input uploadInput) error {
	commands := input.parsed.Commands
	limit := min(input.index, len(commands))
	for i := 0; i < limit && i < admissionMaxSegments; i++ {
		if commandMayWriteGuard(dir, guardPath, commands[i], true) {
			return fmt.Errorf("declared push guard %q may be modified before invocation", guardPath)
		}
	}
	if input.index >= 0 && input.index < len(commands) && guardRedirectionWrites(dir, guardPath, commands[input.index], false) {
		return fmt.Errorf("declared push guard %q may be modified before invocation", guardPath)
	}
	return nil
}

// commandMayWriteGuard reports whether one shell command or its redirections can write guardPath.
func commandMayWriteGuard(dir, guardPath string, command hiss.ShellCodeCommand, rejectNonLiteral bool) bool {
	words := uploadWords(command)
	step, argv := uploadInvocation(uploadLocation{dir: dir}, uploadValues(words))
	redirDir := step.workDir
	if len(argv) > 0 && step.name == "cd" {
		redirDir = ""
	}
	if guardRedirectionWrites(redirDir, guardPath, command, rejectNonLiteral) {
		return true
	}
	if len(argv) == 0 {
		return false
	}
	cmdWords := words[len(words)-len(argv):]
	if cmdWords[0].Expansion {
		return guardArgsMatch(step.workDir, guardPath, cmdWords[1:], false)
	}
	return guardWriterInvocation(step.workDir, guardPath, step.name, cmdWords[1:])
}

// guardRedirectionWrites reports whether any output redirection on command can write guardPath.
func guardRedirectionWrites(dir, guardPath string, command hiss.ShellCodeCommand, rejectNonLiteral bool) bool {
	all := slices.Concat(command.Prefix, command.Words)
	for i := 0; i < len(all) && i < admissionMaxWords; i++ {
		target, expanded, isWrite, next := outputRedirectionTarget(all, i)
		i = next
		if !isWrite {
			continue
		}
		if rejectNonLiteral && isNonLiteralGuardTarget(target, expanded) {
			return true
		}
		if !isNonLiteralGuardTarget(target, expanded) && guardLiteralMatches(dir, guardPath, target, false) {
			return true
		}
	}
	return false
}

// outputRedirectionTarget extracts the operand of a file-writing redirection or advances past an input redirection.
func outputRedirectionTarget(all []hiss.ShellCodeWord, i int) (target string, expanded, isWrite bool, next int) {
	redirect := uploadRedirect.FindString(all[i].Code)
	if redirect == "" {
		return "", false, false, i
	}
	op := strings.TrimLeft(redirect, "0123456789")
	if isInputRedirection(op) {
		if len(redirect) == len(all[i].Code) {
			return "", false, false, i + 1
		}
		return "", false, false, i
	}
	target, expanded, next = redirectionOperand(all, i, redirect)
	if op == ">&" && !expanded && isDescriptorTarget(target) {
		return "", false, false, next
	}
	return target, expanded, true, next
}

// isInputRedirection reports whether a stripped redirection operator only reads input or duplicates stdin.
func isInputRedirection(op string) bool {
	return op == "<" || op == "<<" || op == "<<-" || op == "<<<" || op == "<&"
}

// redirectionOperand returns the attached or following word of a redirection operator.
func redirectionOperand(all []hiss.ShellCodeWord, i int, redirect string) (string, bool, int) {
	if len(redirect) < len(all[i].Code) {
		return strings.TrimPrefix(all[i].Value, redirect), all[i].Expansion, i
	}
	if i+1 >= len(all) {
		return "", true, i
	}
	return all[i+1].Value, all[i+1].Expansion, i + 1
}

// isDescriptorTarget reports whether a >& operand closes or duplicates a numeric file descriptor.
func isDescriptorTarget(target string) bool {
	if target == "-" {
		return true
	}
	if target == "" {
		return false
	}
	for i := 0; i < len(target) && i < admissionMaxWords; i++ {
		if target[i] < '0' || target[i] > '9' {
			return false
		}
	}
	return true
}

// guardWriterInvocation reports whether a recognized file-writing command can modify guardPath.
func guardWriterInvocation(dir, guardPath, name string, args []hiss.ShellCodeWord) bool {
	switch name {
	case "tee":
		return teeWritesGuard(dir, guardPath, args)
	case "cp", "mv", "install", "ln":
		return copyWritesGuard(dir, guardPath, name, args)
	case "sed":
		return sedWritesGuard(dir, guardPath, args)
	case "dd":
		return ddWritesGuard(dir, guardPath, args)
	case "git":
		return gitWritesGuard(dir, guardPath, args)
	default:
		return false
	}
}

// teeWritesGuard checks whether tee writes to guardPath or a non-literal operand.
func teeWritesGuard(dir, guardPath string, args []hiss.ShellCodeWord) bool {
	endOpts := false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if !endOpts && w.Value == "--" {
			endOpts = true
			continue
		}
		if !endOpts && isFlagWord(w.Value) && !w.Expansion {
			continue
		}
		if w.Value != "-" && guardTargetMatches(dir, guardPath, w.Value, w.Expansion, false) {
			return true
		}
	}
	return false
}

// copyWritesGuard checks whether cp, mv, install, or ln can write or replace guardPath.
func copyWritesGuard(dir, guardPath, name string, args []hiss.ShellCodeWord) bool {
	targetDir, hasTargetDir, operands := copyGuardOperands(args)
	if name == "mv" && guardArgsMatch(dir, guardPath, operands, false) {
		return true
	}
	if hasTargetDir {
		return guardTargetMatches(dir, guardPath, targetDir.Value, targetDir.Expansion, true)
	}
	if len(operands) == 0 {
		return false
	}
	last := operands[len(operands)-1]
	if guardTargetMatches(dir, guardPath, last.Value, last.Expansion, true) {
		return true
	}
	return isSingleArgLinkToGuard(dir, guardPath, name, operands)
}

// isSingleArgLinkToGuard handles 1-operand ln, which creates a link named filepath.Base(target) in dir.
func isSingleArgLinkToGuard(dir, guardPath, name string, operands []hiss.ShellCodeWord) bool {
	if name != "ln" || len(operands) != 1 {
		return false
	}
	return guardTargetMatches(dir, guardPath, filepath.Base(operands[0].Value), operands[0].Expansion, false)
}

// copyGuardOperands separates -t/--target-directory from positional operands for cp, mv, install, and ln.
func copyGuardOperands(args []hiss.ShellCodeWord) (hiss.ShellCodeWord, bool, []hiss.ShellCodeWord) {
	var (
		targetDir hiss.ShellCodeWord
		hasTarget bool
		operands  []hiss.ShellCodeWord
		endOpts   bool
	)
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if !endOpts && w.Value == "--" {
			endOpts = true
			continue
		}
		if !endOpts && isFlagWord(w.Value) {
			dirWord, matched, next := parseCopyFlag(args, i)
			if matched {
				targetDir, hasTarget = dirWord, true
			}
			i = next
			continue
		}
		operands = append(operands, w)
	}
	return targetDir, hasTarget, operands
}

// isFlagWord reports whether raw starts with a hyphen option prefix rather than stdin/stdout "-".
func isFlagWord(raw string) bool {
	return strings.HasPrefix(raw, "-") && raw != "-"
}

// parseCopyFlag advances past one option of cp, mv, install, or ln and extracts any target-directory value.
func parseCopyFlag(args []hiss.ShellCodeWord, i int) (hiss.ShellCodeWord, bool, int) {
	w := args[i]
	if w.Expansion {
		return w, true, i
	}
	if after, ok := strings.CutPrefix(w.Value, "--target-directory="); ok {
		return hiss.ShellCodeWord{Value: after}, true, i
	}
	if dirWord, matched, next := parseSeparateTargetDir(args, i); matched {
		return dirWord, true, next
	}
	valueFlags := []string{"-S", "--suffix", "-g", "--group", "-m", "--mode", "-o", "--owner", "-Z", "--context"}
	if slices.Contains(valueFlags, w.Value) && i+1 < len(args) {
		return hiss.ShellCodeWord{}, false, i + 1
	}
	return hiss.ShellCodeWord{}, false, i
}

// parseSeparateTargetDir handles -t, --target-directory, and combined short -t flags.
func parseSeparateTargetDir(args []hiss.ShellCodeWord, i int) (hiss.ShellCodeWord, bool, int) {
	v := args[i].Value
	if v == "-t" || v == "--target-directory" {
		return nextOrExpandedGuardWord(args, i)
	}
	after, ok := shortFlagValue(v, 't')
	if !ok {
		return hiss.ShellCodeWord{}, false, i
	}
	if after != "" {
		return hiss.ShellCodeWord{Value: after}, true, i
	}
	return nextOrExpandedGuardWord(args, i)
}

// nextOrExpandedGuardWord consumes args[i+1] or returns an expanded sentinel when missing.
func nextOrExpandedGuardWord(args []hiss.ShellCodeWord, i int) (hiss.ShellCodeWord, bool, int) {
	if i+1 >= len(args) {
		return hiss.ShellCodeWord{Expansion: true}, true, i
	}
	return args[i+1], true, i + 1
}

// shortFlagValue finds flag in a short option cluster and returns any attached value.
func shortFlagValue(raw string, flag byte) (string, bool) {
	if !strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "--") {
		return "", false
	}
	idx := strings.IndexByte(raw[1:], flag)
	if idx < 0 {
		return "", false
	}
	return raw[2+idx:], true
}

// sedWritesGuard reports whether sed runs in-place on guardPath or an unresolved target.
func sedWritesGuard(dir, guardPath string, args []hiss.ShellCodeWord) bool {
	inPlace, hasScript, operands := parseSedArguments(args)
	if !inPlace {
		return false
	}
	if !hasScript && len(operands) > 0 {
		operands = operands[1:]
	}
	if len(operands) == 0 {
		return true
	}
	return guardArgsMatch(dir, guardPath, operands, false)
}

// parseSedArguments detects sed -i/--in-place, explicit -e/-f scripts, and remaining positional operands.
func parseSedArguments(args []hiss.ShellCodeWord) (inPlace, hasScript bool, operands []hiss.ShellCodeWord) {
	endOpts := false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if !endOpts && w.Value == "--" {
			endOpts = true
			continue
		}
		if !endOpts && isFlagWord(w.Value) {
			ip, sc, next := stepSedOption(args, i)
			inPlace = inPlace || ip
			hasScript = hasScript || sc
			i = next
			continue
		}
		operands = append(operands, w)
	}
	return inPlace, hasScript, operands
}

// stepSedOption classifies one sed option and advances the index past any separate option argument.
func stepSedOption(args []hiss.ShellCodeWord, i int) (inPlace, hasScript bool, next int) {
	v := args[i].Value
	if v == "--in-place" || strings.HasPrefix(v, "--in-place=") {
		return true, false, i
	}
	if slices.Contains([]string{"-e", "-f", "--expression", "--file"}, v) {
		return false, true, min(i+1, len(args)-1)
	}
	if strings.HasPrefix(v, "--expression=") || strings.HasPrefix(v, "--file=") {
		return false, true, i
	}
	if strings.HasPrefix(v, "--") {
		return false, false, i
	}
	return stepSedShortCluster(args, i, v[1:])
}

// stepSedShortCluster scans a sed short-option cluster for -i/-I and attached or separate -e/-f arguments.
func stepSedShortCluster(args []hiss.ShellCodeWord, i int, cluster string) (inPlace, hasScript bool, next int) {
	for j := 0; j < len(cluster) && j < admissionMaxWords; j++ {
		c := cluster[j]
		if c == 'i' || c == 'I' {
			return true, false, skipEmptyBackupSuffix(args, i, j+1 == len(cluster))
		}
		if c == 'e' || c == 'f' {
			return false, true, consumeClusterOperand(args, i, j+1 == len(cluster))
		}
	}
	return false, false, i
}

// skipEmptyBackupSuffix consumes a separate empty backup suffix immediately following standalone sed -i/-I.
func skipEmptyBackupSuffix(args []hiss.ShellCodeWord, i int, trailing bool) int {
	if trailing && i+1 < len(args) && args[i+1].Value == "" {
		return i + 1
	}
	return i
}

// consumeClusterOperand advances past args[i+1] when a short flag takes its operand from the next word.
func consumeClusterOperand(args []hiss.ShellCodeWord, i int, trailing bool) int {
	if trailing && i+1 < len(args) {
		return i + 1
	}
	return i
}

// ddWritesGuard reports whether dd specifies an output file that may write guardPath.
func ddWritesGuard(dir, guardPath string, args []hiss.ShellCodeWord) bool {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if after, ok := strings.CutPrefix(w.Value, "of="); ok {
			if guardTargetMatches(dir, guardPath, after, w.Expansion, false) {
				return true
			}
			continue
		}
		if w.Expansion && !strings.Contains(w.Value, "=") {
			return true
		}
	}
	return false
}

// gitWritesGuard reports whether git show, cat-file, checkout, or restore names guardPath.
func gitWritesGuard(dir, guardPath string, args []hiss.ShellCodeWord) bool {
	gitDir, sub, rest := splitGitGuardCommand(dir, args)
	switch sub {
	case "show", "cat-file":
		return gitGuardArgsMatch(gitDir, guardPath, rest, false)
	case "checkout", "restore":
		return gitGuardArgsMatch(gitDir, guardPath, rest, true)
	default:
		return false
	}
}

// splitGitGuardCommand consumes Git global options, tracks -C/--work-tree, and returns the subcommand and its arguments.
func splitGitGuardCommand(dir string, args []hiss.ShellCodeWord) (string, string, []hiss.ShellCodeWord) {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		v := args[i].Value
		if v == "--" {
			return gitSubcommandAfterDash(dir, args, i)
		}
		if !strings.HasPrefix(v, "-") {
			return dir, v, args[i+1:]
		}
		dir, i = stepGitGlobalOption(dir, args, i)
	}
	return dir, "", nil
}

// gitSubcommandAfterDash extracts the Git subcommand following an explicit "--" global option terminator.
func gitSubcommandAfterDash(dir string, args []hiss.ShellCodeWord, i int) (string, string, []hiss.ShellCodeWord) {
	if i+1 < len(args) {
		return dir, args[i+1].Value, args[i+2:]
	}
	return dir, "", nil
}

// stepGitGlobalOption updates the tracked Git directory or skips a value-taking Git global flag.
func stepGitGlobalOption(dir string, args []hiss.ShellCodeWord, i int) (string, int) {
	v := args[i].Value
	if v == "-C" || v == "--work-tree" {
		return stepGitDirOption(dir, args, i)
	}
	if after, ok := strings.CutPrefix(v, "--work-tree="); ok {
		return joinGuardDir(dir, after, args[i].Expansion), i
	}
	valueOpts := []string{"-c", "--git-dir", "--namespace", "--super-prefix", "--config-env"}
	if slices.Contains(valueOpts, v) && i+1 < len(args) {
		return dir, i + 1
	}
	return dir, i
}

// stepGitDirOption applies a separate -C or --work-tree value to the tracked Git directory.
func stepGitDirOption(dir string, args []hiss.ShellCodeWord, i int) (string, int) {
	if i+1 >= len(args) {
		return "", i
	}
	return joinGuardDir(dir, args[i+1].Value, args[i+1].Expansion), i + 1
}

// joinGuardDir resolves a literal subdirectory against dir, returning empty on ambiguity.
func joinGuardDir(dir, next string, expanded bool) string {
	resolved := homeTarget(next)
	if resolved == "" || expanded || hasUnresolvedTargetSyntax(resolved) {
		return ""
	}
	if filepath.IsAbs(resolved) {
		return filepath.Clean(resolved)
	}
	if dir == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(dir, resolved))
}

// gitGuardArgsMatch checks --output/-o flags and object/file operands of git show, cat-file, checkout, and restore.
func gitGuardArgsMatch(dir, guardPath string, args []hiss.ShellCodeWord, allowDir bool) bool {
	endOpts := false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if !endOpts && w.Value == "--" {
			endOpts = true
			continue
		}
		if !endOpts && isFlagWord(w.Value) {
			matched, next := checkGitGuardOption(dir, guardPath, args, i)
			if matched {
				return true
			}
			i = next
			continue
		}
		if guardTargetMatches(dir, guardPath, stripGitRevisionPrefix(w.Value), w.Expansion, allowDir) {
			return true
		}
	}
	return false
}

// checkGitGuardOption checks --output/-o on git commands and skips values of non-path options.
func checkGitGuardOption(dir, guardPath string, args []hiss.ShellCodeWord, i int) (bool, int) {
	w := args[i]
	if w.Expansion || strings.HasPrefix(w.Value, "--pathspec-from-file=") {
		return true, i
	}
	if after, ok := strings.CutPrefix(w.Value, "--output="); ok {
		return guardTargetMatches(dir, guardPath, after, false, false), i
	}
	if w.Value == "--output" || w.Value == "-o" {
		return checkNextGitOutputArg(dir, guardPath, args, i)
	}
	if w.Value == "--pathspec-from-file" {
		return true, i
	}
	if slices.Contains([]string{"-s", "--source", "-U", "--unified"}, w.Value) && i+1 < len(args) {
		return false, i + 1
	}
	return false, i
}

// checkNextGitOutputArg checks the separate operand of --output or -o against guardPath.
func checkNextGitOutputArg(dir, guardPath string, args []hiss.ShellCodeWord, i int) (bool, int) {
	if i+1 >= len(args) {
		return true, i
	}
	return guardTargetMatches(dir, guardPath, args[i+1].Value, args[i+1].Expansion, false), i + 1
}

// stripGitRevisionPrefix extracts the path portion of a rev:path object spec such as HEAD:push_guard.
func stripGitRevisionPrefix(value string) string {
	idx := strings.LastIndexByte(value, ':')
	if idx < 0 || isWindowsDrivePrefix(value, idx) {
		return value
	}
	return value[idx+1:]
}

// isWindowsDrivePrefix reports whether a colon at index 1 is a Windows drive separator such as C:/path.
func isWindowsDrivePrefix(value string, colonIdx int) bool {
	return colonIdx == 1 && len(value) > 2 && (value[2] == '/' || value[2] == '\\')
}

// guardArgsMatch reports whether any word in args is non-literal or matches guardPath.
func guardArgsMatch(dir, guardPath string, args []hiss.ShellCodeWord, allowDir bool) bool {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		if guardTargetMatches(dir, guardPath, args[i].Value, args[i].Expansion, allowDir) {
			return true
		}
	}
	return false
}

// isNonLiteralGuardTarget reports whether raw is empty or contains runtime expansion or glob syntax.
func isNonLiteralGuardTarget(raw string, expanded bool) bool {
	resolved := homeTarget(raw)
	return resolved == "" || expanded || hasUnresolvedTargetSyntax(resolved)
}

// guardTargetMatches reports whether raw is non-literal or resolves to guardPath.
func guardTargetMatches(dir, guardPath, raw string, expanded, allowDir bool) bool {
	if isNonLiteralGuardTarget(raw, expanded) {
		return true
	}
	return guardLiteralMatches(dir, guardPath, raw, allowDir)
}

// guardLiteralMatches reports whether a literal path resolves to guardPath or, when allowDir is set, an ancestor.
func guardLiteralMatches(dir, guardPath, raw string, allowDir bool) bool {
	resolved := homeTarget(raw)
	if !filepath.IsAbs(resolved) {
		if dir == "" {
			return true
		}
		resolved = filepath.Join(dir, resolved)
	}
	resolved = filepath.Clean(resolved)
	candCanon := resolveCandidatePath(resolved)
	guardCanon := resolveCandidatePath(guardPath)
	if resolved == guardPath || candCanon == guardCanon {
		return true
	}
	if !allowDir {
		return false
	}
	rel, err := filepath.Rel(candCanon, guardCanon)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveCandidatePath resolves symlinks on path or its parent directory when present on disk.
func resolveCandidatePath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return filepath.Clean(resolved)
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(parent, filepath.Base(path))
	}
	return filepath.Clean(path)
}

// committedPushGuardManifest reads the origin-tracking default branch without consulting the index or worktree.
func committedPushGuardManifest(ctx context.Context, root string) (*config.Manifest, error) {
	branch, recorded, err := util.ReadOriginHeadBranch(ctx, root)
	if err != nil {
		return nil, err
	}
	if !recorded {
		branch, err = declaredPushGuardBase(ctx, root)
		if err != nil {
			return nil, err
		}
	}
	if !config.ValidBranchName(branch) {
		return nil, fmt.Errorf("invalid push guard base branch %q", branch)
	}
	manifest, err := pushGuardManifestAt(ctx, root, "refs/remotes/origin/"+branch)
	if !recorded && manifest != nil && branch != forge.FallbackDefaultBranch && manifest.Repository.DefaultBranch != branch {
		return nil, fmt.Errorf("push guard base %q does not declare itself as the default branch", branch)
	}
	return manifest, err
}

// declaredPushGuardBase uses only the branch name from the current commit when origin/HEAD is absent.
func declaredPushGuardBase(ctx context.Context, root string) (string, error) {
	manifest, err := pushGuardManifestAt(ctx, root, "HEAD")
	if manifest != nil && manifest.Repository.DefaultBranch != "" {
		return manifest.Repository.DefaultBranch, err
	}
	return forge.FallbackDefaultBranch, err
}

// pushGuardManifestAt reads a regular manifest blob from one locally available commit.
func pushGuardManifestAt(ctx context.Context, root, ref string) (*config.Manifest, error) {
	commit, status, err := util.RunGitProbeStatus(ctx, root, 128, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil || status == 1 {
		return nil, err
	}
	tree, err := util.RunGitProbe(ctx, root, 512, "ls-tree", "-z", strings.TrimSpace(string(commit.Stdout)), "--", config.ManifestFileName)
	if err != nil {
		return nil, fmt.Errorf("list push guard declaration at %s: %w", ref, err)
	}
	entries, err := util.ParseGitTreeListing(tree.Stdout, false, 1)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	if !entries[0].RegularBlob() {
		return nil, fmt.Errorf("push guard declaration at %s is not a regular file", ref)
	}
	data, err := util.RunGitProbe(ctx, root, MaxInputBytes, "cat-file", "blob", entries[0].Object)
	if err != nil {
		return nil, fmt.Errorf("read push guard declaration at %s: %w", ref, err)
	}
	manifest, err := config.DecodeManifest(data.Stdout)
	if err != nil {
		return nil, fmt.Errorf("decode push guard declaration at %s: %w", ref, err)
	}
	return manifest, nil
}
