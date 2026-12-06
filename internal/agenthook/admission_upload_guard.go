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

// checkPushGuardChain refuses a guard invocation preceded by a non-allow-listed command or a guard-writing redirection.
func checkPushGuardChain(dir, guardPath string, input uploadInput) error {
	if !priorOuterStatementsAllowed(input) || !priorListStatementsAllowed(input.list.Statements, input.index) {
		return fmt.Errorf("declared push guard %q may be modified before invocation", guardPath)
	}
	statements := input.list.Statements
	if input.index < 0 || input.index >= len(statements) {
		return nil
	}
	current := statements[input.index]
	if !substitutionsAllowedBeforeGuard(current.Substitutions) || guardRedirectionWrites(dir, guardPath, current.Command) {
		return fmt.Errorf("declared push guard %q may be modified before invocation", guardPath)
	}
	return nil
}

// priorOuterStatementsAllowed checks top-level statements preceding an enclosing substitution list.
func priorOuterStatementsAllowed(input uploadInput) bool {
	if input.list.Span == input.parsed.List.Span {
		return true
	}
	outer := input.parsed.List.Statements
	for i := 0; i < len(outer) && i < admissionMaxSegments; i++ {
		if outer[i].Span[1] <= input.list.Span[0] && !isAllowedPriorGuardStatement(outer[i]) {
			return false
		}
	}
	return true
}

// priorListStatementsAllowed checks that every statement before limit in statements is on the read-only allow-list.
func priorListStatementsAllowed(statements []hiss.ShellStatement, limit int) bool {
	end := min(limit, len(statements))
	for i := 0; i < end && i < admissionMaxSegments; i++ {
		if !isAllowedPriorGuardStatement(statements[i]) {
			return false
		}
	}
	return true
}

// substitutionsAllowedBeforeGuard checks nested substitutions evaluated before the guard command itself executes.
func substitutionsAllowedBeforeGuard(subs []hiss.ShellCommandList) bool {
	for i := 0; i < len(subs) && i < admissionMaxSegments; i++ {
		if !priorListStatementsAllowed(subs[i].Statements, len(subs[i].Statements)) {
			return false
		}
	}
	return true
}

// isAllowedPriorGuardStatement reports whether stmt is literal, free of output redirections, and on the read-only allow-list.
func isAllowedPriorGuardStatement(stmt hiss.ShellStatement) bool {
	if len(stmt.Substitutions) > 0 {
		return false
	}
	all := slices.Concat(stmt.Command.Prefix, stmt.Command.Words)
	if hasOutputRedirection(all) || slices.ContainsFunc(all, expandsUploadWord) {
		return false
	}
	words := uploadWords(stmt.Command)
	if len(words) == 0 {
		return false
	}
	return isAllowedPriorGuardCommand(words[0].Value, words[1:])
}

// isAllowedPriorGuardCommand checks the read-only command allow-list permitted before a push guard invocation.
func isAllowedPriorGuardCommand(name string, args []hiss.ShellCodeWord) bool {
	switch name {
	case "cd":
		return isAllowedGuardCD(args)
	case "true", ":", "test", "echo":
		return true
	case "[":
		return len(args) > 0 && args[len(args)-1].Value == "]"
	case "printf":
		return !hasPrintfVarOption(args)
	case "git":
		return isAllowedGuardGit(args)
	default:
		return false
	}
}

// isAllowedGuardCD reports whether cd receives a single literal non-option directory argument.
func isAllowedGuardCD(args []hiss.ShellCodeWord) bool {
	if len(args) > 0 && args[0].Value == "--" {
		args = args[1:]
	}
	if len(args) != 1 || strings.HasPrefix(args[0].Value, "-") {
		return false
	}
	return !isNonLiteralGuardTarget(args[0].Value, args[0].Expansion)
}

// hasPrintfVarOption reports whether printf uses -v to assign into a shell variable.
func hasPrintfVarOption(args []hiss.ShellCodeWord) bool {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		v := args[i].Value
		if v == "--" || !strings.HasPrefix(v, "-") || v == "-" {
			return false
		}
		if strings.HasPrefix(v, "-v") {
			return true
		}
	}
	return false
}

// isAllowedGuardGit reports whether git invokes an allow-listed read-only subcommand without output-writing flags.
func isAllowedGuardGit(args []hiss.ShellCodeWord) bool {
	sub, rest, ok := splitAllowedGuardGit(args)
	if !ok {
		return false
	}
	switch sub {
	case "status", "rev-parse":
		return true
	case "fetch":
		return !hasGitOptionBeforeTerminator(rest, isGitUploadPackFlag)
	case "show", "log", "diff":
		return !hasGitOptionBeforeTerminator(rest, isGitOutputFlag)
	default:
		return false
	}
}

// splitAllowedGuardGit consumes safe read-only Git global flags and returns the subcommand and remaining arguments.
func splitAllowedGuardGit(args []hiss.ShellCodeWord) (string, []hiss.ShellCodeWord, bool) {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		v := args[i].Value
		if v == "--" {
			return gitSubcommandAfterTerminator(args, i)
		}
		if !strings.HasPrefix(v, "-") {
			return v, args[i+1:], true
		}
		next, ok := stepAllowedGitGlobalOption(args, i)
		if !ok {
			return "", nil, false
		}
		i = next
	}
	return "", nil, false
}

// gitSubcommandAfterTerminator returns the Git subcommand immediately after a "--" global option terminator.
func gitSubcommandAfterTerminator(args []hiss.ShellCodeWord, i int) (string, []hiss.ShellCodeWord, bool) {
	if i+1 >= len(args) {
		return "", nil, false
	}
	return args[i+1].Value, args[i+2:], true
}

// stepAllowedGitGlobalOption validates one safe Git global flag before the subcommand.
func stepAllowedGitGlobalOption(args []hiss.ShellCodeWord, i int) (int, bool) {
	switch args[i].Value {
	case "-C":
		if i+1 >= len(args) || isNonLiteralGuardTarget(args[i+1].Value, args[i+1].Expansion) {
			return i, false
		}
		return i + 1, true
	case "--no-pager", "-P", "--no-optional-locks", "--bare":
		return i, true
	default:
		return i, false
	}
}

// hasGitOptionBeforeTerminator reports whether any argument before "--" satisfies match.
func hasGitOptionBeforeTerminator(args []hiss.ShellCodeWord, match func(string) bool) bool {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		if args[i].Value == "--" {
			return false
		}
		if match(args[i].Value) {
			return true
		}
	}
	return false
}

// isGitOutputFlag reports whether raw writes diff, log, or show output or runs an external diff helper.
func isGitOutputFlag(raw string) bool {
	if raw == "--output" || strings.HasPrefix(raw, "--output=") || raw == "--ext-diff" {
		return true
	}
	return strings.HasPrefix(raw, "-o") && !strings.HasPrefix(raw, "--")
}

// isGitUploadPackFlag reports whether raw configures a custom upload-pack or exec helper on git fetch.
func isGitUploadPackFlag(raw string) bool {
	return raw == "--upload-pack" || strings.HasPrefix(raw, "--upload-pack=") || raw == "--exec" || strings.HasPrefix(raw, "--exec=")
}

// hasOutputRedirection reports whether words contain any file-writing shell redirection.
func hasOutputRedirection(all []hiss.ShellCodeWord) bool {
	for i := 0; i < len(all) && i < admissionMaxWords; i++ {
		_, _, isWrite, next := outputRedirectionTarget(all, i)
		i = next
		if isWrite {
			return true
		}
	}
	return false
}

// guardRedirectionWrites reports whether any output redirection on command can write guardPath.
func guardRedirectionWrites(dir, guardPath string, command hiss.ShellCodeCommand) bool {
	all := slices.Concat(command.Prefix, command.Words)
	for i := 0; i < len(all) && i < admissionMaxWords; i++ {
		target, expanded, isWrite, next := outputRedirectionTarget(all, i)
		i = next
		if isWrite && !isNonLiteralGuardTarget(target, expanded) && guardLiteralMatches(dir, guardPath, target) {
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
	// uploadRedirect tries ">" before ">&", so "2>&1" arrives as ">" with operand "&1": a descriptor
	// duplication, not a file write.
	if op == ">" && !expanded && strings.HasPrefix(target, "&") && isDescriptorTarget(target[1:]) {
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

// isNonLiteralGuardTarget reports whether raw is empty or contains runtime expansion or glob syntax.
func isNonLiteralGuardTarget(raw string, expanded bool) bool {
	resolved := homeTarget(raw)
	return resolved == "" || expanded || hasUnresolvedTargetSyntax(resolved)
}

// guardLiteralMatches reports whether a literal path resolves to guardPath.
func guardLiteralMatches(dir, guardPath, raw string) bool {
	resolved := homeTarget(raw)
	if !filepath.IsAbs(resolved) {
		if dir == "" {
			return true
		}
		resolved = filepath.Join(dir, resolved)
	}
	resolved = filepath.Clean(resolved)
	return resolved == guardPath || resolveCandidatePath(resolved) == resolveCandidatePath(guardPath)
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
