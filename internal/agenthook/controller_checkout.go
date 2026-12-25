package agenthook

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// ControllerCheckoutEnv names the environment variable declaring the one checkout whose
// sessions may use a client's structured question tool. The engine renders it into the
// user-level settings of every client that documents environment settings
// (docs/guides/controller-checkout.md); the question-tool call reads it here.
const ControllerCheckoutEnv = config.ControllerCheckoutEnv

// genericQuestionChannel names the destination of a refused question when no
// SessionAskHintEnv supplies one.
const genericQuestionChannel = "as ASK or DECISION lines to controller"

// evaluateQuestionTool judges one structured question-tool call: the worker role first, then
// the controller-checkout guard. A call that is not the client's question tool is Allow.
func evaluateQuestionTool(ctx context.Context, row Registration, canonical Canonical, in Invocation) Verdict {
	if verdict := evaluateWorkerQuestion(row, canonical, readSessionRole(in.Getenv)); verdict.Outcome != Allow {
		return verdict
	}
	return evaluateControllerCheckout(ctx, row, canonical, in)
}

// evaluateControllerCheckout refuses a question-tool call made outside the checkout named by
// ControllerCheckoutEnv. With the variable unset nothing changes: the call is allowed, and a
// checkout holding the fleet marker (config.FleetTopologyFile) gets a notice naming the
// missing variable, so a client whose settings were never projected is not silent.
func evaluateControllerCheckout(ctx context.Context, row Registration, canonical Canonical, in Invocation) Verdict {
	if !questionToolCall(row, canonical) || in.Getenv == nil {
		return Verdict{Outcome: Allow}
	}
	declared := in.Getenv(ControllerCheckoutEnv)
	root, rootErr := resolveWorkspaceRoot(ctx, canonical.Workspaces, in.WorkDir)
	if declared == "" {
		return missingControllerCheckout(root, rootErr)
	}
	detail := controllerCheckoutMismatch(ctx, declared, root, rootErr)
	if detail == "" {
		return Verdict{Outcome: Allow}
	}
	reason := "[BLOCKED BY HISS] question tool " + questionTools[row.Client] + " refused: " + detail +
		"; send questions " + readAskChannel(in.Getenv).lineChannel()
	return Verdict{Outcome: Deny, Reason: reason}
}

// confineSessionRole marks role outside the controller checkout when ControllerCheckoutEnv is
// set and root differs from it, by the same comparison that refuses the question tool
// (controllerCheckoutMismatch). A session outside it needs the ask channel, so the hint is read
// here unless a worker role already read it. An unset variable and the controller root leave
// role unchanged.
func confineSessionRole(ctx context.Context, role sessionRole, root string, getenv func(string) string) sessionRole {
	if getenv == nil {
		return role
	}
	declared := getenv(ControllerCheckoutEnv)
	if declared == "" || controllerCheckoutMismatch(ctx, declared, root, nil) == "" {
		return role
	}
	if !role.worker {
		channel := readAskChannel(getenv)
		role.askHint, role.hintNote = channel.askHint, channel.hintNote
	}
	role.outside = true
	return role
}

// missingControllerCheckout is the Allow of an unset ControllerCheckoutEnv. Only a resolved
// root that holds the fleet marker adds the notice; an unresolved root adds none.
func missingControllerCheckout(root string, rootErr error) Verdict {
	if rootErr != nil || root == "" || !util.FileExists(filepath.Join(root, config.FleetTopologyFile)) {
		return Verdict{Outcome: Allow}
	}
	return Verdict{Outcome: Allow, Notice: ControllerCheckoutEnv + " unset in fleet checkout: question tool not confined to controller checkout"}
}

// controllerCheckoutMismatch answers why a call is refused, or "" when root is the declared
// checkout. A value that is not an absolute path, an unresolved root and a comparison that
// cannot resolve a path all refuse: the guard fails closed. The answer is fixed text: it
// carries neither a path nor the text of the error behind it (a resolver error quotes the
// path it failed on, and a refusal names no path).
func controllerCheckoutMismatch(ctx context.Context, declared, root string, rootErr error) string {
	switch {
	case !filepath.IsAbs(declared):
		return ControllerCheckoutEnv + " needs absolute path"
	case rootErr != nil:
		return "repository root unresolved"
	case root == "":
		return "no repository, checkout differs from " + ControllerCheckoutEnv
	}
	same, err := sameCheckout(ctx, declared, root)
	switch {
	case err != nil:
		return "checkout comparison failed"
	case !same:
		return "checkout differs from " + ControllerCheckoutEnv
	}
	return ""
}

// declarationConsequence ends every DeclarationNotice: what the operator gets from the finding.
const declarationConsequence = "; the question-tool guard compares git repository roots, so it refuses every session, the controller's included"

// DeclarationNotice answers why a declared checkout can never match a session's repository
// root, or "" when it is the root of a repository: the guard compares the git toplevel of the
// session's folder with the declared path (controllerCheckoutMismatch, same root lookup and
// same comparison), so a declared folder that holds no repository, or lies inside one, refuses
// the controller's own session. It is operator-facing text for the settings projection, not the
// hook's refusal, so it may name the repository root to declare instead.
func DeclarationNotice(ctx context.Context, declared string) string {
	root, err := ResolveRoot(ctx, nil, declared)
	switch {
	case err != nil:
		return "declared checkout does not resolve to a git repository root" + declarationConsequence
	case root == "":
		return "declared checkout is not inside a git repository" + declarationConsequence
	}
	same, err := sameCheckout(ctx, declared, root)
	switch {
	case err != nil:
		return "declared checkout cannot be compared with its repository root" + declarationConsequence
	case !same:
		return "declared checkout is a folder inside the git repository " + root + ", declare that root instead" + declarationConsequence
	}
	return ""
}

// sameCheckout reports whether two absolute paths name one checkout: each resolved through
// symlinks (util.ResolveExistingPath), then compared by file identity (util.SameFile, os.SameFile
// over a stat bounded by ctx), never by spelling. Folder names that differ only in case are one
// checkout on a case-insensitive file system and two on a case-sensitive one (a macOS volume
// formatted case sensitive, or Linux), and symlink aliases of one folder are one; the file
// system decides. A path that does not exist names no checkout, so it is a mismatch, not an
// error. Both paths go through filepath.Abs first, so `..` is read lexically, not by the kernel
// (`link/..`): a declared path is a hand-set environment value, and its lexical meaning is the
// one intended.
func sameCheckout(ctx context.Context, first, second string) (bool, error) {
	return sameCheckoutBy(ctx, first, second, util.SameFile)
}

// sameCheckoutBy is sameCheckout over the given file identity, so a test can state the
// identities a host cannot produce (two spellings of one folder that no symlink joins, and one
// spelling that reaches two folders).
func sameCheckoutBy(ctx context.Context, first, second string, same util.SameFileFunc) (bool, error) {
	left, err := util.ResolveExistingPath(ctx, first)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve controller checkout: %w", err)
	}
	right, err := util.ResolveExistingPath(ctx, second)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve repository root: %w", err)
	}
	identical, err := same(ctx, left, right)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("compare controller checkout with repository root: %w", err)
	}
	return identical, nil
}
