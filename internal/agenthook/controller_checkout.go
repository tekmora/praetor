package agenthook

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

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
// cannot resolve a path all refuse: the guard fails closed.
func controllerCheckoutMismatch(ctx context.Context, declared, root string, rootErr error) string {
	switch {
	case !filepath.IsAbs(declared):
		return ControllerCheckoutEnv + " needs absolute path"
	case rootErr != nil:
		return "repository root unresolved: " + boundReason(rootErr.Error())
	case root == "":
		return "no repository, checkout differs from " + ControllerCheckoutEnv
	}
	same, err := sameCheckout(ctx, runtime.GOOS, declared, root)
	switch {
	case err != nil:
		return "checkout comparison failed: " + boundReason(err.Error())
	case !same:
		return "checkout differs from " + ControllerCheckoutEnv
	}
	return ""
}

// sameCheckout reports whether two absolute paths name one checkout: each resolved through
// symlinks (util.ResolveExistingPath), then compared exactly, or ignoring case where the
// operating system's default file system does (windows and darwin).
func sameCheckout(ctx context.Context, goos, first, second string) (bool, error) {
	left, err := util.ResolveExistingPath(ctx, first)
	if err != nil {
		return false, fmt.Errorf("resolve controller checkout: %w", err)
	}
	right, err := util.ResolveExistingPath(ctx, second)
	if err != nil {
		return false, fmt.Errorf("resolve repository root: %w", err)
	}
	if caseInsensitiveHost(goos) {
		return strings.EqualFold(left, right), nil
	}
	return left == right, nil
}

// caseInsensitiveHost reports the operating systems whose default file system ignores case.
func caseInsensitiveHost(goos string) bool {
	return goos == "windows" || goos == "darwin"
}
