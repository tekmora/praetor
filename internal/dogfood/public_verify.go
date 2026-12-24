package dogfood

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/hiss"
)

// PublicVerification exposes the bounded checks independently of their verdict.
type PublicVerification struct {
	PolicySHA256     string                  `json:"policy_sha256,omitempty"`
	MaxFuncLOC       int                     `json:"max_func_loc,omitempty"`
	BaselineSHA256   string                  `json:"baseline_sha256,omitempty"`
	BaselineVerified bool                    `json:"baseline_verified,omitempty"`
	LockVerified     bool                    `json:"lock_verified"`
	ContextVerified  bool                    `json:"context_verified"`
	Scan             *hiss.ScanReport        `json:"scan,omitempty"`
	Ratchet          *baseline.RatchetResult `json:"ratchet,omitempty"`
	// UnreadDecision is what the verdict on changed shell units no rule ran over was decided with and the report does not
	// hold otherwise. It is absent where the checkout declares no shell-unread exception.
	UnreadDecision *PublicUnreadDecision `json:"unread_shell_decision,omitempty"`
}

// PublicUnreadDecision is the input of one unread-shell verdict: the shell-unread entries of the checkout's manifest and the time
// they were judged at. A saved report keeps both, because it holds no manifest and an entry expires.
type PublicUnreadDecision struct {
	DecidedAt  time.Time          `json:"decided_at"`
	Exceptions []config.Exception `json:"exceptions"`
}

type publicPolicyAnchor struct {
	snapshotLimits *SnapshotLimits
	Policy         *config.EffectivePolicy
	Scan           *hiss.ScanReport
	ImageRefs      []baseline.Infraction
	SecretFindings []baseline.Infraction
	// run is what a replay holds the retained suite to; a replayed decision must be dated inside its time.
	run repairBounds
	// declared are the shell-unread entries committed at the source commit; a replayed decision may hold no other.
	declared []config.Exception
	// unreadable says that those entries could not be read, so that the case is unproven and no entry is held against them.
	unreadable bool
}

func applyPublicAttempt(ctx context.Context, opts adopt.AdoptOptions, original publicTree, anchor publicPolicyAnchor, number int) PublicAttempt {
	attempt := PublicAttempt{Number: number}
	var err error
	attempt.Adoption, err = adopt.Adopt(ctx, opts)
	if err := publicAdoptionError(attempt.Adoption, err); err != nil {
		attempt.Error = err.Error()
		return attempt
	}
	if err := matchPublicPolicy(anchor.Policy, attempt.Adoption.EffectivePolicy); err != nil {
		attempt.Error = err.Error()
		return attempt
	}
	after, snapshot, err := snapshotTreeWithLimits(ctx, opts.Path, false, anchor.snapshotLimits)
	attempt.Snapshot = &snapshot
	if err != nil {
		attempt.Error = err.Error()
		return attempt
	}
	attempt.TreeDigest = after.digest()
	attempt.ChangedFiles = after.changed(original)
	attempt.Verification, err = verifyPublicCheckout(ctx, opts.Path, anchor, attempt.ChangedFiles)
	if err != nil {
		attempt.Error = err.Error()
	}
	return attempt
}

// verifyPublicCheckout runs the public verification of an adopted checkout: policy, lock, baseline, context, ratchet over the
// changed files and the changed shell units no rule ran over.
func verifyPublicCheckout(ctx context.Context, dir string, anchor publicPolicyAnchor, changed []string) (*PublicVerification, error) {
	result := &PublicVerification{}
	if err := validatePublicAnchor(anchor); err != nil {
		return result, err
	}
	policy, err := config.LoadEffectivePolicyContext(ctx, config.EffectiveOptions{Root: dir, Audit: true})
	if err != nil {
		return result, fmt.Errorf("verify effective policy: %w", err)
	}
	if err := matchPublicPolicy(anchor.Policy, policy); err != nil {
		return result, err
	}
	result.LockVerified = true
	result.PolicySHA256, result.MaxFuncLOC = policy.SHA256, policy.Policy.Complexity.MaxFuncLOC
	result.BaselineSHA256, err = verifyPublicBaseline(ctx, dir, anchor.Scan, anchor.ImageRefs, anchor.SecretFindings)
	if err != nil {
		return result, err
	}
	result.BaselineVerified = true
	if err := compiler.NewTranspiler().VerifyContext(ctx, filepath.Join(dir, "AGENTS.md"), dir); err != nil {
		return result, fmt.Errorf("verify context: %w", err)
	}
	result.ContextVerified = true
	result.Scan, err = scanPublicTree(ctx, dir, anchor.Policy)
	if err != nil {
		return result, err
	}
	base := publicScanBaseline(anchor.Scan)
	result.Ratchet = baseline.EvaluateRatchet(base, publicInfractions(result.Scan), changed)
	result.UnreadDecision = publicUnreadDecision(policy, time.Now())
	unread := judgePublicUnread(result.Scan, changed, result.UnreadDecision)
	if !result.Ratchet.Passed {
		return result, errors.Join(errors.New(result.Ratchet.Summary()), unread)
	}
	return result, unread
}

// publicUnreadDecision is what the unread-shell verdict under policy's manifest is decided with at now, nil when the manifest
// declares no shell-unread entry: no entry then excuses anything, whatever the day.
func publicUnreadDecision(policy *config.EffectivePolicy, now time.Time) *PublicUnreadDecision {
	entries := config.ExceptionsFor(policy.ManifestExceptions(), config.ExceptionRuleShellUnread)
	if len(entries) == 0 {
		return nil
	}
	return &PublicUnreadDecision{DecidedAt: now, Exceptions: entries}
}

// judgePublicUnread is praetorctl audit's verdict on changed shell units no rule ran over (config.JudgeUnreadShell), under the
// entries and on the day of decision, or under no entry without one.
func judgePublicUnread(scan *hiss.ScanReport, changed []string, decision *PublicUnreadDecision) error {
	var entries []config.Exception
	at := time.Now()
	if decision != nil {
		entries, at = decision.Exceptions, decision.DecidedAt
	}
	return config.JudgeUnreadShell(scan.Unread, changed, entries, at).Err()
}

func scanPublicTree(ctx context.Context, dir string, policy *config.EffectivePolicy) (*hiss.ScanReport, error) {
	if err := validatePublicPolicy(policy); err != nil {
		return nil, err
	}
	// The policy's complexity limits ride along so the retained report measures what the
	// audit would; the measurements land in report.Complexity and never in the ratchet. So do
	// the HISS exceptions the tree's manifest declares and documents, which the audit honours
	// too; one left unhonoured scans as undeclared, so its warning changes no verdict.
	scanOpts, _ := policy.HISSScanOptions(dir, hiss.ScanOptions{})
	report, err := hiss.Scan(ctx, dir, scanOpts)
	if err != nil {
		return report, err
	}
	if err := validatePublicScan(report); err != nil {
		return report, err
	}
	return report, nil
}

// publicInfractions keys a retained scan the way every ratchet keys one (hiss.ConvertToBaseline).
// A scan retained before findings carried anchors yields line-keyed entries.
func publicInfractions(scan *hiss.ScanReport) []baseline.Infraction {
	return hiss.ConvertToBaseline(scan.Violations)
}
