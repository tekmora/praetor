package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/bestpractices"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/mcp"
	"github.com/cordanaLLM/praetor/internal/readmepresentation"
	"github.com/cordanaLLM/praetor/internal/release"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// maxAuditGates bounds the governance gate loop (HISS-02).
	maxAuditGates = 16
)

// auditPaths carries the resolved input files of one standards_audit call.
type auditPaths struct {
	manifest string
	baseline string
	agents   string
	policy   config.EffectiveOptions
}

// auditGate is one governance check: it returns its [PASS] line, or an error whose
// text is the [FAIL] line.
type auditGate func(ctx context.Context) (string, error)

// runAuditGates executes the MCP governance audit: it runs the HISS invariant scanner
// against the recorded baseline and checks the policy-mandated repository files, so the
// summary reflects what was verified instead of an unconditional compliance claim.
func (s *Server) runAuditGates(ctx context.Context, p auditPaths) *mcp.ToolResult {
	var report mcpTextBuilder

	p.policy.Root, p.policy.ManifestPath, p.policy.Audit = s.rootDir, p.manifest, true
	effective, err := config.LoadEffectivePolicyContext(ctx, p.policy)
	if err != nil {
		return mcp.ErrorResult(fmt.Sprintf("[FAIL] Effective policy audit failed: %v", err))
	}
	manifest := effective.Manifest
	report.Template("audit: %s/%s governance.\nmanifest: pass; repository: %s/%s; version: %d.\npolicy: pass; evidence: %s.\n",
		manifest.Repository.Owner, manifest.Repository.Name, manifest.Repository.Owner,
		manifest.Repository.Name, manifest.Version, effective.Evidence())

	gates := s.auditGates(p, effective)
	passed, skipped := 0, ""
	for i := 0; i < len(gates) && i < maxAuditGates; i++ {
		if err := ctx.Err(); err != nil {
			report.Template("[FAIL] Audit cancelled: %v", err)
			return mcpComposedErrorResult(report.Text())
		}
		line, err := gates[i](ctx)
		if line != "" {
			report.External(line+"\n", mcpTextUntrusted)
		}
		if err != nil {
			// A gate error carries its own [FAIL] verdict and quotes repository paths.
			report.External(err.Error(), mcpTextUntrusted)
			return mcpComposedErrorResult(report.Text())
		}
		if adopt.RulesetSkipped(line) {
			skipped = "; skipped: 1 (branch protection: not checked in full, see [SKIP] line)"
			continue
		}
		passed++
	}

	report.Template("\nsummary: MCP audit gates; passed: %d/%d%s; repository: %s/%s; coverage: manifest, lockfile pins and digests, HISS ratchet, context sync, agent source caveman lint, branch protection, labels, supply chain, workflow triggers, build warnings, release token, README presentation, UI gates, hooks. "+
		"next: run 'praetorctl audit' for full CLI gate set: paperclip harness, runner matrix, hook activation, backlog caps.",
		passed+1, len(gates)+1, skipped, manifest.Repository.Owner, manifest.Repository.Name)
	return mcpComposedTextResult(report.Text())
}

// auditGates lists the governance gates runAuditGates runs after the manifest and policy gate,
// in order, over the resolved paths p and the effective policy.
func (s *Server) auditGates(p auditPaths, effective *config.EffectivePolicy) []auditGate {
	manifest := effective.Manifest
	return append([]auditGate{
		func(ctx context.Context) (string, error) {
			return auditLockfile(ctx, s.rootDir, p.policy.CatalogRoot, manifest)
		},
		func(ctx context.Context) (string, error) {
			return auditBaselineRatchetWithPolicy(ctx, s.rootDir, p.baseline, effective)
		},
		s.contextGroupGate(manifest, p.agents),
		// The CLI audit's caveman gate over nested AGENTS.md, personas and skills (#311).
		func(ctx context.Context) (string, error) { return compiler.AuditAgentSources(ctx, s.rootDir, p.agents) },
		func(ctx context.Context) (string, error) {
			return auditBranchProtection(ctx, manifest, s.rootDir, &effective.Policy)
		},
		func(context.Context) (string, error) { return adopt.AuditLabelTaxonomy(manifest, s.rootDir) },
		func(ctx context.Context) (string, error) {
			return adopt.AuditSupplyChain(ctx, adopt.SupplyChainOptions{
				Root: s.rootDir, Policy: &effective.Policy, Exceptions: manifest.Exceptions, Today: time.Now(),
			})
		},
		// The CLI audit's HISS-18 workflow trigger check (#817): findings warn, the gate passes.
		// Order: engine-hiss18-cross-repo-reusable-20261027.
		func(ctx context.Context) (string, error) {
			return forge.AuditWorkflowTriggers(ctx, forge.WorkflowTriggerOptions{
				Root: s.rootDir, Exceptions: manifest.Exceptions, Today: time.Now(),
				CalleesNotRead: "the MCP trigger check has no general forge reader",
			})
		},
		// The CLI audit's test-timeout gate (#1381): a workflow timeout above the bound fails.
		func(ctx context.Context) (string, error) {
			return forge.AuditTestTimeouts(ctx, forge.TestTimeoutOptions{
				Root: s.rootDir, Exceptions: manifest.Exceptions, Today: time.Now(),
				PinUpdateHint: func(ctx context.Context) string {
					return adopt.PinUpdateHint(ctx, s.rootDir, manifest, config.ExceptionRuleTestTimeout)
				},
			})
		},
		// The CLI audit's HISS-10 build-warnings gate (#816).
		func(ctx context.Context) (string, error) { return auditBuildWarnings(ctx, s.rootDir, manifest) },
		func(ctx context.Context) (string, error) { return auditReleaseToken(ctx, s.rootDir, manifest) },
		func(ctx context.Context) (string, error) {
			return auditReadmePresentation(ctx, s.rootDir, p.baseline, manifest)
		},
		func(context.Context) (string, error) { return flavor.AuditUIGates(s.rootDir, manifest) },
		func(ctx context.Context) (string, error) { return auditHookConfig(ctx, manifest, s.rootDir) },
	}, releaseE2EAuditGates(s.rootDir, manifest)...)
}

// contextGroupGate runs the editor selection, Renovate engine bump, Rust MSRV, bestpractices
// claims and context sync checks as one gate, so the gate group's existing summary count stays
// compatible; each check keeps its own verdict line. Order: engine-fr-rule-checks-20261027.
func (s *Server) contextGroupGate(manifest *config.Manifest, agents string) auditGate {
	return func(ctx context.Context) (string, error) {
		checks := []auditGate{
			func(ctx context.Context) (string, error) { return adopt.AuditEditorSelection(ctx, manifest, s.rootDir) },
			func(ctx context.Context) (string, error) {
				return adopt.AuditRenovateEngineBumps(ctx, s.rootDir, s.opts.Build)
			},
			func(ctx context.Context) (string, error) { return adopt.AuditRustMSRV(ctx, manifest, s.rootDir) },
			func(ctx context.Context) (string, error) { return bestpractices.Audit(ctx, s.rootDir) },
			func(ctx context.Context) (string, error) { return auditContextSync(ctx, manifest, agents, s.rootDir) },
		}
		var lines []string
		for i := 0; i < len(checks) && i < 5; i++ {
			line, err := checks[i](ctx)
			if err != nil {
				return "", err
			}
			lines = append(lines, line)
		}
		return strings.Join(lines, "\n"), nil
	}
}

// auditReadmePresentation runs the CLI audit's README presentation gate over root with the
// baseline and manifest gate enforcement switch.
func auditReadmePresentation(ctx context.Context, root, baselinePath string, manifest *config.Manifest) (string, error) {
	base, err := baseline.LoadClassBaseline(filepath.Join(root, gating.ReadmeBaselineFile), baseline.READMEClass)
	if err != nil {
		return "", fmt.Errorf("[FAIL] Baseline audit failed: %w", err)
	}
	return readmepresentation.Audit(ctx, readmepresentation.Options{
		Root:     root,
		Baseline: base,
		Enforce:  manifest != nil && manifest.Gate.EnforceReadmePresentation(),
	})
}

// auditBuildWarnings runs the CLI audit's HISS-10 build-warnings gate over root with the
// manifest's HISS-10 exceptions (#816).
func auditBuildWarnings(ctx context.Context, root string, manifest *config.Manifest) (string, error) {
	return adopt.AuditBuildWarnings(ctx, adopt.BuildWarningsOptions{
		Root: root, Exceptions: manifest.Exceptions, Today: time.Now(),
	})
}

// auditReleaseToken runs the CLI audit's release-token gate over root with the manifest's exceptions.
func auditReleaseToken(ctx context.Context, root string, manifest *config.Manifest) (string, error) {
	return adopt.AuditReleaseToken(ctx, adopt.ReleaseTokenOptions{
		Root: root, Exceptions: manifest.Exceptions, Today: time.Now(),
	})
}

// auditLockfile uses the same version, entry, source and aggregate checks as the CLI,
// against the catalog the effective policy gate resolved, and fails closed without one.
func auditLockfile(ctx context.Context, root, catalogRoot string, manifest *config.Manifest) (string, error) {
	result, err := config.ValidateLockfileWithOptions(ctx, config.LockValidationOptions{
		Root: root, CatalogRoot: catalogRoot, RequireSources: true,
	}, manifest)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %w", err)
	}
	return fmt.Sprintf("[PASS] Lockfile pinned versions and digests verified (%d profiles, %d facets).", result.Profiles, result.Facets), nil
}

// auditBaselineRatchet loads the debt baseline, scans the tree for HISS violations and
// enforces the monotonic ratchet exactly like the CLI audit does.
func auditBaselineRatchet(ctx context.Context, root, baselinePath string) (string, error) {
	return auditBaselineRatchetWithPolicy(ctx, root, baselinePath, nil)
}

// auditBaselineRatchetWithPolicy scans under the policy's function-length limit, which the
// ratchet enforces, its complexity limits, whose measurements follow the verdict line as
// report-only lines, and the HISS exceptions its manifest declares and documents
// (config.EffectivePolicy.HISSScanOptions), as the CLI audit does. A nil policy scans under the
// audit ceiling and no exception.
func auditBaselineRatchetWithPolicy(ctx context.Context, root, baselinePath string, policy *config.EffectivePolicy) (string, error) {
	base, err := baseline.LoadClassBaseline(baselinePath, baseline.HISSClass)
	if err != nil {
		return "", fmt.Errorf("[FAIL] Baseline audit failed: %w", err)
	}

	scanOpts, warning := policy.HISSScanOptions(root, hiss.ScanOptions{})
	scanRep, err := hiss.Scan(ctx, root, scanOpts)
	if err != nil {
		return "", fmt.Errorf("[FAIL] Invariant audit failed: %w", err)
	}

	if scanRep.Truncated {
		return "", fmt.Errorf("[FAIL] Invariant audit failed: %w", hiss.ErrScanTruncated)
	}

	current := hiss.ConvertToBaseline(scanRep.Violations)

	// The CLI audit's verdict on touched shell units no rule ran over; this tool takes no change set, so the uncommitted
	// changes of the tree are judged.
	unread, err := config.JudgeUnreadShellInWorktree(ctx, root, scanRep.Unread, policy.ManifestExceptions(), time.Now())
	if err != nil {
		return "", fmt.Errorf("[FAIL] Invariant audit failed: %w", err)
	}

	ratchet := baseline.EvaluateRatchet(base, current, nil)
	if !ratchet.Passed {
		// Attributed as the CLI audit attributes it, so a finding in code unchanged since the
		// baseline's commit is not reported as introduced (#599).
		hiss.AttributeRatchet(ctx, root, baselinePath, scanOpts, base, current, ratchet)
		return "", errors.Join(fmt.Errorf("[FAIL] %s", ratchet.Summary()), unread.Err())
	}
	if err := unread.Err(); err != nil {
		return "", err
	}
	verdict := fmt.Sprintf("[PASS] Technical debt baseline verified: %d recorded legacy infractions; HISS scan found %d active violations within the baselined limit. %s",
		base.Count(), ratchet.CurrentCount, scanRep.CoverageEvidence())
	verdict += fmt.Sprintf(" %s: %d active infractions within %d recorded.", baselinePath, ratchet.CurrentCount, base.Count())
	lines := append([]string{verdict}, scanRep.Complexity.Lines()...)
	lines = append(lines, unread.Notices...)
	if warning != "" {
		lines = append(lines, "[WARN] "+warning)
	}
	return strings.Join(lines, "\n"), nil
}

// auditContextSync verifies the compiled vendor targets match the canonical AGENTS.md. A
// declined agent-harness step does not cover these checks (adopt.DeclineAuditRetained): a
// failure says so, and a pass names the decline, as the CLI audit does (#600).
func auditContextSync(ctx context.Context, manifest *config.Manifest, agentsPath, root string) (string, error) {
	harness, err := adopt.AuditDecline(manifest, "agent-harness")
	if err != nil {
		return "", fmt.Errorf("[FAIL] Agent context audit failed: %w", err)
	}
	if _, err := compiler.SyncRegisterBlock(ctx, root, agentsPath, false); err != nil {
		return "", fmt.Errorf("[FAIL] Agent context text register: %w", harness.Narrow(err))
	}
	tr := compiler.NewTranspiler()
	if err := tr.VerifyContext(ctx, agentsPath, root); err != nil {
		return "", fmt.Errorf("[FAIL] Agent context targets out of sync: %w", harness.Narrow(err))
	}
	var warn strings.Builder
	if err := compiler.VerifyStableContext(ctx, &warn, tr, agentsPath); err != nil {
		return "", fmt.Errorf("[FAIL] Agent context cache stability: %w", harness.Narrow(err))
	}
	lint, err := compiler.LintContext(ctx, agentsPath)
	if err != nil {
		return "", fmt.Errorf("[FAIL] Agent context: %w", harness.Narrow(err))
	}
	// The CLI audit runs the same check: whatever facets the manifest enables, the block sends
	// agent evidence to the directory its register policy names (register.evidence.dir) in every
	// repository.
	if err := compiler.CheckEvidenceIgnored(ctx, filepath.Dir(agentsPath), manifest.EffectiveRegister().EvidenceDir()); err != nil {
		return "", fmt.Errorf("[FAIL] Agent context evidence directory: %w", err)
	}
	lines := []string{
		"[PASS] Cross-agent context targets verified in sync.",
		"[PASS] Agent context " + lint.Summary() + ".",
	}
	for _, l := range strings.Split(warn.String(), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[WARN]") {
			lines = append(lines, l)
		}
	}
	if harness.Declined {
		lines = append(lines, harness.Line("Agent harness"))
	}
	return strings.Join(lines, "\n"), nil
}

// auditBranchProtection delegates branch protection ruleset audit to the shared authority
// in internal/adopt, against policy: the effective policy the audit resolved, the one adopt
// rendered the ruleset from.
func auditBranchProtection(ctx context.Context, manifest *config.Manifest, root string, policy *config.ResolvedPolicy) (string, error) {
	return adopt.AuditBranchProtectionWithPolicy(ctx, manifest, root, policy)
}

// auditHookConfig requires a hook runner configuration in git repositories, lefthook.yml or a
// .pre-commit-config.yaml that runs the praetor commands, unless adoption.decline lists git-hooks
// (adopt.AuditGitHookConfig, the gate the CLI audit shares); hook activation itself is a
// workstation concern verified by the CLI audit.
func auditHookConfig(ctx context.Context, manifest *config.Manifest, root string) (string, error) {
	if !util.PathExists(filepath.Join(root, ".git")) {
		return "[PASS] Not a git checkout: hook configuration gate skipped.", nil
	}
	hooks, err := adopt.AuditGitHookConfig(ctx, manifest, root)
	return hooks.Line, err
}

// releaseE2EAuditGates builds audit gate functions for release end-to-end evidence and
// release test levels under root, returning them as a slice of auditGate runners.
func releaseE2EAuditGates(root string, manifest *config.Manifest) []auditGate {
	var policy *config.ReleasePolicy
	if manifest != nil {
		policy = manifest.Release
	}
	return []auditGate{
		func(ctx context.Context) (string, error) {
			e2eLine, err := release.AuditE2E(ctx, root, policy, false)
			if err != nil {
				return "", err
			}
			lvlLine, rep, lvlErr := release.AuditTestLevelsLine(ctx, root, manifest, release.TestLevelsOptions{})
			if lvlErr != nil {
				return "", lvlErr
			}
			if rep.Status == release.TestLevelStatusSkip {
				return e2eLine, nil
			}
			return e2eLine + "\n" + lvlLine, nil
		},
	}
}

// auditWorkflowReader is opened only for an allow-listed workflow at a non-engine SHA.
type auditWorkflowReader func(context.Context) (*forge.GitHubDriver, string)

// workflowAuditContext scopes memoized calls to one request and respects server offline mode.
func (s *Server) workflowAuditContext(ctx context.Context) context.Context {
	if s.opts.AuditOffline {
		return forge.WithOfflineWorkflowAudit(ctx, "-audit-offline")
	}
	return forge.WithWorkflowAudit(ctx, s.workflowReader)
}

// TestMain replaces this opener before constructing any server.
var openAuditWorkflowReader = forge.WorkflowAccess{}.Reader
