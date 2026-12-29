// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/toolpins"
	"github.com/cordanaLLM/praetor/internal/util"
	apiassets "github.com/cordanaLLM/praetor/tools/apicompat"
	secretsassets "github.com/cordanaLLM/praetor/tools/secrets"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// SecurityWorkflowPath is the relative path of the security scan workflow.
const SecurityWorkflowPath = ".github/workflows/security.yml"

// secretsAdoptionReason is the HISS-13 rationale recorded when adoption baselines existing secret findings.
const secretsAdoptionReason = "adoption baseline"

// reconcileSecretsGate reconciles the standalone secrets gate program under tools/secrets
// and renders any HISS-12 secrets exceptions from .standards.yaml into the workflow step.
func reconcileSecretsGate(ctx context.Context, s *adoptSession) error {
	tracksGo, err := apiassets.TracksModule(ctx, s.repoPath)
	if err != nil {
		return err
	}
	if !tracksGo {
		return nil
	}
	if err := s.scaffoldSecretsGateAssets(ctx); err != nil {
		return err
	}
	return s.renderSecretsExceptions(ctx)
}

func (s *adoptSession) reconcileSecretsBaseline(ctx context.Context, full string, current *baseline.Baseline) error {
	if filepath.Base(full) != baselineFile || !s.opts.RecordBaseline || current == nil {
		return nil
	}
	if _, err := exec.LookPath(secretscan.DefaultScanner); err != nil {
		line := fmt.Sprintf("HISS-12 secret scan baseline skipped: %s not found on PATH (pinned %s; install with %s)",
			secretscan.DefaultScanner, toolpins.GitleaksVersion, gitleaksInstallHint)
		s.report.recordNotApplicable("secrets", line)
		return nil
	}
	if inRepo, err := util.GitWorktreePresent(ctx, s.repoPath); err != nil || !inRepo {
		return err
	}
	scanCtx, cancel := context.WithTimeout(ctx, secretscan.ScanTimeout)
	defer cancel()
	scanner, err := secretscan.ResolveScanner(scanCtx)
	if err != nil {
		return fmt.Errorf("secrets baseline scan: %w", err)
	}
	opts := secretscan.Options{
		Dir:     s.repoPath,
		Scanner: []string{scanner},
		Run:     util.RunCommand,
	}
	if s.report.BaselineStatus == "existing" {
		found, err := s.countSecretFindings(scanCtx, opts)
		if err != nil {
			return fmt.Errorf("secrets baseline scan: %w", err)
		}
		s.report.recordNotApplicable("secrets", fmt.Sprintf("Recorded %d HISS-12 secret finding(s) into %s (reason: %s)", found, baselineFile, secretsAdoptionReason))
		return nil
	}
	if s.opts.DryRun {
		return s.dryRunSecretsBaseline(scanCtx, opts)
	}
	return s.recordSecretsBaseline(scanCtx, opts, current)
}

// countSecretFindings counts the findings no HISS-12 exception excuses, beside a kept baseline.
// A dry run with the README migration still ahead counts without reading the baseline: it leaves
// the file as it is, and the scan's loader refuses the mixed entries a real run has moved by now.
func (s *adoptSession) countSecretFindings(ctx context.Context, opts secretscan.Options) (int, error) {
	if s.opts.DryRun && s.baselineMigration != nil && s.baselineMigration.Moved > 0 {
		infractions, err := secretscan.UnexcusedSecretInfractions(ctx, opts)
		return len(infractions), err
	}
	report, err := secretscan.Check(ctx, opts)
	if err != nil {
		return 0, err
	}
	return len(report.Blocking) + len(report.Baselined), nil
}

func (s *adoptSession) dryRunSecretsBaseline(ctx context.Context, opts secretscan.Options) error {
	infractions, err := secretscan.UnexcusedSecretInfractions(ctx, opts)
	if err != nil {
		return fmt.Errorf("secrets baseline scan: %w", err)
	}
	recorded := len(infractions)
	s.report.recordNotApplicable("secrets", fmt.Sprintf("Recorded %d HISS-12 secret finding(s) into %s (reason: %s)", recorded, baselineFile, secretsAdoptionReason))
	if recorded > 0 {
		next := &baseline.Baseline{
			TotalInfractions: s.report.LegacyDebtCount + recorded,
		}
		s.applyRuleBaselineResult(secretscan.BaselineRuleID, recorded, next)
	}
	return nil
}

func (s *adoptSession) recordSecretsBaseline(ctx context.Context, opts secretscan.Options, current *baseline.Baseline) error {
	commit := current.CommitSHA
	if commit == "" {
		var commitErr error
		commit, commitErr = state.RecordedCommit(ctx, s.repoPath)
		if commitErr != nil {
			commit = ""
		}
	}
	repo := current.Repository
	if repo == "" {
		repo = s.identity.coordinate()
	}
	res, err := secretscan.RecordBaseline(ctx, secretscan.RecordOptions{
		Options:    opts,
		Reason:     secretsAdoptionReason,
		Repository: repo,
		CommitSHA:  commit,
	})
	if err != nil {
		return fmt.Errorf("record secrets baseline: %w", err)
	}
	s.report.recordNotApplicable("secrets", fmt.Sprintf("Recorded %d HISS-12 secret finding(s) into %s (reason: %s)", res.Recorded, baselineFile, secretsAdoptionReason))
	s.applyRuleBaselineResult(secretscan.BaselineRuleID, res.Recorded, res.Next)
	return nil
}

// Only the byte-exact programs shipped before #2356 may refresh without force.
var priorSecretsGateDigests = map[string]map[string]string{
	secretsassets.Directory + "/" + secretsassets.GateFile: {
		"272e291b3fd96c4a81d3517ddc53058bac26271e9b0aca31a636c6352c25faa0": "before scanning HEAD (7002f4647055)",
		"263e8402c5a1175e28ecc487636be02abfef3c06b2126d57826de3cd5eb113df": "earlier holder spelling",
	},
	secretsassets.Directory + "/" + secretsassets.PlaceholderFile: {"fa540b32ff49f2c6faebd731d8d4351474ece4ddf9442b5d073022a5edd4ab5f": "earlier holder spelling"},
	secretsassets.Directory + "/" + secretsassets.RulesGenFile:    {"0d2994613070c2766a7a3acfb3a8a6a1cf9942a345c27c25af13589fb0950870": "earlier holder spelling"},
}

// scaffoldSecretsGateAssets installs the current program and refreshes recognized earlier files.
func (s *adoptSession) scaffoldSecretsGateAssets(ctx context.Context) error {
	for _, rel := range secretsGatePaths() {
		data, err := secretsassets.Read(strings.TrimPrefix(rel, secretsassets.Directory+"/"))
		if err != nil {
			return err
		}
		if _, err := s.scaffoldFile(ctx, scaffold{
			rel: rel, perm: filePerm, content: data, auditLocked: true,
			prior:     priorSecretsGateDigests[rel],
			refreshed: "Refreshed the locked secrets gate program",
			created:   "Scaffolded locked secrets gate program",
			verified:  "Existing secrets gate program preserved; audit verifies canonical text",
		}); err != nil {
			return fmt.Errorf("reconcile %s: %w", rel, err)
		}
	}
	return nil
}

func (s *adoptSession) renderSecretsExceptions(ctx context.Context) error {
	full, err := repoFile(s.repoPath, SecurityWorkflowPath)
	if err != nil {
		return err
	}
	actual, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	plain, ok := secretsassets.StripSettings(string(actual))
	if !ok {
		plain = string(actual)
	}
	raw, err := s.secretsExceptions(ctx)
	if err != nil {
		return err
	}
	rendered, err := secretsassets.RenderWorkflow(plain, makeSecretsEntries(raw))
	if err != nil {
		return err
	}
	if rendered == string(actual) {
		return nil
	}
	return s.applySecretsExceptionsWorkflow(full, actual, rendered)
}

func (s *adoptSession) secretsExceptions(ctx context.Context) ([]config.Exception, error) {
	if s.policy != nil && s.policy.Manifest != nil {
		return config.ExceptionsFor(s.policy.Manifest.Exceptions, config.ExceptionRuleSecrets), nil
	}
	return config.LoadExceptionsFor(ctx, s.repoPath, config.ExceptionRuleSecrets)
}

// makeSecretsEntries renders the HISS-12 exceptions into the gate's entries, each with the category the audit resolves
// (rules.ResolveCategory), so the emitted gate judges the entry the audit accepted.
func makeSecretsEntries(raw []config.Exception) []rules.Entry {
	var entries []rules.Entry
	for i := 0; i < len(raw) && i < rules.MaxJudgedEntries; i++ {
		entries = append(entries, rules.Entry{
			Path:        raw[i].Path,
			RuleID:      raw[i].Tool,
			Fingerprint: raw[i].Fingerprint,
			Reason:      raw[i].Reason,
			Expires:     raw[i].Expires,
			Category:    rules.ResolveCategory(raw[i].Category, raw[i].Reason),
			Entered:     raw[i].Entered,
		})
	}
	return entries
}

func (s *adoptSession) applySecretsExceptionsWorkflow(full string, actual []byte, rendered string) error {
	_, crlf := util.NormalizeLineEndings(string(actual))
	content := []byte(util.RestoreLineEndings(rendered, crlf))
	if !s.opts.DryRun {
		if err := writeRepoFile(full, content, filePerm); err != nil {
			return fmt.Errorf("write %s: %w", SecurityWorkflowPath, err)
		}
	}
	s.planDryRunWrite(SecurityWorkflowPath, content)
	s.report.recordReconciled(SecurityWorkflowPath, "Rendered SECRETS_EXCEPTIONS into secrets gate step")
	return nil
}
