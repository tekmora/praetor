package adopt

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/supplychain"
)

// supplyChainGate names the gate on every line it prints.
const supplyChainGate = "Supply chain (HISS-11)"

// supplyChainScope is what every verdict states about the evidence behind it: the workflow
// files, never what a release published.
const supplyChainScope = "Measured from the workflow files under .github/workflows; published attestations and signatures were not checked."

// supplyChainGuide is the document that says how a release workflow reaches each level.
const supplyChainGuide = "docs/guides/releasing.md"

// SupplyChainOptions is what AuditSupplyChain reads: the repository root, the resolved policy,
// the manifest's exceptions list (the gate reads the entries of config.ExceptionRuleSupplyChain)
// and the day those entries' expiry is judged against.
type SupplyChainOptions struct {
	Root       string
	Policy     *config.ResolvedPolicy
	Exceptions []config.Exception
	Today      time.Time
}

// AuditSupplyChain is the HISS-11 supply-chain gate the CLI and MCP audits share. The SLSA Build
// level, cosign signing and SBOM generation policy declares are compared with what the
// repository's workflow files can produce (forge.MeasureProvenance, forge.SBOMWorkflow), and a
// declaration above the measurement fails, naming both. The audit used to read none of
// policy.SupplyChain, so a declared Level 3 with Level 2 or no provenance passed (#330).
//
// A live entry of the exceptions list with rule HISS-11 that names the release workflow the
// measurement read declares the gap instead: the gate prints the declared and measured values
// with the entry's reason and expiry and passes. An expired entry fails like a missing one, and
// an entry with no gap to excuse is stale and fails until it is removed (AGENTS.md rule 14).
//
// The declaration is about artifacts. Where no workflow can publish one (forge.MeasureArtifactPublishers) the gate says so and passes, and the
// first workflow that could brings the whole requirement back (#1154). What the files do not decide counts as one that could.
//
// The measurement reads files and no forge: a pass says so, because a workflow that can
// attest is not proof that a published release carries a valid attestation.
func AuditSupplyChain(ctx context.Context, opts SupplyChainOptions) (string, error) {
	if ctx == nil || opts.Policy == nil {
		return "", errors.New("[FAIL] " + supplyChainGate + ": the audit requires a context and a resolved policy")
	}
	entries := config.ExceptionsFor(opts.Exceptions, config.ExceptionRuleSupplyChain)
	if err := config.ValidateExceptions(entries, opts.Today); err != nil {
		return "", fmt.Errorf("[FAIL] %s: %w", supplyChainGate, err)
	}
	imgAudit, err := auditSupplyChainImages(ctx, opts.Root, entries, opts.Today)
	if err != nil {
		return "", err
	}
	wfOut, wfErr := auditSupplyChainWorkflows(ctx, opts, entries, imgAudit.usedEntries)
	return finalizeSupplyChainAudit(wfOut, wfErr, imgAudit)
}

func auditSupplyChainWorkflows(ctx context.Context, opts SupplyChainOptions, entries []config.Exception, usedByImages map[int]bool) (string, error) {
	declared := opts.Policy.SupplyChain
	if !declaresSupplyChain(declared) {
		if unused := unusedSupplyChainEntries(entries, usedByImages); len(unused) > 0 {
			return "", errors.New(staleSupplyChainEntries(unused, "the policy declares no supply-chain control"))
		}
		return "[PASS] " + supplyChainGate + ": policy declares SLSA Build Level 0, no cosign signing and no SBOM; no workflow is required.", nil
	}
	gap, err := measureSupplyChainGap(ctx, opts.Root, declared)
	if err != nil {
		return "", err
	}
	if len(gap.Shortfalls) == 0 {
		if unused := unusedSupplyChainEntries(entries, usedByImages); len(unused) > 0 {
			return "", errors.New(staleSupplyChainEntries(unused, "the workflows meet every declaration"))
		}
		return supplyChainPass(declared, gap), nil
	}
	if len(gap.Publishers) == 0 {
		if unused := unusedSupplyChainEntries(entries, usedByImages); len(unused) > 0 {
			return "", errors.New(staleSupplyChainEntries(unused, "the repository publishes no artifact"))
		}
		return supplyChainNotApplicable(declared), nil
	}
	return judgeSupplyChainGap(gap, entries, usedByImages, opts.Today)
}

// supplyChainNotApplicable is the [PASS] line of a repository without anything to publish with: what it declares, and what was not seen.
func supplyChainNotApplicable(declared config.SupplyChainPolicy) string {
	parts := make([]string, 0, 3)
	if declared.SLSALevel > 0 {
		parts = append(parts, fmt.Sprintf("SLSA Build Level %d", declared.SLSALevel))
	}
	if declared.EnforceCosign {
		parts = append(parts, "cosign signing")
	}
	if declared.RequireSBOM {
		parts = append(parts, "an SBOM")
	}
	return "[PASS] " + supplyChainGate + ": not applicable: no artifacts. No workflow has a right, a secret or a step to publish a release, a package or " +
		"an image with. What the policy declares (" + strings.Join(parts, ", ") + ") applies as soon as one has. Read from the " +
		"workflow files: what a person publishes by hand, or a self-hosted runner with a sign-in of its own, is not seen."
}

func unusedSupplyChainEntries(entries []config.Exception, used map[int]bool) []config.Exception {
	var unused []config.Exception
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if !used[i] {
			unused = append(unused, entries[i])
		}
	}
	return unused
}

// declaresSupplyChain reports whether declared asks for any supply-chain control: a level above
// 0, cosign signing or an SBOM. One that asks for none reads no workflow.
func declaresSupplyChain(declared config.SupplyChainPolicy) bool {
	return declared.SLSALevel > 0 || declared.EnforceCosign || declared.RequireSBOM
}

// supplyChainGap is what the workflow files of a repository measure against the supply chain
// its policy declares: the measurement, the first workflow that generates an SBOM ("" when none
// does or none is required), each declaration the measurement falls short of, and, when there is one, what could publish an artifact.
type supplyChainGap struct {
	Measured   forge.ProvenanceMeasurement
	SBOM       string
	Shortfalls []supplyChainShortfall
	Publishers []string
}

// supplyChainShortfall is one declaration the measurement falls short of: summary names it in a
// few words, detail with both values and what the workflows lack.
type supplyChainShortfall struct {
	summary, detail string
}

// measureSupplyChainGap measures the workflow files under root against declared: the audit
// judges the result, and adoption records an exception for the gap a fresh repository has
// (supplyChainException), so both read one measurement (HISS-19).
func measureSupplyChainGap(ctx context.Context, root string, declared config.SupplyChainPolicy) (supplyChainGap, error) {
	measured, err := forge.MeasureProvenance(ctx, root)
	if err != nil {
		return supplyChainGap{}, fmt.Errorf("[FAIL] %s: cannot measure the workflows: %w", supplyChainGate, err)
	}
	gap := supplyChainGap{Measured: measured}
	if declared.RequireSBOM {
		if gap.SBOM, err = forge.SBOMWorkflow(ctx, root); err != nil {
			return supplyChainGap{}, fmt.Errorf("[FAIL] %s: cannot inspect the SBOM workflows: %w", supplyChainGate, err)
		}
	}
	gap.Shortfalls = supplyChainShortfalls(declared, gap.Measured, gap.SBOM)
	if len(gap.Shortfalls) > 0 {
		if gap.Publishers, err = forge.MeasureArtifactPublishers(ctx, root); err != nil {
			return supplyChainGap{}, fmt.Errorf("[FAIL] %s: cannot tell what the workflows publish: %w", supplyChainGate, err)
		}
	}
	return gap, nil
}

// releaseWorkflow is the workflow a HISS-11 exceptions entry names for this gap: the one that
// reached the measured level, or, when no workflow writes provenance, the release workflow still
// to be added, .github/workflows/release.yml.
func (g supplyChainGap) releaseWorkflow() string {
	if g.Measured.LevelWorkflow != "" {
		return ghworkflow.Dir + "/" + g.Measured.LevelWorkflow
	}
	return ghworkflow.Dir + "/release.yml"
}

// excuses reports whether entry names this gap's release workflow. With no workflow writing
// provenance there is none to name, so any HISS-11 entry naming a workflow in .github/workflows
// declares the gap.
func (g supplyChainGap) excuses(entry config.Exception) bool {
	if g.Measured.LevelWorkflow == "" {
		return ghworkflow.IsWorkflowPath(entry.Path)
	}
	return entry.Matches(g.releaseWorkflow())
}

// summary names every shortfall in a few words, for an exceptions entry's reason.
func (g supplyChainGap) summary() string {
	parts := make([]string, 0, len(g.Shortfalls))
	for index := 0; index < len(g.Shortfalls); index++ {
		parts = append(parts, g.Shortfalls[index].summary)
	}
	return strings.Join(parts, "; ")
}

// supplyChainShortfalls lists each declaration the measurement falls short of.
func supplyChainShortfalls(declared config.SupplyChainPolicy, measured forge.ProvenanceMeasurement, sbom string) []supplyChainShortfall {
	var shortfalls []supplyChainShortfall
	if declared.SLSALevel > measured.Level {
		shortfalls = append(shortfalls, supplyChainShortfall{
			summary: fmt.Sprintf("SLSA Build Level %d declared, Level %d measured", declared.SLSALevel, measured.Level),
			detail:  slsaLevelShortfall(declared.SLSALevel, measured),
		})
	}
	if declared.EnforceCosign && measured.CosignWorkflow == "" {
		shortfalls = append(shortfalls, supplyChainShortfall{summary: "enforce_cosign without a cosign signing step",
			detail: "policy sets enforce_cosign but no workflow signs with cosign " +
				"(a cosign sign, sign-blob, attest or attest-blob step, or a GoReleaser release whose signs, binary_signs or " +
				"docker_signs block runs cosign)."})
	}
	if declared.RequireSBOM && sbom == "" {
		shortfalls = append(shortfalls, supplyChainShortfall{summary: "require_sbom without an SBOM step",
			detail: "policy sets require_sbom but no workflow generates an SBOM " +
				"(add an SBOM step to the release workflow or a dedicated sbom.yml)."})
	}
	return shortfalls
}

// judgeSupplyChainGap passes a gap a live entry declares and fails any other: one [FAIL] line
// per shortfall, then why no entry declares it. An entry that names another workflow than the
// one the measurement read is stale and fails either way.
func judgeSupplyChainGap(gap supplyChainGap, entries []config.Exception, usedByImages map[int]bool, today time.Time) (string, error) {
	live, expired, stale := selectSupplyChainEntries(gap, entries, usedByImages, today)
	var staleLine []string
	if len(stale) > 0 {
		staleLine = []string{staleSupplyChainEntries(stale, "the measurement read "+gap.releaseWorkflow())}
	}
	if live != nil && len(stale) == 0 {
		return exceptedSupplyChainGap(gap, *live), nil
	}
	if live != nil {
		return "", errors.New(staleLine[0])
	}
	lines := make([]string, 0, len(gap.Shortfalls)+3)
	for index := 0; index < len(gap.Shortfalls); index++ {
		lines = append(lines, "[FAIL] "+supplyChainGate+": "+gap.Shortfalls[index].detail)
	}
	lines = append(lines, publishersLine(gap.Publishers), unexcusedSupplyChainGap(gap, expired))
	return "", errors.New(strings.Join(append(lines, staleLine...), "\n"))
}

// maxPublishersReported bounds the publishers one line names.
const maxPublishersReported = 5

// publishersLine says why the declaration applies to the repository.
func publishersLine(publishers []string) string {
	named := publishers[:min(len(publishers), maxPublishersReported)]
	line := "[INFO] " + supplyChainGate + ": the declaration applies, since this could publish an artifact: " + strings.Join(named, "; ")
	if more := len(publishers) - len(named); more > 0 {
		line += fmt.Sprintf("; and %d more", more)
	}
	return line + ". A repository without any such job needs no provenance (" + supplyChainGuide + ")."
}

// selectSupplyChainEntries sorts the HISS-11 entries against gap: the last live one that names
// its release workflow, the first expired one that does, and every one that names another and
// excused no image reference finding.
func selectSupplyChainEntries(gap supplyChainGap, entries []config.Exception, usedByImages map[int]bool, today time.Time) (live, expired *config.Exception, stale []config.Exception) {
	for index := 0; index < len(entries) && index < config.MaxExceptions; index++ {
		switch {
		case !gap.excuses(entries[index]):
			if !usedByImages[index] {
				stale = append(stale, entries[index])
			}
		case !entries[index].Expired(today):
			live = &entries[index]
		case expired == nil:
			expired = &entries[index]
		}
	}
	return live, expired, stale
}

// unexcusedSupplyChainGap says why no entry declares the gap, its entry expired or none names
// the release workflow, and the two ways out.
func unexcusedSupplyChainGap(gap supplyChainGap, expired *config.Exception) string {
	if expired != nil {
		return expiredExceptionEntry(supplyChainGate, "the gap above fails", "close the gap", *expired)
	}
	return fmt.Sprintf("[FAIL] %s: no exceptions entry declares the gap above; raise the workflows (%s), or declare the "+
		"gap in the exceptions list of .standards.yaml (rule %s, path %s, a reason, and an expiry at most %d days ahead).",
		supplyChainGate, supplyChainGuide, config.ExceptionRuleSupplyChain, gap.releaseWorkflow(), config.MaxExceptionDays)
}

// staleSupplyChainEntries is the [FAIL] line for entries with no gap to excuse.
func staleSupplyChainEntries(entries []config.Exception, why string) string {
	return staleExceptionEntries(supplyChainGate, config.ExceptionRuleSupplyChain, "gap", entries, why)
}

// exceptedSupplyChainGap is the [PASS] line of a declared gap: the entry with its expiry and
// reason, every shortfall with the declared and measured values, and the measurement's scope.
func exceptedSupplyChainGap(gap supplyChainGap, entry config.Exception) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[PASS] %s: declared gap, excepted until %s by the exceptions entry (rule %s, %s): %s",
		supplyChainGate, entry.Expires, entry.Rule, entry.Target(), entry.Reason)
	for index := 0; index < len(gap.Shortfalls); index++ {
		b.WriteString("\n  - " + gap.Shortfalls[index].detail)
	}
	b.WriteString("\n" + supplyChainScope)
	return b.String()
}

// slsaLevelShortfall names the declared level, the measured one and the workflow it was read
// from, what the next level needs, and every reusable workflow call no level was credited for.
func slsaLevelShortfall(declared int, measured forge.ProvenanceMeasurement) string {
	var b strings.Builder
	fmt.Fprintf(&b, "policy declares SLSA Build Level %d but the workflows reach Level %d", declared, measured.Level)
	if measured.LevelWorkflow != "" {
		fmt.Fprintf(&b, " (%s/%s)", ghworkflow.Dir, measured.LevelWorkflow)
	}
	b.WriteString(". " + slsaLevelRemedy(declared))
	if len(measured.Uncredited) > 0 {
		b.WriteString(" Not credited: " + strings.Join(measured.Uncredited, "; ") + ".")
	}
	return b.String()
}

// slsaLevelRemedy says what the workflows lack for the declared level.
func slsaLevelRemedy(declared int) string {
	switch {
	case declared >= forge.SLSABuildL3:
		return "Level 3 needs the build and its provenance in an isolated reusable workflow: a reusable workflow of " +
			"this repository whose job builds the artefacts and then runs actions/attest-build-provenance, or the SLSA " +
			"GitHub generator (slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@<vX.Y.Z>); " +
			"an attestation signed in the caller's build job, or over an artefact downloaded from another job, is Level 2."
	case declared == forge.SLSABuildL2:
		return "Level 2 needs provenance signed on the hosted runner, such as actions/attest-build-provenance in the release job."
	default:
		return "Level 1 needs a workflow that writes a provenance statement for the released artefacts."
	}
}

// supplyChainPass is the [PASS] line: each declaration with the workflow that meets it, and the
// scope of the measurement.
func supplyChainPass(declared config.SupplyChainPolicy, gap supplyChainGap) string {
	parts := []string{fmt.Sprintf("SLSA Build Level %d declared, Level %d measured", declared.SLSALevel, gap.Measured.Level)}
	if gap.Measured.LevelWorkflow != "" {
		parts[0] += " from " + gap.Measured.LevelWorkflow
	}
	if declared.EnforceCosign {
		parts = append(parts, "cosign signing in "+gap.Measured.CosignWorkflow)
	}
	if declared.RequireSBOM {
		parts = append(parts, "SBOM generated in "+gap.SBOM)
	}
	return "[PASS] " + supplyChainGate + ": " + strings.Join(parts, "; ") + ". " + supplyChainScope
}

// maxImageFindingsReported bounds the image findings loop in supplyChainImageAudit (HISS-02).
const maxImageFindingsReported = 8192

// maxUnresolvableSamples bounds how many unresolvable image references the [INFO] summary lists.
const maxUnresolvableSamples = 5

type supplyChainImageAudit struct {
	blocking      []supplychain.ImageRefFinding
	unresolvable  []supplychain.ImageRefFinding
	staleBaseline []baseline.Infraction
	usedEntries   map[int]bool
	expired       *config.Exception
}

func auditSupplyChainImages(ctx context.Context, root string, entries []config.Exception, today time.Time) (supplyChainImageAudit, error) {
	res := supplyChainImageAudit{usedEntries: make(map[int]bool, len(entries))}
	if root == "" {
		return res, nil
	}
	findings, err := supplychain.ScanImageRefs(ctx, root)
	if err != nil {
		return res, fmt.Errorf("[FAIL] %s: cannot scan container image references: %w", supplyChainGate, err)
	}
	base, err := baseline.LoadBaseline(filepath.Join(root, supplychain.BaselineFile))
	if err != nil {
		return res, fmt.Errorf("[FAIL] %s: cannot load %s: %w", supplyChainGate, supplychain.BaselineFile, err)
	}
	recordedFp := indexImageBaselineFingerprints(base.Infractions)
	matchedFp := make(map[string]bool, len(recordedFp))
	for i := 0; i < len(findings) && i < maxImageFindingsReported; i++ {
		f := findings[i]
		if f.Unresolvable {
			res.unresolvable = append(res.unresolvable, f)
			continue
		}
		live, expired := matchImageException(f.File, entries, res.usedEntries, today)
		if live != nil {
			continue
		}
		fp := baseline.NormalizePath(f.Fingerprint)
		if recordedFp[fp] {
			matchedFp[fp] = true
			continue
		}
		res.blocking = append(res.blocking, f)
		if expired != nil && res.expired == nil {
			res.expired = expired
		}
	}
	res.staleBaseline = collectStaleImageBaseline(base.Infractions, matchedFp)
	return res, nil
}

func indexImageBaselineFingerprints(infractions []baseline.Infraction) map[string]bool {
	recorded := make(map[string]bool)
	for i := 0; i < len(infractions) && i < maxImageFindingsReported; i++ {
		if infractions[i].RuleID == baseline.ImageRefRuleID {
			recorded[baseline.NormalizePath(infractions[i].Fingerprint)] = true
		}
	}
	return recorded
}

func collectStaleImageBaseline(infractions []baseline.Infraction, matched map[string]bool) []baseline.Infraction {
	var stale []baseline.Infraction
	for i := 0; i < len(infractions) && i < maxImageFindingsReported; i++ {
		if infractions[i].RuleID == baseline.ImageRefRuleID && !matched[baseline.NormalizePath(infractions[i].Fingerprint)] {
			stale = append(stale, infractions[i])
		}
	}
	return stale
}

func matchImageException(file string, entries []config.Exception, used map[int]bool, today time.Time) (live, expired *config.Exception) {
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if !entries[i].Matches(file) {
			continue
		}
		used[i] = true
		if !entries[i].Expired(today) {
			live = &entries[i]
		} else if expired == nil {
			expired = &entries[i]
		}
	}
	return live, expired
}

func finalizeSupplyChainAudit(wfOut string, wfErr error, img supplyChainImageAudit) (string, error) {
	infoLine := formatUnresolvableImageFindings(img.unresolvable)
	if len(img.blocking) > 0 {
		imgFail := formatBlockingImageFindings(img)
		if infoLine != "" {
			imgFail += "\n" + infoLine
		}
		if wfErr != nil {
			return infoLine, errors.New(wfErr.Error() + "\n" + imgFail)
		}
		return infoLine, errors.New(imgFail)
	}
	if wfErr != nil {
		if infoLine != "" {
			return infoLine, errors.New(wfErr.Error() + "\n" + infoLine)
		}
		return "", wfErr
	}
	if len(img.staleBaseline) == 0 && infoLine == "" {
		return wfOut, nil
	}
	var b strings.Builder
	b.WriteString(wfOut)
	for i := 0; i < len(img.staleBaseline) && i < maxImageFindingsReported; i++ {
		inf := img.staleBaseline[i]
		fmt.Fprintf(&b, "\n[WARN] %s: stale HISS-11 baseline entry in %s: %s:%d %s (%s); remove or re-record with 'praetorctl baseline --record-image-refs'.",
			supplyChainGate, supplychain.BaselineFile, inf.FilePath, inf.LineNumber, inf.Message, inf.Fingerprint)
	}
	if infoLine != "" {
		b.WriteString("\n" + infoLine)
	}
	return b.String(), nil
}

func formatUnresolvableImageFindings(unresolvable []supplychain.ImageRefFinding) string {
	if len(unresolvable) == 0 {
		return ""
	}
	limit := len(unresolvable)
	if limit > maxUnresolvableSamples {
		limit = maxUnresolvableSamples
	}
	samples := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		f := unresolvable[i]
		samples = append(samples, fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Reference))
	}
	return fmt.Sprintf("[INFO] HISS-11 image references not verified: %d unresolvable (template, variable or link outside the repository); first 5: %s",
		len(unresolvable), strings.Join(samples, ", "))
}

func formatBlockingImageFindings(img supplyChainImageAudit) string {
	lines := make([]string, 0, len(img.blocking)+1)
	for i := 0; i < len(img.blocking) && i < maxImageFindingsReported; i++ {
		f := img.blocking[i]
		lines = append(lines, fmt.Sprintf("[FAIL] %s: %s:%d: container image reference %q lacks an immutable digest pin [%s] (%s); digest-pin the reference to @sha256:<64 hex>, record in %s with 'praetorctl baseline --record-image-refs --reason \"<why>\"', or declare a HISS-11 exception in .standards.yaml.",
			supplyChainGate, f.File, f.Line, f.Reference, f.RuleID, f.Fingerprint, supplychain.BaselineFile))
	}
	if img.expired != nil {
		lines = append(lines, expiredExceptionEntry(supplyChainGate, "the unpinned image reference above fails", "pin the image to @sha256:", *img.expired))
	}
	return strings.Join(lines, "\n")
}

// reconcileImageRefBaseline records current resolvable HISS-11 image reference findings once
// into .standards-baseline.json through supplychain.RecordImageRefBaseline. Existing HISS-11
// baseline entries are kept untouched so a second adoption adds none.
func (s *adoptSession) reconcileImageRefBaseline(ctx context.Context, full string, current *baseline.Baseline) error {
	if filepath.Base(full) != baselineFile || !s.opts.RecordBaseline || current == nil {
		return nil
	}
	if hasImageRefBaselineEntries(current.Infractions) {
		return nil
	}
	commit := current.CommitSHA
	if commit == "" {
		var err error
		commit, err = state.RecordedCommit(ctx, s.repoPath)
		if err != nil {
			s.report.BaselineStatus = "failed"
			return fmt.Errorf("baseline commit: %w", err)
		}
	}
	repo := current.Repository
	if repo == "" {
		repo = s.identity.coordinate()
	}
	exceptions, err := s.supplyChainExceptions(ctx)
	if err != nil {
		s.report.BaselineStatus = "failed"
		return fmt.Errorf("load HISS-11 exceptions for the adoption baseline: %w", err)
	}
	res, err := supplychain.RecordImageRefBaseline(ctx, supplychain.ImageBaselineRecordOptions{
		Root:          s.repoPath,
		BaselinePath:  full,
		Previous:      current,
		AllowIncrease: true,
		Reason:        "adoption baseline",
		Repository:    repo,
		CommitSHA:     commit,
		Exceptions:    exceptions,
		DryRun:        s.opts.DryRun,
	})
	if err != nil {
		s.report.BaselineStatus = "failed"
		return err
	}
	if res != nil {
		s.applyRuleBaselineResult(supplychain.ImageRefRuleID, res.Recorded, res.Next)
	}
	return nil
}

// applyRuleBaselineResult updates adoption reports, debt breakdown, and ratchet counters
// with the recorded count and updated baseline for ruleID.
func (s *adoptSession) applyRuleBaselineResult(ruleID string, recorded int, next *baseline.Baseline) {
	if recorded == 0 || next == nil {
		return
	}
	s.report.DebtBreakdown[ruleID] = recorded
	s.report.LegacyDebtCount = next.Count()
	for i := 0; i < len(s.report.BaselineRatchets); i++ {
		if s.report.BaselineRatchets[i].File == baselineFile {
			s.report.BaselineRatchets[i].Recorded = next.Count()
			s.report.BaselineRatchets[i].Active += recorded
			if s.report.BaselineRatchet != nil {
				v := s.report.BaselineRatchets[i]
				s.report.BaselineRatchet = &v
			}
		}
	}
	label := "image reference"
	switch ruleID {
	case secretscan.BaselineRuleID:
		label = "secret"
	case baseline.ReleaseTestLevelRuleID:
		label = "release test level"
	}
	note := fmt.Sprintf("Recorded %d %s %s finding(s) into %s (reason: adoption baseline)",
		recorded, ruleID, label, baselineFile)
	s.report.BaselineNotes = append(s.report.BaselineNotes, note)
	s.report.recordReconciled(baselineFile, note)
}

// supplyChainExceptions returns the HISS-11 entries the adoption baseline honours: from the
// resolved policy, the declaration, or the manifest on disk. A manifest that cannot be read fails
// the record, so a live exception is never ignored without a word.
func (s *adoptSession) supplyChainExceptions(ctx context.Context) ([]config.Exception, error) {
	if s.policy != nil && s.policy.Manifest != nil {
		return config.ExceptionsFor(s.policy.Manifest.Exceptions, config.ExceptionRuleSupplyChain), nil
	}
	if s.declared != nil {
		return config.ExceptionsFor(s.declared.Exceptions, config.ExceptionRuleSupplyChain), nil
	}
	return config.LoadExceptionsFor(ctx, s.repoPath, config.ExceptionRuleSupplyChain)
}

func hasImageRefBaselineEntries(infractions []baseline.Infraction) bool {
	for i := 0; i < len(infractions) && i < maxImageFindingsReported; i++ {
		if infractions[i].RuleID == baseline.ImageRefRuleID {
			return true
		}
	}
	return false
}
