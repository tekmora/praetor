package flavor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/templates"
)

// ErrApplyIncomplete reports an apply that recorded at least one template failure.
//
// ApplyFlavor used to return (report, nil) whatever report.Errors held, so a caller that
// checked only the error treated a scaffold in which every write failed as a success. Adoption
// was that caller. The report still comes back beside this error, so a caller can say what was
// written before the failure.
var ErrApplyIncomplete = errors.New("flavor apply: one or more templates failed")

// ApplyReport contains the outcome of applying a flavor scaffold to a repository.
type ApplyReport struct {
	Flavor           string   `json:"flavor"`
	CreatedTemplates []string `json:"created_templates"`
	// RefreshedTemplates names each required template whose file held an unedited text of an
	// earlier release (TemplateItem.Prior) and now holds the current rendering, written without
	// --force in the file's own line-ending style.
	RefreshedTemplates []string `json:"refreshed_templates,omitempty"`
	SkippedTemplates   []string `json:"skipped_templates"`
	// DeferredTemplates names each required template flavor apply does not write because
	// another command produces it, as "<path> (<producer>)". The flavor audit still
	// requires these files, so a deferred template is work left for the named command.
	DeferredTemplates []string `json:"deferred_templates,omitempty"`
	// UnmetTemplates names each required template flavor apply does not write because the
	// repository lacks what its body needs to work as written (TemplateItem.Resolve), as
	// "<path>: <what is missing>". The audit still requires these files: supply what is
	// missing and apply again, or write a file that fits the repository.
	UnmetTemplates []string `json:"unmet_templates,omitempty"`
	// CoveredTemplates names each required template flavor apply does not write because the
	// repository already carries its configuration under another name the template accepts
	// (AltPaths or Search). A file under the canonical name beside it would be a second
	// configuration, one the tool ignores or one that contradicts the file in use.
	CoveredTemplates []CoveredTemplate `json:"covered_templates,omitempty"`
	// Notes holds what apply says about the bodies it wrote or refreshed (TemplateItem.Notes). An apply of a
	// whole flavor also names each file of SkippedTemplates and CoveredTemplates that its audit does not accept.
	Notes []string `json:"notes,omitempty"`
	// Settings records what apply did with each required setting, in the flavor's order
	// (SettingOutcome). An apply with ApplyOptions.TemplatesOnly records none.
	Settings          []SettingOutcome `json:"settings,omitempty"`
	WorkingDirCreated bool             `json:"working_dir_created"`
	Errors            []string         `json:"errors,omitempty"`
}

// ApplyOptions selects what one flavor apply may replace and which of its parts run.
type ApplyOptions struct {
	// Force replaces existing templates, and a branch ruleset that differs from the one the
	// effective policy renders. The ledger, the manifest and the lock are never replaced.
	Force bool
	// TemplatesOnly leaves every required setting alone and unreported. Adoption sets it: its
	// own branch-ruleset step renders the ruleset after every workflow of the run is written,
	// under the policy the run pins, and honours adoption.decline and its --force contract.
	TemplatesOnly bool
	// Declines resolves whether the repository's adoption.decline names an adoption step, such
	// as "branch-ruleset" for the ruleset. Adoption owns that list and its one parser
	// (adopt.RepositoryArtifactDeclined); this package cannot import it, so a caller passes it
	// in. Nil declines nothing.
	Declines func(ctx context.Context, step string) (bool, error)
	// DryRun plans the apply and writes nothing: no template and no session ledger. The report
	// lists every template as the apply with the same options would, through the same decisions
	// (scaffoldTemplate), so a caller previews exactly what the apply writes. Adoption's dry run
	// sets it (#366). Only templates have a plan, so DryRun requires TemplatesOnly.
	DryRun bool
}

// ErrDryRunSettings refuses a dry run that would render settings: their writers have no plan.
var ErrDryRunSettings = errors.New("flavor dry run plans templates only; set TemplatesOnly")

// CoveredTemplate is a template flavor apply left unwritten because the repository configures
// it under another accepted name: InUse is that file, Path the name apply would have written.
type CoveredTemplate struct {
	Path  string `json:"path"`
	InUse string `json:"in_use"`
}

// ApplyFlavor scaffolds the missing templates and required settings of a target flavor, and
// replaces existing ones with force (ApplyOptions.Force). It is ApplyFlavorWith with nothing
// declined.
func ApplyFlavor(ctx context.Context, repoPath string, targetFlavor string, force bool) (*ApplyReport, error) {
	return ApplyFlavorWith(ctx, repoPath, targetFlavor, ApplyOptions{Force: force})
}

// ApplyFlavorWith scaffolds the missing templates of a target flavor, then renders its required
// settings (applySettings) unless opts.TemplatesOnly. Settings come after templates because the
// branch ruleset requires the status checks of the workflows present, the ones apply just wrote
// among them. Under opts.DryRun it writes nothing and reports what the apply would write.
func ApplyFlavorWith(ctx context.Context, repoPath string, targetFlavor string, opts ApplyOptions) (*ApplyReport, error) {
	if err := checkApplyRequest(ctx, opts); err != nil {
		return nil, err
	}
	flv, err := resolveApplyTarget(ctx, repoPath, targetFlavor)
	if err != nil {
		return nil, err
	}

	owner, repoName, err := flavorIdentity(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	report := &ApplyReport{
		Flavor: flv.Name(),
	}

	// 1. Initialize .workingdir/
	if err := initApplyWorkingDir(ctx, repoPath, opts.DryRun, report); err != nil {
		return report, err
	}

	// 2. Scaffold required templates, after reading what the ruleset step compares against
	baseline := readRulesetBaseline(ctx, repoPath, opts)
	run := templateRun{repoName: repoName, owner: owner, force: opts.Force, dryRun: opts.DryRun, audited: true}
	for _, tmpl := range flv.RequiredTemplates() {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		applySingleTemplate(ctx, repoPath, tmpl, run, report)
	}

	// 3. Render required settings (none under opts.TemplatesOnly)
	if err := applySettings(ctx, repoPath, flv.RequiredSettings(), opts, baseline, report); err != nil {
		return report, err
	}

	if len(report.Errors) > 0 {
		return report, fmt.Errorf("%w: %d error(s): %s", ErrApplyIncomplete, len(report.Errors), strings.Join(report.Errors, "; "))
	}
	return report, nil
}

// ApplyTemplates scaffolds the missing templates of items through the same template
// reconciliation ApplyFlavorWith uses. Under opts.DryRun it writes nothing and reports what the
// apply would write.
func ApplyTemplates(ctx context.Context, repoPath, label string, items []TemplateItem, opts ApplyOptions) (*ApplyReport, error) {
	opts.TemplatesOnly = true
	if err := checkApplyRequest(ctx, opts); err != nil {
		return nil, err
	}
	owner, repoName, err := flavorIdentity(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	report := &ApplyReport{
		Flavor: label,
	}
	run := templateRun{repoName: repoName, owner: owner, force: opts.Force, dryRun: opts.DryRun}
	for i := 0; i < len(items) && i < maxPlannedTemplates; i++ {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		applySingleTemplate(ctx, repoPath, items[i], run, report)
	}
	if len(report.Errors) > 0 {
		return report, fmt.Errorf("%w: %d error(s): %s", ErrApplyIncomplete, len(report.Errors), strings.Join(report.Errors, "; "))
	}
	return report, nil
}

// checkApplyRequest refuses an apply before anything is read: a nil or cancelled context, and a
// dry run that would render settings (ErrDryRunSettings).
func checkApplyRequest(ctx context.Context, opts ApplyOptions) error {
	if ctx == nil {
		return fmt.Errorf("apply flavor requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.DryRun && !opts.TemplatesOnly {
		return ErrDryRunSettings
	}
	return nil
}

// initApplyWorkingDir initializes the session ledger an apply seeds and records it in report. A
// dry run initializes nothing and leaves WorkingDirCreated false.
func initApplyWorkingDir(ctx context.Context, repoPath string, dryRun bool, report *ApplyReport) error {
	if dryRun {
		return nil
	}
	if err := state.InitWorkingDirContext(ctx, repoPath); err != nil {
		report.Errors = append(report.Errors, fmt.Sprintf("workingdir init: %v", err))
		return fmt.Errorf("initialize flavor working directory: %w", err)
	}
	report.WorkingDirCreated = true
	return nil
}

// templateRun is what one apply renders every template with and may do: the identity a body
// renders, whether existing templates are replaced (ApplyOptions.Force), and whether the apply
// only plans (ApplyOptions.DryRun).
type templateRun struct {
	// audited is set for an apply of a whole flavor, whose audit then judges what it kept (noteRefusedFile).
	audited         bool
	repoName, owner string
	force, dryRun   bool
}

// flavorIdentity returns the owner and name templates render. Both come from the origin
// remote (util.ResolveRemoteIdentity), never from the checkout path: a parent directory names
// wherever the checkout sits, not its owner. Without a remote the owner stays empty and the
// name is the checkout directory's, which a template body may use as a label and is never
// written into an identity field. A remote read git did not answer is an error.
func flavorIdentity(ctx context.Context, repoPath string) (owner, repoName string, err error) {
	owner, repoName, err = util.ResolveRemoteIdentity(ctx, repoPath)
	if err == nil {
		return owner, repoName, nil
	}
	if !errors.Is(err, util.ErrRepoIdentityUnresolved) {
		return "", "", fmt.Errorf("resolve flavor repository identity: %w", err)
	}
	abs, absErr := filepath.Abs(repoPath)
	if absErr != nil {
		return "", "", fmt.Errorf("resolve flavor repository path %q: %w", repoPath, absErr)
	}
	return "", filepath.Base(abs), nil
}

// resolveApplyTarget names the flavor an apply scaffolds: the explicit one, or for "" and "auto"
// the one ResolveTargets names, which is the flavor the audit then measures: the manifest's
// pin, else detection. It used to detect across the whole catalog while the audit narrowed to
// the declared profile, so apply could scaffold a flavor the audit never checked, and it then
// ignored the pin the audit honours. A pin the root scaffold cannot express (a directory-scoped
// or a second pin) is ErrPinNotScaffoldable. A repository nothing matches is refused, never
// given a guess.
func resolveApplyTarget(ctx context.Context, repoPath, targetFlavor string) (Flavor, error) {
	if targetFlavor == "" || targetFlavor == "auto" {
		targets, err := ResolveTargetsContext(ctx, repoPath)
		if err != nil {
			return nil, err
		}
		if targetFlavor, err = SingleRootFlavor(targets); err != nil {
			return nil, err
		}
	}
	flv, err := Get(targetFlavor)
	if err != nil {
		return nil, fmt.Errorf("apply flavor: %w", err)
	}
	return flv, nil
}

// forceProtected reports whether an existing file at rel survives --force.
//
// The ledger holds session history, and the manifest and lock hold the declared profile and
// pinned digests. A flavor has no body for any of them: the manifest and lock are deferred to
// their producer (TemplateItem.Producer), and a forced refresh used to replace operator data
// with a one-line stub. This guard holds even for a flavor registered from outside this
// package that lists one of these paths with a ContentFunc. --force refreshes scaffolds; it
// never rewrites what the repository declared.
func forceProtected(rel string) bool {
	return strings.HasPrefix(rel, state.WorkingDirName+"/") || rel == config.ManifestFileName || rel == config.LockFileName
}

// templateDisposition decides, before any filesystem mutation, whether a template is safe to
// write (templateCreated), already present (templateSkipped), configured under another name
// (templateCovered, with that name as the note), or must be refused outright. A template
// declaring earlier texts (TemplateItem.Prior) present only under its own name is safe to
// write: scaffoldTemplate refreshes an earlier text there and keeps any other file
// (planTargetWrite).
func templateDisposition(repoPath string, tmpl TemplateItem, force bool) (templateOutcome, string, error) {
	// A template path is declared in slash form (".github/workflows/ci.yml"), so its
	// cleanliness is a slash-path property. filepath.Clean returns backslashes on Windows
	// and never equalled the declared value, so every template was refused and `flavor
	// apply` could scaffold nothing there. IsLocal still decides containment on the host.
	if !filepath.IsLocal(tmpl.Path) || path.Clean(tmpl.Path) != tmpl.Path {
		return templateSkipped, "", fmt.Errorf("template path must remain within the repository: %s", tmpl.Path)
	}
	present := presentNames(repoPath, tmpl)
	rival := len(present) > 0 && present[0] != tmpl.Path
	if force && (!rival || !tmpl.namesByContent()) {
		return templateCreated, "", nil
	}
	// TemplateSatisfied is the audit's question: does a valid file inside the repository
	// cover the template. Apply asks a narrower one: is a configuration already in use under
	// another name. A monorepo's tsconfig.base.json linked from a shared root, or one the
	// validator rejects, is still the file the toolchain reads, and a canonical tsconfig.json
	// written beside it is the contradictory second config AltPaths exists to prevent. The
	// same holds for a searched name: yamllint reads .yamllint.yaml ahead of .yamllint.yml, so
	// a scaffolded .yamllint.yml beside it would be configuration nothing reads. The audit
	// keeps reporting the file's content; apply only declines to add a rival.
	if rival {
		return templateCovered, present[0], nil
	}
	if keptAsFound(repoPath, tmpl, present) {
		return templateSkipped, "", nil
	}
	return templateCreated, "", nil
}

// keptAsFound reports whether an apply without --force leaves what tmpl's names hold. Past a
// rival, any file present is the canonical one, first in lookup order; a second entry is an
// alternative beside it, which blocks a rewrite the same way. A template with earlier texts
// still goes on: only an unedited earlier text is rewritten, and it is Praetor's own whatever
// stands beside it. A link at its path is the exception, skipped before any earlier text is
// looked for: that read refuses a link, which failed the whole apply (#1205).
func keptAsFound(repoPath string, tmpl TemplateItem, present []string) bool {
	if len(tmpl.Prior) > 0 {
		return ownLink(repoPath, tmpl)
	}
	return len(present) > 1 || TemplateSatisfied(repoPath, tmpl)
}

// ownLink reports whether tmpl, which is refreshed from earlier texts, finds a symbolic link at
// its path. Such a link is the repository's own file: without --force an apply neither reads
// an earlier text through it nor writes it.
func ownLink(repoPath string, tmpl TemplateItem) bool {
	if len(tmpl.Prior) == 0 {
		return false
	}
	info, err := os.Lstat(filepath.Join(repoPath, filepath.FromSlash(tmpl.Path)))
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// templateContent resolves a template's body from its generator or its embedded source,
// rendered against vars: the repository identity plus the facts TemplateItem.Resolve read.
//
// A template with neither has no content behind it, and that is an error. This used to
// fall back to a one-line "# <file> configuration for <owner>/<repo>" comment, which
// disabled every gitleaks rule (#410), scaffolded workflows that ran nothing, and was then
// scored by the audit as the file it stood in for (BUG-028, BUG-029).
func templateContent(tmpl TemplateItem, vars templates.Context) (string, error) {
	if tmpl.ContentFunc != nil {
		return tmpl.ContentFunc(vars.RepoName, vars.Owner), nil
	}
	if tmpl.Source == "" {
		return "", fmt.Errorf("template %s has no content source", tmpl.Path)
	}
	body, err := templates.RenderFile(tmpl.Source, vars)
	if err != nil {
		return "", fmt.Errorf("render template %s: %w", tmpl.Path, err)
	}
	return body, nil
}

// templateOutcome is what applying one template did.
type templateOutcome int

const (
	templateCreated templateOutcome = iota
	templateSkipped
	templateDeferred
	templateUnmet
	templateCovered
	templateRefreshed
)

// applySingleTemplate scaffolds one template and records its outcome, and its notes where apply
// wrote the file, in report.
func applySingleTemplate(ctx context.Context, repoPath string, tmpl TemplateItem, run templateRun, report *ApplyReport) {
	outcome, note, err := scaffoldTemplateWith(ctx, repoPath, tmpl, run)
	if err == nil && tmpl.Notes != nil && (outcome == templateCreated || outcome == templateRefreshed) {
		report.Notes = append(report.Notes, tmpl.Notes(repoPath)...)
	}
	switch {
	case err != nil:
		report.Errors = append(report.Errors, err.Error())
	case outcome == templateSkipped:
		report.SkippedTemplates = append(report.SkippedTemplates, tmpl.Path)
		report.noteRefusedFile(repoPath, tmpl, run, tmpl.Path)
		report.noteSiblingText(ctx, repoPath, tmpl)
	case outcome == templateRefreshed:
		report.RefreshedTemplates = append(report.RefreshedTemplates, tmpl.Path)
	case outcome == templateCovered:
		report.CoveredTemplates = append(report.CoveredTemplates, CoveredTemplate{Path: tmpl.Path, InUse: note})
		report.noteRefusedFile(repoPath, tmpl, run, note)
	case outcome == templateDeferred:
		report.DeferredTemplates = append(report.DeferredTemplates, fmt.Sprintf("%s (%s)", tmpl.Path, note))
	case outcome == templateUnmet:
		report.UnmetTemplates = append(report.UnmetTemplates, fmt.Sprintf("%s: %s", tmpl.Path, note))
	default:
		report.CreatedTemplates = append(report.CreatedTemplates, tmpl.Path)
	}
}

// noteRefusedFile says that the kept file does not satisfy the audit of the flavor, such as a .ruff.toml that
// holds only comments, so that an apply does not end without a word where the audit then fails.
func (r *ApplyReport) noteRefusedFile(repoPath string, tmpl TemplateItem, run templateRun, kept string) {
	if run.audited && !TemplateSatisfied(repoPath, tmpl) {
		r.Notes = append(r.Notes, fmt.Sprintf("%s is kept, but the flavor audit does not accept it for %s", kept, tmpl.Path))
	}
}

// noteSiblingText says that the file apply kept is an earlier text of another flavor (TemplateItem.Sibling), which
// only that flavor refreshes, and names both ways out.
func (r *ApplyReport) noteSiblingText(ctx context.Context, repoPath string, tmpl TemplateItem) {
	if !holdsEarlierText(ctx, repoPath, tmpl.Path, tmpl.Sibling.Prior) {
		return
	}
	r.Notes = append(r.Notes, fmt.Sprintf("%[1]s is kept: it holds an earlier text of flavor %[2]s, "+
		"whose checks differ from those of %[3]s. Refresh it with praetorctl flavor apply --flavor=%[2]s, "+
		"or replace it with praetorctl flavor apply --flavor=%[3]s --force, which overwrites the other "+
		"scaffolds too", tmpl.Path, tmpl.Sibling.Flavor, r.Flavor))
}

// scaffoldTemplate writes one template unless it is covered, owned by another command,
// unable to work in this repository, or already present without --force. An earlier text of
// the template (TemplateItem.Prior) is the exception to the last: it is refreshed, unless the
// body is withheld, and then the file is kept and the note says why (withheldOverFile). The
// note names the file covering a covered template, the producer of a deferred one and what an
// unmet one lacks.
func scaffoldTemplate(ctx context.Context, repoPath string, tmpl TemplateItem, repoName, owner string, force bool) (templateOutcome, string, error) {
	return scaffoldTemplateWith(ctx, repoPath, tmpl, templateRun{repoName: repoName, owner: owner, force: force})
}

// scaffoldTemplateWith is scaffoldTemplate under run. A dry run (templateRun.dryRun) decides
// alike and writes nothing (writeTemplateBody).
func scaffoldTemplateWith(ctx context.Context, repoPath string, tmpl TemplateItem, run templateRun) (templateOutcome, string, error) {
	outcome, note, err := templateDisposition(repoPath, tmpl, run.force)
	if err != nil || outcome != templateCreated {
		return outcome, note, err
	}
	outcome, note, vars := withheldOverFile(ctx, repoPath, tmpl, run.force)
	if outcome != templateCreated {
		return outcome, note, nil
	}
	destPath := filepath.Join(repoPath, tmpl.Path)
	target, err := readTemplateTarget(ctx, destPath, tmpl.Path, run.force)
	if err != nil || (target.keep && len(tmpl.Prior) == 0) {
		return templateSkipped, "", err
	}
	vars.RepoName, vars.Owner = run.repoName, run.owner
	content, err := templateContent(tmpl, vars)
	if err != nil {
		return templateSkipped, "", err
	}
	return writeTemplateBody(ctx, destPath, tmpl, []byte(content), target, run.dryRun)
}

// writeTemplateBody writes content, a template's rendering, over the file target observed at
// destPath as planTargetWrite decides: a kept file, and one that already holds the rendering
// without --force, stay (templateSkipped); an earlier text is refreshed (templateRefreshed);
// anything else is written (templateCreated). A dry run returns the same outcome and writes
// nothing.
func writeTemplateBody(ctx context.Context, destPath string, tmpl TemplateItem, content []byte, target templateTarget, dryRun bool) (templateOutcome, string, error) {
	body, write := planTargetWrite(target, content, tmpl.Prior)
	if write == targetKept || (write == targetUnchanged && target.keep) {
		return templateSkipped, "", nil
	}
	if dryRun {
		return writtenOutcome(write), "", nil
	}
	if err := writeTarget(ctx, destPath, tmpl.Path, body, target); err != nil {
		return templateSkipped, "", err
	}
	return writtenOutcome(write), "", nil
}

// writtenOutcome is the outcome of a template write planTargetWrite decided: a refresh of an
// earlier text, or a written template.
func writtenOutcome(write targetWrite) templateOutcome {
	if write == targetRefreshed {
		return templateRefreshed
	}
	return templateCreated
}

// targetWrite is what writing a rendering does to the file readTemplateTarget observed.
type targetWrite int

const (
	// targetWritten: no file was there, or --force replaces the one that was.
	targetWritten targetWrite = iota
	// targetUnchanged: the file already holds the rendering, line endings aside.
	targetUnchanged
	// targetKept: the file differs and stays, since no --force was given or the path is one
	// --force never replaces (forceProtected).
	targetKept
	// targetRefreshed: the file held an earlier Praetor text and takes the rendering in its own
	// line-ending style, without --force.
	targetRefreshed
)

// planTargetWrite decides what writing content over the file target observed does, and returns
// the bytes to write: content, or for a refresh content in the file's line-ending style. A kept
// file holding one of the earlier texts prior names (util.LookupCanonicalText) is refreshed,
// except at a path --force never replaces. Templates (TemplateItem.Prior), the branch ruleset
// (forge.PriorRulesetDigests) and the workflow plan all decide through it.
func planTargetWrite(target templateTarget, content []byte, prior map[string]string) ([]byte, targetWrite) {
	if !target.exists {
		return content, targetWritten
	}
	if same, err := util.CanonicalTextEquivalent(target.before, content); err == nil && same {
		return content, targetUnchanged
	}
	if !target.keep {
		return content, targetWritten
	}
	_, known, crlf := util.LookupCanonicalText(target.before, prior)
	if !known || target.protected {
		return content, targetKept
	}
	return []byte(util.RestoreLineEndings(string(content), crlf)), targetRefreshed
}

// writeTarget writes content at destPath, creating its directory, bound to the bytes
// readTemplateTarget observed there, so a file changed in between is not overwritten. Templates
// and the rendered settings write through it.
func writeTarget(ctx context.Context, destPath, rel string, content []byte, target templateTarget) error {
	if err := contextopt.EnsureDirectory(ctx, filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", rel, err)
	}
	options := contextopt.ReplaceOptions{Expected: target.before, Exists: target.exists, Mode: 0o644}
	if err := contextopt.ReplaceSnapshot(ctx, destPath, content, options); err != nil {
		return fmt.Errorf("write %s: %w", rel, err)
	}
	return nil
}

// templateWithheld reports why flavor apply writes no body for a template whatever --force
// says, or templateCreated together with the facts the body renders against when nothing
// withholds it. A producer-owned template has no body here, only a placeholder to lose the
// real file to. A template whose requirement the repository does not meet has a body that
// cannot work there, and writing it over an existing file would replace one that might.
func templateWithheld(ctx context.Context, repoPath string, tmpl TemplateItem) (templateOutcome, string, templates.Context) {
	if tmpl.Producer != "" {
		return templateDeferred, tmpl.Producer, templates.Context{}
	}
	if tmpl.Resolve == nil {
		return templateCreated, "", templates.Context{}
	}
	facts, missing := tmpl.Resolve(ctx, repoPath)
	if missing != "" {
		return templateUnmet, missing, templates.Context{}
	}
	return templateCreated, "", facts
}

// withheldOverFile is templateWithheld as scaffoldTemplate reports it for a file already at the
// template's path. A template declaring earlier texts (TemplateItem.Prior) reaches Resolve with
// a file the audit accepts still there (templateDisposition), and a withheld body keeps it
// whatever the outcome. Without --force such a file is reported skipped, as any present file
// is, unless it holds an earlier text: that one stays unrefreshed, so the outcome remains unmet
// and the note says why it was kept.
func withheldOverFile(ctx context.Context, repoPath string, tmpl TemplateItem, force bool) (templateOutcome, string, templates.Context) {
	outcome, note, vars := templateWithheld(ctx, repoPath, tmpl)
	if outcome != templateUnmet || force || !TemplateSatisfied(repoPath, tmpl) {
		return outcome, note, vars
	}
	if holdsEarlierText(ctx, repoPath, tmpl.Path, tmpl.Prior) {
		return templateUnmet, "the earlier Praetor text there is kept: " + note, vars
	}
	return templateSkipped, "", vars
}

// holdsEarlierText reports whether the file at the template path rel holds one of the earlier texts prior
// names (TemplateItem.Prior or Sibling.Prior), as planTargetWrite recognises one.
func holdsEarlierText(ctx context.Context, repoPath, rel string, prior map[string]string) bool {
	if len(prior) == 0 {
		return false
	}
	target, err := readTemplateTarget(ctx, filepath.Join(repoPath, rel), rel, false)
	if err != nil || !target.exists {
		return false
	}
	_, known, _ := util.LookupCanonicalText(target.before, prior)
	return known
}

// templateTarget is the file already at a template's destination.
type templateTarget struct {
	before []byte
	exists bool
	// keep reports that the existing file stays: present without --force, or a file
	// forceProtected names (the session ledger, the manifest, the lock), which --force
	// never replaces.
	keep bool
	// protected reports that the existing file is one forceProtected names, which no apply
	// replaces, not even to refresh an earlier text (planTargetWrite).
	protected bool
}

// readTemplateTarget snapshots a template's destination, so the later write replaces
// exactly the bytes that were read.
func readTemplateTarget(ctx context.Context, destPath, rel string, force bool) (templateTarget, error) {
	before, err := contextopt.ReadSnapshot(ctx, destPath)
	exists := !errors.Is(err, os.ErrNotExist)
	if err != nil && exists {
		return templateTarget{}, fmt.Errorf("read %s: %w", rel, err)
	}
	protected := exists && forceProtected(rel)
	keep := exists && (!force || protected)
	return templateTarget{before: before, exists: exists, keep: keep, protected: protected}, nil
}
