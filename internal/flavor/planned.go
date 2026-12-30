// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/templates"
)

const (
	// workflowDir holds the CI workflows a flavor scaffolds.
	workflowDir = ".github/workflows/"
	// maxPlannedTemplates bounds the templates one plan reads (HISS-02).
	maxPlannedTemplates = 64
	// maxTemplateFacts bounds the fact sets one template is rendered against (HISS-02).
	maxTemplateFacts = 64
)

// PlannedTemplate is one template of a flavor and one body an apply writes at its path.
type PlannedTemplate struct {
	Path    string
	Content string
}

// PlannedWorkflows returns the CI workflows of the flavor of profile that matches repoPath
// (ResolveTargetsForProfile, the flavor adoption applies for the profile it records, a manifest
// pin first) that ApplyFlavor without --force leaves as the flavor's own rendering: an absent workflow it writes, and a
// present one canonically equal to that rendering (an earlier apply's). A present workflow that
// differs is the repository's own, and one a requirement or an alternative withholds is never
// written, so neither is listed; a profile with no flavor, or none that matches, has none.
// Adoption names what scaffolded CI runs from this list, so it names only workflows the flavor
// owns, and a dry run derives the ruleset's status checks from it, since a dry run writes no
// workflow (ApplyOptions.DryRun). The identity lookup that renders the bodies runs under ctx.
func PlannedWorkflows(ctx context.Context, repoPath, profile string) ([]PlannedTemplate, error) {
	flv, run, err := plannedFlavor(ctx, repoPath, profile)
	if flv == nil {
		return nil, err
	}
	return plannedWorkflowBodies(ctx, repoPath, flv.RequiredTemplates(), run.repoName, run.owner)
}

// RenderedTemplates returns every body an apply under profile can have written at repoPath. Which flavor of a profile matches follows from
// the repository's files, so it reads the templates of each flavor implementing profile, and of the one a manifest pin selects
// (scaffoldFlavors), not only of the one that matches now. Each is rendered as an apply renders it: for one path, the rendering for the facts
// the repository has now and one for each further variant of the body (TemplateItem.Variants), distinct bodies only. A template another
// command produces (TemplateItem.Producer) is left out, and so is one without variants whose body cannot work in this repository
// (TemplateItem.Resolve). It writes nothing and does not look at the files present: a caller compares them with these bodies to tell an
// unedited scaffold from the repository's own text.
func RenderedTemplates(ctx context.Context, repoPath, profile string) ([]PlannedTemplate, error) {
	flavors, run, err := scaffoldFlavors(ctx, repoPath, profile)
	if err != nil {
		return nil, err
	}
	var rendered []PlannedTemplate
	for i := 0; i < len(flavors) && i < maxDetectionCandidates; i++ {
		bodies, err := flavorRenderings(ctx, repoPath, flavors[i], run)
		if err != nil {
			return nil, fmt.Errorf("render flavor %s: %w", flavors[i].Name(), err)
		}
		for _, body := range bodies {
			if !slices.Contains(rendered, body) {
				rendered = append(rendered, body)
			}
		}
	}
	return rendered, nil
}

// scaffoldFlavors returns the flavors whose scaffolds an adoption under profile may have written at repoPath, every one implementing the
// profile and the one an apply scaffolds now (plannedFlavor, a manifest pin first), with the identity their bodies render.
func scaffoldFlavors(ctx context.Context, repoPath, profile string) ([]Flavor, templateRun, error) {
	current, run, err := plannedFlavor(ctx, repoPath, profile)
	if err != nil {
		return nil, run, err
	}
	flavors := flavorsForProfile(profile)
	if current != nil {
		if !slices.ContainsFunc(flavors, func(f Flavor) bool { return f.Name() == current.Name() }) {
			flavors = append(flavors, current)
		}
		return flavors, run, nil
	}
	if len(flavors) > 0 {
		run.owner, run.repoName, err = flavorIdentity(ctx, repoPath)
	}
	return flavors, run, err
}

// flavorRenderings returns the renderings of each template of flv (templateRenderings).
func flavorRenderings(ctx context.Context, repoPath string, flv Flavor, run templateRun) ([]PlannedTemplate, error) {
	items := flv.RequiredTemplates()
	var rendered []PlannedTemplate
	for i := 0; i < len(items) && i < maxPlannedTemplates; i++ {
		bodies, err := templateRenderings(ctx, repoPath, items[i], run)
		if err != nil {
			return nil, err
		}
		for _, body := range bodies {
			rendered = append(rendered, PlannedTemplate{Path: items[i].Path, Content: body})
		}
	}
	return rendered, nil
}

// templateRenderings returns the distinct bodies of tmpl, rendered with the identity of run against each of its fact sets (templateFacts).
func templateRenderings(ctx context.Context, repoPath string, tmpl TemplateItem, run templateRun) ([]string, error) {
	facts, err := templateFacts(ctx, repoPath, tmpl)
	if err != nil {
		return nil, err
	}
	var bodies []string
	for i := 0; i < len(facts) && i < maxTemplateFacts; i++ {
		vars := facts[i]
		vars.RepoName, vars.Owner = run.repoName, run.owner
		body, err := templateContent(tmpl, vars)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(bodies, body) {
			bodies = append(bodies, body)
		}
	}
	return bodies, nil
}

// templateFacts returns the fact sets tmpl is rendered against: the one the repository has now, unless apply writes no body here
// (templateWithheld), and the variants of the body. A producer's template has none. More than maxTemplateFacts is an error, never a shortened
// list: a rendering left out would count an engine text as the repository's own.
func templateFacts(ctx context.Context, repoPath string, tmpl TemplateItem) ([]templates.Context, error) {
	if tmpl.Producer != "" {
		return nil, nil
	}
	var facts []templates.Context
	if outcome, _, present := templateWithheld(ctx, repoPath, tmpl); outcome == templateCreated {
		facts = append(facts, present)
	}
	facts = append(facts, tmpl.Variants...)
	if len(facts) > maxTemplateFacts {
		return nil, fmt.Errorf("%s lists %d fact sets, more than %d", tmpl.Path, len(facts), maxTemplateFacts)
	}
	return facts, nil
}

// plannedFlavor resolves the flavor of profile an apply scaffolds at repoPath (plannedFlavorName) and the identity its bodies render. A nil
// flavor without an error means the apply scaffolds none.
func plannedFlavor(ctx context.Context, repoPath, profile string) (Flavor, templateRun, error) {
	if ctx == nil {
		return nil, templateRun{}, errors.New("planned workflows require a context")
	}
	name, err := plannedFlavorName(ctx, repoPath, profile)
	if name == "" {
		return nil, templateRun{}, err
	}
	flv, err := Get(name)
	if err != nil {
		return nil, templateRun{}, fmt.Errorf("planned workflows: %w", err)
	}
	owner, repoName, err := flavorIdentity(ctx, repoPath)
	if err != nil {
		return nil, templateRun{}, err
	}
	return flv, templateRun{repoName: repoName, owner: owner}, nil
}

// plannedWorkflowBodies lists, of items, the CI workflows without a producer whose rendering an
// apply without --force leaves at their path (plannedBody), with that rendering.
func plannedWorkflowBodies(ctx context.Context, repoPath string, items []TemplateItem, repoName, owner string) ([]PlannedTemplate, error) {
	var planned []PlannedTemplate
	for i := 0; i < len(items) && i < maxPlannedTemplates; i++ {
		if !strings.HasPrefix(items[i].Path, workflowDir) || items[i].Producer != "" {
			continue
		}
		body, owned, err := plannedBody(ctx, repoPath, items[i], repoName, owner)
		if err != nil {
			return nil, err
		}
		if owned {
			planned = append(planned, PlannedTemplate{Path: items[i].Path, Content: body})
		}
	}
	return planned, nil
}

// plannedFlavorName resolves the flavor of profile ApplyFlavor scaffolds for repoPath, as
// adoption's flavor step does (ResolveTargetsForProfile: the manifest's pin, else the profile's
// flavor). A profile with no flavor, none that matches (IsScaffoldSkip), or a pin the root scaffold cannot
// express (ErrPinNotScaffoldable) yields an empty name and no error, like the skipped flavor
// step in adoption; any other failure is returned.
func plannedFlavorName(ctx context.Context, repoPath, profile string) (string, error) {
	targets, err := ResolveTargetsForProfileContext(ctx, repoPath, profile)
	if err == nil {
		var name string
		if name, err = SingleRootFlavor(targets); err == nil {
			return name, nil
		}
	}
	if IsScaffoldSkip(err) {
		return "", nil
	}
	return "", fmt.Errorf("planned workflows: %w", err)
}

// plannedBody renders one template and reports whether an apply without --force leaves that
// rendering at its path. It asks the questions scaffoldTemplate asks, through the same helpers,
// in the same order: path containment and cover (templateDisposition), a withheld body and the
// repository facts the body renders against (templateWithheld), and the file already there
// (readTemplateTarget). A present file canonically equal to the rendering is an earlier apply's,
// and one holding an earlier text of the template (TemplateItem.Prior) is refreshed to it
// (planTargetWrite) unless the body is withheld.
func plannedBody(ctx context.Context, repoPath string, tmpl TemplateItem, repoName, owner string) (string, bool, error) {
	disposition, _, err := templateDisposition(repoPath, tmpl, false)
	// Apply leaves a link to the repository, so no rendering is planned there.
	if err != nil || ownLink(repoPath, tmpl) {
		return "", false, err
	}
	outcome, _, vars := templateWithheld(ctx, repoPath, tmpl)
	vars.RepoName, vars.Owner = repoName, owner
	body, err := templateContent(tmpl, vars)
	if err != nil {
		return "", false, err
	}
	target, err := readTemplateTarget(ctx, filepath.Join(repoPath, tmpl.Path), tmpl.Path, false)
	if err != nil {
		return "", false, err
	}
	if target.exists {
		_, write := planTargetWrite(target, []byte(body), tmpl.Prior)
		return body, write == targetUnchanged || (write == targetRefreshed && outcome == templateCreated), nil
	}
	if disposition == templateCovered || outcome != templateCreated {
		return "", false, nil
	}
	return body, true, nil
}
