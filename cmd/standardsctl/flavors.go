package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/flavors"
	"github.com/cordanaLLM/praetor/internal/semver"
	"github.com/cordanaLLM/praetor/internal/util"
)

// flavorsCommandTimeout bounds the whole flavors command (HISS-02); every git invocation
// below inherits it.
const flavorsCommandTimeout = 2 * time.Minute

// maxSemverTagCandidates is the scalar upper bound (HISS-02) on the tag refs a single
// "refs/tags/v*"-style resolution walks. A pattern matching more tags fails the resolution
// with an overflow error instead of resolving from a truncated prefix (#389).
const maxSemverTagCandidates = 4096

// resolveFlavorRef resolves a declared source ref to the commit it points at. A version
// tag pattern ("refs/tags/v*") resolves through newestSemverTag; every other glob keeps
// git's version-sort behavior. ok is false when nothing matches, which the planner turns
// into ActionUnresolved. err is non-nil only when matching tags exceed
// maxSemverTagCandidates or when a git ref read fails (#389, #671).
func resolveFlavorRef(ctx context.Context, dir, ref string) (string, bool, error) {
	if strings.ContainsAny(ref, "*?[") && util.ValidateExecArg(ref) == nil {
		matched, ok, err := matchFlavorRefPattern(ctx, dir, ref)
		if err != nil || !ok {
			return "", false, err
		}
		ref = matched
	}
	return resolveRefCommit(ctx, dir, ref)
}

// resolveRefCommit resolves one concrete ref to the commit it points at, through the one
// commit resolver (util.ResolveGitCommit), which dereferences an annotated tag to its
// commit, so a tag object and a branch head both yield a commit SHA that can be compared
// for equality. ok is false when the ref is not a usable git argument or names no commit.
// A failed git read returns an error naming the ref and the cause (#671). git itself
// answers "no such commit" for a loose ref with unreadable contents or one naming a
// missing object, so such a ref reads as naming no commit.
func resolveRefCommit(ctx context.Context, dir, ref string) (string, bool, error) {
	if util.ValidateExecArg(ref) != nil {
		return "", false, nil //nolint:nilerr // an invalid ref argument is never passed to git; it names no commit
	}
	commit, err := util.ResolveGitCommit(ctx, dir, ref)
	if err != nil {
		return "", false, fmt.Errorf("failed to resolve ref %q: %w", ref, err)
	}
	return commit, commit != "", nil
}

// matchFlavorRefPattern picks the ref a glob source_ref resolves to. A "refs/tags/v*"
// pattern goes through newestSemverTag so a prerelease (v0.2.0-rc.1) never outranks a
// stable release (v0.1.0) for a flavor like "latest" (#245); every other glob (branch
// patterns such as "refs/heads/lts-*") keeps the prior highest-sorting-ref behavior.
func matchFlavorRefPattern(ctx context.Context, dir, pattern string) (string, bool, error) {
	if strings.HasPrefix(pattern, "refs/tags/v") {
		return newestSemverTag(ctx, dir, pattern)
	}
	return newestMatchingRef(ctx, dir, pattern)
}

func newestMatchingRef(ctx context.Context, dir, pattern string) (string, bool, error) {
	out, err := util.RunGit(ctx, dir, "for-each-ref",
		"--sort=-v:refname", "--count=1", "--format=%(refname)", pattern)
	if err != nil {
		return "", false, fmt.Errorf("failed to read refs matching %q: %w", pattern, err)
	}
	matched := firstOutputLine(out)
	return matched, matched != "", nil
}

// newestSemverTag resolves a "refs/tags/v*" pattern to the highest SemVer tag that carries
// no prerelease component. Tags that do not parse as SemVer (non-version tags matching the
// glob) are ignored rather than aborting the resolution; a pattern matching only
// prereleases (or nothing) resolves to ok=false, which the planner reports as pending, not
// as a prerelease standing in for "latest". git lists at most one ref past the bound, and a
// pattern matching more than maxSemverTagCandidates tags returns an error: the winner can
// sort anywhere, so a scan of the first maxSemverTagCandidates refs cannot tell "no stable
// tag" from "stable tag not reached" (#389). A failed git read returns an error naming the
// pattern and the cause (#671).
func newestSemverTag(ctx context.Context, dir, pattern string) (string, bool, error) {
	lines, err := semverTagCandidates(ctx, dir, pattern)
	if err != nil {
		return "", false, err
	}
	if len(lines) > maxSemverTagCandidates {
		return "", false, fmt.Errorf("source ref %q matches more than %d tags, so its highest stable SemVer tag "+
			"cannot be decided; narrow source_ref (for example refs/tags/v2.*)", pattern, maxSemverTagCandidates)
	}
	var bestRef string
	var best semver.Version
	found := false
	for i := 0; i < len(lines) && i < maxSemverTagCandidates; i++ {
		ref := strings.TrimSpace(lines[i])
		if ref == "" {
			continue
		}
		v, ok := semver.Parse(strings.TrimPrefix(ref, "refs/tags/"))
		if !ok || v.IsPrerelease() {
			continue
		}
		if !found || semver.Compare(v, best) > 0 {
			best, bestRef, found = v, ref, true
		}
	}
	return bestRef, found, nil
}

// semverTagCandidates lists the refs pattern matches, at most maxSemverTagCandidates+1 so
// an overflow stays detectable without reading every tag. A failed git read returns an
// error naming the pattern and the cause (#671).
func semverTagCandidates(ctx context.Context, dir, pattern string) ([]string, error) {
	out, err := util.RunGit(ctx, dir, "for-each-ref",
		fmt.Sprintf("--count=%d", maxSemverTagCandidates+1), "--format=%(refname)", pattern)
	if err != nil {
		return nil, fmt.Errorf("failed to read refs matching %q: %w", pattern, err)
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil, nil
	}
	return strings.Split(trimmed, "\n"), nil
}

func firstOutputLine(out string) string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return ""
	}
	line, _, _ := strings.Cut(trimmed, "\n")
	return strings.TrimSpace(line)
}

// flavorRefResolver resolves the refs of one flavors run and keeps the first resolution
// error, so an overflowing tag scan or a failed git ref read fails the command instead of
// reading as a pending flavor.
type flavorRefResolver struct {
	ctx context.Context
	dir string
	err error
}

// resolve is a flavors.RefResolver. After the first error it asks git nothing more and
// answers "no commit"; planFlavors reports the recorded error before any plan line is
// printed.
func (r *flavorRefResolver) resolve(ref string) (string, bool) {
	if r.err != nil {
		return "", false
	}
	commit, ok, err := resolveFlavorRef(r.ctx, r.dir, ref)
	if err != nil {
		r.err = err
	}
	return commit, ok
}

// fetchCurrentTags maps each declared flavor name to the commit its moving tag currently
// points at. Flavors whose tag does not exist are absent from the map.
func fetchCurrentTags(cfg *flavors.Config, resolve flavors.RefResolver) map[string]string {
	names := flavors.FlavorNames(cfg)
	currentTags := make(map[string]string, len(names))
	for i := 0; i < len(names) && i < flavors.MaxFlavors; i++ {
		if commit, ok := resolve("refs/tags/" + names[i]); ok {
			currentTags[names[i]] = commit
		}
	}
	return currentTags
}

// planFlavors resolves every current tag and declared source ref in dir and plans the
// selected flavors. A resolution error, such as a tag pattern past maxSemverTagCandidates,
// fails the plan, so neither plan nor sync proceeds from a truncated scan.
func planFlavors(ctx context.Context, dir string, cfg *flavors.Config, selected []string) ([]flavors.TagTransition, error) {
	resolver := &flavorRefResolver{ctx: ctx, dir: dir}
	transitions := flavors.PlanSelected(cfg, fetchCurrentTags(cfg, resolver.resolve), resolver.resolve, selected)
	if resolver.err != nil {
		return nil, fmt.Errorf("failed to resolve flavor refs: %w", resolver.err)
	}
	return transitions, nil
}

// flavorSyncOptions selects how `flavors sync` treats a pending flavor and whether it
// publishes the tags it moved.
type flavorSyncOptions struct {
	// Strict fails the whole sync, before any tag moves, when a declared source ref
	// resolves to no commit.
	Strict bool
	// Push publishes every moved tag to Remote in one atomic force-push.
	Push   bool
	Remote string
}

// validateFlavorPlan rejects a plan before any tag is touched. An unusable tag name always
// aborts. An unresolved source ref aborts only under strict: by default that flavor is
// pending, because its source can legitimately not exist yet (no v* release has been cut,
// no lts-* branch has been opened), and a pending flavor is never retargeted. Letting it
// abort the sync instead froze every flavor that could move (#205).
func validateFlavorPlan(transitions []flavors.TagTransition, strict bool) error {
	for i := 0; i < len(transitions) && i < flavors.MaxFlavors; i++ {
		tr := transitions[i]
		if strict && tr.Action == flavors.ActionUnresolved {
			return fmt.Errorf("flavor %q: source ref %q resolves to no commit; refusing to sync under --strict",
				tr.FlavorName, tr.TargetRef)
		}
		if err := util.ValidateExecArg(tr.FlavorName); err != nil {
			return fmt.Errorf("flavor %q is not a usable tag name: %w", tr.FlavorName, err)
		}
	}
	return nil
}

// applyFlavorTransitions moves the local tag of every flavor whose source resolved to a
// different commit and returns the names it moved. A pending flavor keeps its tag.
func applyFlavorTransitions(ctx context.Context, dir string, transitions []flavors.TagTransition, strict bool) ([]string, error) {
	if err := validateFlavorPlan(transitions, strict); err != nil {
		return nil, err
	}

	moved := make([]string, 0, len(transitions))
	pending, held := 0, 0
	for i := 0; i < len(transitions) && i < flavors.MaxFlavors; i++ {
		tr := transitions[i]
		switch tr.Action {
		case flavors.ActionUnresolved:
			pending++
			fmt.Printf("Pending %s: source %s resolves to no commit; tag left untouched\n", tr.FlavorName, tr.TargetRef)
			continue
		case flavors.ActionHeld:
			held++
			fmt.Printf("Held %s: update_frequency manual; name it with --flavor=%s to move it\n", tr.FlavorName, tr.FlavorName)
			continue
		case flavors.ActionCreate, flavors.ActionUpdate:
		default:
			continue
		}
		// --no-sign keeps the moving tag lightweight. With tag.gpgSign=true, as on a
		// workstation that signs its release tags, a bare `git tag -f` becomes a signed
		// annotated tag that needs a message, and the sync fails.
		out, err := util.RunGit(ctx, dir, "tag", "--no-sign", "-f", tr.FlavorName, tr.TargetCommit)
		if err != nil {
			return moved, fmt.Errorf("failed to apply flavor tag %s: %w (%s)", tr.FlavorName, err, out)
		}
		fmt.Printf("Updated tag %s -> %s (%s)\n", tr.FlavorName, tr.TargetCommit, tr.TargetRef)
		moved = append(moved, tr.FlavorName)
	}
	fmt.Printf("Flavors synchronized: %d tag(s) moved, %d already current, %d pending, %d held.\n",
		len(moved), len(transitions)-len(moved)-pending-held, pending, held)
	return moved, nil
}

// pushFlavorTags publishes the moved tags in one atomic force-push, so the remote takes
// every moved flavor or none. The set pushed is the set the reconciler moved, which comes
// from the flavors config rather than from tag names repeated in workflow YAML.
func pushFlavorTags(ctx context.Context, dir, remote string, moved []string) error {
	if len(moved) == 0 {
		fmt.Println("Nothing to publish: no flavor tag moved.")
		return nil
	}
	if err := util.ValidateExecArg(remote); err != nil {
		return fmt.Errorf("remote %q is not usable: %w", remote, err)
	}
	args := []string{"push", "--atomic", "--force", remote}
	for i := 0; i < len(moved) && i < flavors.MaxFlavors; i++ {
		args = append(args, "refs/tags/"+moved[i])
	}
	out, err := util.RunGit(ctx, dir, args...)
	if err != nil {
		return fmt.Errorf("failed to publish flavor tags to %s: %w (%s)", remote, err, out)
	}
	fmt.Printf("Published %d flavor tag(s) to %s: %s\n", len(moved), remote, strings.Join(moved, ", "))
	return nil
}

func syncFlavors(ctx context.Context, dir string, transitions []flavors.TagTransition, opts flavorSyncOptions) error {
	moved, err := applyFlavorTransitions(ctx, dir, transitions, opts.Strict)
	if err != nil {
		return err
	}
	if !opts.Push {
		return nil
	}
	return pushFlavorTags(ctx, dir, opts.Remote, moved)
}

func printFlavorPlan(transitions []flavors.TagTransition) {
	fmt.Println("=== Praetor Release Flavor Reconciler ===")
	for i := 0; i < len(transitions) && i < flavors.MaxFlavors; i++ {
		tr := transitions[i]
		current := tr.CurrentRef
		if current == "" {
			current = "<absent>"
		}
		target := tr.TargetCommit
		if target == "" {
			target = "<unresolved>"
		}
		fmt.Printf("  [%s] %-10s : %s -> %s (source: %s; update: %s; stability: %s)\n",
			strings.ToUpper(tr.Action), tr.FlavorName, current, target, tr.TargetRef,
			cmp.Or(tr.UpdateFrequency, "automatic"), cmp.Or(tr.Stability, "undeclared"))
	}
}

func runFlavors(args []string) error {
	fs := flag.NewFlagSet("flavors", flag.ContinueOnError)
	configPath := fs.String("config", ".config/flavors.yaml", "Path to flavors configuration")
	dir := fs.String("dir", ".", "Repository root directory")
	var opts flavorSyncOptions
	fs.BoolVar(&opts.Strict, "strict", false, "sync: fail before moving any tag when a declared source ref resolves to no commit")
	fs.BoolVar(&opts.Push, "push", false, "sync: publish the moved tags to --remote in one atomic force-push")
	fs.StringVar(&opts.Remote, "remote", "origin", "sync: remote that --push publishes to")
	selection := fs.String("flavor", "", "Comma-separated flavors to plan or sync; the only way a manual flavor moves")

	positional, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	action := positionalAt(positional, 0, "plan")
	selected, err := util.SplitCSV(*selection)
	if err != nil {
		return fmt.Errorf("--flavor: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), flavorsCommandTimeout)
	defer cancel()

	cfg, err := flavors.LoadConfigContext(ctx, *configPath)
	if err != nil {
		return fmt.Errorf("failed to load flavors config: %w", err)
	}
	if unknown := flavors.UnknownFlavors(cfg, selected); len(unknown) > 0 {
		return fmt.Errorf("--flavor names undeclared flavor(s): %s", strings.Join(unknown, ", "))
	}

	transitions, err := planFlavors(ctx, *dir, cfg, selected)
	if err != nil {
		return err
	}
	printFlavorPlan(transitions)

	switch action {
	case "plan", "list":
		fmt.Println("\nRun 'praetorctl flavors sync' to apply tag updates.")
		return nil
	case "sync":
		return syncFlavors(ctx, *dir, transitions, opts)
	default:
		return fmt.Errorf("unknown flavors action: %s (supported: plan, list, sync)", action)
	}
}
