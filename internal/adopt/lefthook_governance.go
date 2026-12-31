// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
)

// lefthookLevel is what the audit can say about a lefthook configuration.
type lefthookLevel int

const (
	// verdictVerified: every governance command runs before a commit and can block it.
	verdictVerified lefthookLevel = iota + 1
	// verdictUnverified: some command has its job, and something leaves open that it runs.
	verdictUnverified
	// verdictMissing: some command has no job of its own before a commit.
	verdictMissing
)

const (
	// maxReportedReasons bounds the reasons, files and jobs a verdict names in one list.
	maxReportedReasons = 4
	// lefthookGuide is where an adopter reads what a configuration has to run.
	lefthookGuide = "docs/guides/git-hooks.md of Praetor, section \"What lefthook.yml has to run\""
)

// lefthookVerdict is the judgement of one repository's lefthook configuration. detail is what a
// verdict line says: for a verified one what it adds after "verified", otherwise the finding.
type lefthookVerdict struct {
	level  lefthookLevel
	detail string
	// hook is the hook the commands are looked for in, and advice what the line of a verdict that
	// is not verified ends with (advise).
	hook, advice string
}

// some joins items by sep, at most maxReportedReasons of them and the number of the others.
func some(items []string, sep string) string {
	if extra := len(items) - maxReportedReasons; extra > 0 {
		items = append(slices.Clone(items[:maxReportedReasons]), fmt.Sprintf("and %d more", extra))
	}
	return strings.Join(items, sep)
}

// checkout is what a judgement reads of a repository besides the configuration.
type checkout struct {
	root, launcher string
	// earlier is set for the unedited lefthook.yml of an earlier release (generatedEarlier).
	earlier bool
	// version names each min_version the lefthook installed here does not meet (versionDoubts).
	version []string
}

// commandReach is what the configuration shows about one governance command: verified, or what
// stands in the way; neither means no job calls it.
type commandReach struct {
	requirement preCommitRequirement
	verified    bool
	reasons     []string
}

// judgeLefthook judges the lefthook configuration of rootDir (judgeRead) and, where it is not
// verified, adds the advice (advise).
func judgeLefthook(ctx context.Context, rootDir string) (lefthookVerdict, error) {
	read, err := lefthookconfig.Load(ctx, rootDir)
	if err != nil {
		return lefthookVerdict{}, err
	}
	at := checkout{root: rootDir, launcher: launcherDoubt(ctx, rootDir), earlier: generatedEarlier(ctx, rootDir),
		version: versionDoubts(ctx, read)}
	verdict, err := judgeRead(ctx, at, read)
	if err == nil && verdict.level != verdictVerified {
		verdict.advice = advise(at, read, verdict)
	}
	return verdict, err
}

// judgeRead judges whether the main configuration gives praetorctl compile-context --verify
// and praetorctl audit a pre-commit job of their own (#1077), the contract the generated file
// keeps and the pre-commit framework's configuration is held to. It does not read shell, so only
// a job whose run line is the one engine call is verified. A command is missing only where no job
// names it (unprovenAbsence), with every file read and no other one setting pre-commit: the audit
// combines no files. Everything else is unverified. The canonical hook policy keeps the contract
// through its scripts (canonicalDoubts).
func judgeRead(ctx context.Context, at checkout, read *lefthookconfig.Configuration) (lefthookVerdict, error) {
	reaches := commandReaches(at, read)
	if err := ctx.Err(); err != nil {
		return lefthookVerdict{}, err
	}
	if !slices.ContainsFunc(reaches, func(reach commandReach) bool { return !reach.verified }) {
		return lefthookVerdict{level: verdictVerified, detail: lefthookReadNote(read)}, nil
	}
	if push, holder, canonical := canonicalPush(read); canonical {
		return judgeCanonical(ctx, at, read, holder, push, reaches)
	}
	if at.earlier && reachVerdict(reaches, read).level == verdictMissing {
		return unverifiedVerdict(reaches, "an earlier release generated this file"), nil
	}
	unproven := unprovenAbsence(read)
	for i := range reaches {
		if !reaches[i].verified && len(reaches[i].reasons) == 0 {
			reaches[i].reasons = unproven
		}
	}
	return reachVerdict(reaches, read), ctx.Err()
}

// generatedEarlier reports whether lefthook.yml is the unedited file of an earlier release, whose
// jobs called the commands through more shell than the contract allows. Adoption refreshes it.
func generatedEarlier(ctx context.Context, rootDir string) bool {
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, rootDir, lefthookFile)
	return err == nil && exists && isPriorRendering(data, priorLefthookDigests)
}

// judgeCanonical judges a configuration running the canonical policy's pre-push script, its job
// held by the file holder.
func judgeCanonical(ctx context.Context, at checkout, read *lefthookconfig.Configuration, holder lefthookconfig.Part,
	push lefthookconfig.Started, reaches []commandReach) (lefthookVerdict, error) {
	open := slices.Concat(openReasons(read, prePushHook, holder), at.version, read.Refused(prePushHook), read.Refused(preCommitHook), read.Misread())
	doubts, err := canonicalDoubts(ctx, at, read, open, push)
	if err != nil {
		return lefthookVerdict{}, err
	}
	if len(doubts) == 0 {
		return lefthookVerdict{level: verdictVerified, detail: canonicalScope + lefthookReadNote(read)}, nil
	}
	verdict := unverifiedVerdict(reaches, push.Path()+": "+some(doubts, ", "))
	verdict.hook = prePushHook
	return verdict, nil
}

// openReasons says why holder's jobs do not alone decide hook: what no file shows, a missing main
// file, another file that sets the hook, or a format the audit verifies no job in.
func openReasons(read *lefthookconfig.Configuration, hook string, holder lefthookconfig.Part) []string {
	open, main := slices.Clone(read.Hidden), read.Main()
	for _, part := range read.Setting(hook) {
		switch {
		case main.Parsed == nil:
			// Lefthook runs this file alone. One whose hook runs nothing leaves the commands missing.
			if len(lefthookconfig.Active(part.Parsed, hook)) > 0 || len(lefthookconfig.Opaque(part.Parsed, hook)) > 0 {
				open = append(open, lefthookconfig.Shown(part.Name)+" sets "+hook+" and "+main.Name+" is missing")
			}
		case part.Name != holder.Name:
			open = append(open, lefthookconfig.Shown(part.Name)+" sets "+hook+", which the audit does not combine with "+
				lefthookconfig.Shown(holder.Name))
		case !verifiable(part.Name):
			open = append(open, lefthookconfig.Shown(part.Name)+" sets "+hook+" and is neither YAML nor plain JSON")
		}
	}
	return open
}

// verifiable reports a format whose jobs the audit verifies: YAML or plain JSON.
func verifiable(name string) bool {
	extension := path.Ext(name)
	return extension == ".yml" || extension == ".yaml" || extension == ".json"
}

// commandReaches reports, per governance command, what the pre-commit jobs of the main file
// show about it. A job of a hook lefthook refuses is in doubt with it.
func commandReaches(at checkout, read *lefthookconfig.Configuration) []commandReach {
	main := read.Main()
	jobs := lefthookconfig.Active(main.Parsed, preCommitHook)
	open := openReasons(read, preCommitHook, main)
	refused := slices.Concat(at.version, read.Refused(preCommitHook), read.Misread())
	reaches := make([]commandReach, 0, len(preCommitRequirements))
	for _, requirement := range preCommitRequirements {
		reach := commandReach{requirement: requirement, reasons: slices.Clone(open)}
		for i := 0; i < len(jobs) && i < maxLefthookJobs; i++ {
			doubts, calls := callsCommand(jobs[i], requirement, at.launcher)
			doubts = append(doubts, refused...)
			switch {
			case !calls:
			case len(doubts) > 0:
				reach.reasons = append(reach.reasons, lefthookconfig.Shown(jobs[i].Path())+": "+some(doubts, ", "))
			case len(open) == 0:
				reach.verified = true
			}
		}
		reaches = append(reaches, reach)
	}
	return reaches
}

// reachVerdict is missing when some command is neither verified nor doubtful, else unverified.
func reachVerdict(reaches []commandReach, read *lefthookconfig.Configuration) lefthookVerdict {
	var missing []string
	for _, reach := range reaches {
		if !reach.verified && len(reach.reasons) == 0 {
			missing = append(missing, "'"+reach.requirement.label+"'")
		}
	}
	if len(missing) == 0 {
		return unverifiedVerdict(reaches, "")
	}
	return lefthookVerdict{level: verdictMissing, hook: preCommitHook, detail: fmt.Sprintf("%s has no pre-commit job of its own for %s (%s)",
		read.Main().Name, strings.Join(missing, " and "), activeJobs(read))}
}

// activeJobs says what the main file's pre-commit hook runs.
func activeJobs(read *lefthookconfig.Configuration) string {
	jobs := lefthookconfig.Active(read.Main().Parsed, preCommitHook)
	if len(jobs) == 0 {
		return "no pre-commit job runs"
	}
	names := make([]string, len(jobs))
	for i, job := range jobs {
		names[i] = lefthookconfig.Shown(job.Path())
	}
	return "no praetorctl call in " + some(names, ", ")
}

// unverifiedVerdict names every command not verified with its reasons, or with common where it
// is given.
func unverifiedVerdict(reaches []commandReach, common string) lefthookVerdict {
	var parts []string
	for _, reach := range reaches {
		if reach.verified {
			continue
		}
		reasons := reach.reasons
		if common != "" {
			reasons = []string{common}
		}
		parts = append(parts, "'"+reach.requirement.label+"' ("+some(reasons, "; ")+")")
	}
	return lefthookVerdict{level: verdictUnverified, hook: preCommitHook,
		detail: "the audit cannot confirm that a commit runs " + strings.Join(parts, " or ")}
}

// readFiles names every file that was read, the main one first, then what lefthook leaves out.
func readFiles(read *lefthookconfig.Configuration) []string {
	names := make([]string, 0, len(read.Parts)+1)
	for _, part := range read.Parts {
		name := lefthookconfig.Shown(part.Name)
		if part.Parsed == nil {
			name += " (missing)"
		}
		if !slices.Contains(names, name) { // the local file may extend what the main one does
			names = append(names, name)
		}
	}
	if len(read.Notes) > 0 {
		names = append(names, some(read.Notes, "; "))
	}
	return names
}

// lefthookReadNote names what the verdict read beyond the main file.
func lefthookReadNote(read *lefthookconfig.Configuration) string {
	beyond := readFiles(read)[1:]
	if len(beyond) == 0 {
		return ""
	}
	return "; with " + strings.Join(beyond, "; ")
}
