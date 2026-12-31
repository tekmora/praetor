// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/rulearrival"
)

// ruleArrivalsStep is the adoption step that dates the rules arriving with a pin update.
const ruleArrivalsStep = "rule-arrivals"

// arrivalGates answers, per rule of the arrival register, which files of a repository a window of
// it concerns. A register row without its gate here stops adoption: a window nothing judges would
// never be written.
var arrivalGates = map[string]func(context.Context, string) (forge.ArrivalFiles, error){
	config.ExceptionRuleTestTimeout: forge.ArrivalTestTimeoutFiles,
}

// openFile is one file with a datable finding that no arrival entry names, and its digest.
type openFile struct{ rule, path, digest string }

// arrivalPlan is what one run changes in the exceptions list.
type arrivalPlan struct {
	// entries is the list after the run.
	entries        []config.Exception
	added, removed []config.Exception
	// notes say what the run could not judge.
	notes []string
}

// reconcileRuleArrivals dates the rules of the engine's arrival register for this repository.
func reconcileRuleArrivals(ctx context.Context, s *adoptSession) error {
	rows, err := rulearrival.Rows()
	if err != nil {
		return err
	}
	return s.reconcileArrivals(ctx, rows)
}

// reconcileArrivals writes the dated exceptions entry of each file failing a rule that is newer
// than the engine pinned before this change, and removes the arrival entries with nothing left to
// date (docs/adr/0023-dated-arrival-of-new-rules.md). An entry is written once: neither its date
// nor its digest is renewed.
func (s *adoptSession) reconcileArrivals(ctx context.Context, rows []rulearrival.Row) error {
	full, err := repoFile(s.repoPath, manifestFile)
	if err != nil {
		return err
	}
	data, err := s.readManifestData(ctx, full)
	if err != nil || len(data) == 0 {
		return err
	}
	manifest, err := config.DecodeManifest(data)
	if err != nil {
		return err
	}
	today := time.Now()
	plan, err := s.planArrivals(ctx, rows, manifest.Exceptions, today)
	if err != nil {
		return err
	}
	for _, note := range plan.notes {
		s.report.addWarning("%s", note)
	}
	if len(plan.added)+len(plan.removed) == 0 {
		return nil
	}
	updated, err := setManifestExceptions(ctx, data, plan.entries)
	if err != nil {
		return err
	}
	if err := s.publishManifestExceptions(ctx, full, data, updated); err != nil {
		return err
	}
	s.reportArrivals(plan, today)
	return nil
}

// reportArrivals records the manifest change and warns with the deadline of each new entry.
func (s *adoptSession) reportArrivals(plan arrivalPlan, today time.Time) {
	s.report.recordReconciled(manifestFile, fmt.Sprintf("Arrival entries of the exceptions list: %d added, %d removed",
		len(plan.added), len(plan.removed)))
	for _, entry := range plan.added {
		s.report.addWarning("%s: %s fails; %s", manifestFile, entry.Path, entry.ArrivalNotice(today))
	}
}

// preflightRuleArrivals refuses, before the first step writes, an engine source that does not
// hold the previous pin a failing file would be judged against.
func preflightRuleArrivals(ctx context.Context, s *adoptSession) error {
	if s.declared == nil {
		return nil
	}
	rows, err := rulearrival.Rows()
	if err != nil {
		return err
	}
	if _, err := s.planArrivals(ctx, rows, s.declared.Exceptions, time.Now()); err != nil {
		return fmt.Errorf("%s preflight: %w", ruleArrivalsStep, err)
	}
	return nil
}

// planArrivals is the change reconcileArrivals makes to entries on today. Its error refuses an
// engine source that cannot answer whether a rule is new.
func (s *adoptSession) planArrivals(ctx context.Context, rows []rulearrival.Row, entries []config.Exception, today time.Time) (arrivalPlan, error) {
	verdicts, err := judgeArrivalRules(ctx, s.repoPath, rows)
	if err != nil {
		return arrivalPlan{}, err
	}
	plan := keepArrivals(entries, verdicts)
	open, closed := unenteredFiles(verdicts, plan.entries, today)
	plan.notes = append(plan.notes, closed...)
	if len(open) == 0 {
		return plan, nil
	}
	err = s.openArrivals(ctx, &plan, rows, open, today)
	return plan, err
}

// judgeArrivalRules runs the gate of every rule the register names over root.
func judgeArrivalRules(ctx context.Context, root string, rows []rulearrival.Row) (map[string]forge.ArrivalFiles, error) {
	verdicts := make(map[string]forge.ArrivalFiles, len(rows))
	for _, row := range rows {
		gate, known := arrivalGates[row.Rule]
		if !known {
			return nil, fmt.Errorf("arrival register row %s: no gate judges rule %s, so no window can open for it", row.ID, row.Rule)
		}
		files, err := gate(ctx, root)
		if err != nil {
			return nil, fmt.Errorf("arrival register row %s: %w", row.ID, err)
		}
		verdicts[row.Rule] = files
	}
	return verdicts, nil
}

// keepArrivals drops each arrival entry whose file the rule's gate read in full and found nothing
// to date in; every other entry stays as written.
func keepArrivals(entries []config.Exception, verdicts map[string]forge.ArrivalFiles) arrivalPlan {
	plan := arrivalPlan{entries: make([]config.Exception, 0, len(entries))}
	for _, entry := range entries {
		files := verdicts[entry.Rule]
		_, datable := files.Datable[entry.Path]
		if entry.Arrived != "" && !datable && !files.Unread[entry.Path] {
			plan.removed = append(plan.removed, entry)
			continue
		}
		plan.entries = append(plan.entries, entry)
	}
	return plan
}

// unenteredFiles lists, by rule, the datable files no arrival entry of that rule names: the open
// ones, and a note for each that no window may date (forge.AdoptionDates).
func unenteredFiles(verdicts map[string]forge.ArrivalFiles, entries []config.Exception, today time.Time) (open []openFile, closed []string) {
	for _, rule := range slices.Sorted(maps.Keys(verdicts)) {
		files, named := verdicts[rule], config.ExceptionsFor(entries, rule)
		for _, path := range slices.Sorted(maps.Keys(files.Datable)) {
			file := openFile{rule: rule, path: path, digest: files.Datable[path]}
			switch {
			case slices.ContainsFunc(named, func(e config.Exception) bool { return e.Arrived != "" && e.Matches(path) }):
			case forge.AdoptionDates(named, path, files.Former[path], today):
				open = append(open, file)
			case !config.ExceptionCanName(path):
				closed = append(closed, fmt.Sprintf("%s (%s): no entry of the exceptions list can name this file, so no window opens; "+
					"rename it and rerun adopt", path, rule))
			default:
				closed = append(closed, fmt.Sprintf("%s (%s): the former engine refused this file too, so no window opens; "+
					"fix that finding and rerun adopt", path, rule))
			}
		}
	}
	return open, closed
}

// openArrivals adds to plan the entry of each open file whose rule is newer than every engine
// pinned before this change, or notes why it gets none.
func (s *adoptSession) openArrivals(ctx context.Context, plan *arrivalPlan, rows []rulearrival.Row, open []openFile, today time.Time) error {
	previous, err := s.previousEnginePins(ctx)
	if err != nil {
		return err
	}
	if previous.unjudged != "" {
		plan.notes = append(plan.notes, fmt.Sprintf("%s: no dated window opens and the audit fails them: %s", openList(open), previous.unjudged))
		return nil
	}
	arrived := make(map[string]*rulearrival.Row, len(rows))
	for _, file := range open {
		row, judged := arrived[file.rule]
		if !judged {
			if row, err = arrivedRow(ctx, rows, file.rule, s.opts.LockSourceRoot, previous.pins); err != nil {
				return err
			}
			arrived[file.rule] = row
		}
		plan.date(row, file, today, previous)
	}
	if len(plan.added) > 0 && previous.ref != "" {
		plan.notes = append(plan.notes, fmt.Sprintf("the previous engine pin %s was read at %s; if that ref is stale, "+
			"run git fetch and check the new entries", strings.Join(previous.pins, ", "), previous.source()))
	}
	return nil
}

// date adds the entry of file under row, or notes why it gets none. A nil row says the previous
// pins held the rule.
func (p *arrivalPlan) date(row *rulearrival.Row, file openFile, today time.Time, previous previousPins) {
	if row == nil {
		p.notes = append(p.notes, fmt.Sprintf("%s (%s) fails and the engine pinned before this change (%s, %s) already held "+
			"the rule, so no window opens; after a merged pin update, --from-engine=<the engine pinned before it> names that engine",
			file.path, file.rule, strings.Join(previous.pins, ", "), previous.source()))
		return
	}
	entry := arrivalException(*row, file, today)
	p.added = append(p.added, entry)
	p.entries = append(p.entries, entry)
}

// openList names the open files for a note.
func openList(open []openFile) string {
	names := make([]string, 0, len(open))
	for _, file := range open {
		names = append(names, file.path+" ("+file.rule+")")
	}
	return strings.Join(names, ", ")
}

// arrivedRow returns the first row of rule that is newer than every previous pin, or nil: a rule
// one of them holds arrived before this change and gets no window.
func arrivedRow(ctx context.Context, rows []rulearrival.Row, rule, source string, previous []string) (*rulearrival.Row, error) {
	for i := range rows {
		if rows[i].Rule != rule {
			continue
		}
		newer := true
		for _, pin := range previous {
			since, err := rows[i].NewSince(ctx, source, pin)
			if err != nil {
				return nil, err
			}
			newer = newer && since
		}
		if newer {
			return &rows[i], nil
		}
	}
	return nil, nil
}

// arrivalException is the entry of file under row: its window starts on the UTC day of the
// adopter's own run, lasts the row's interval and holds the file as it is on that day.
func arrivalException(row rulearrival.Row, file openFile, today time.Time) config.Exception {
	day := config.ExceptionDay(today.UTC())
	return config.Exception{
		Rule:     row.Rule,
		Path:     file.path,
		Reason:   fmt.Sprintf("rule %s arrived with the engine pin update: %s", row.ID, row.Change),
		Category: row.Category,
		Entered:  day.Format(config.ExceptionDateLayout),
		Expires:  day.AddDate(0, 0, row.Days()).Format(config.ExceptionDateLayout),
		Arrived:  row.ID,
		SHA256:   file.digest,
	}
}
