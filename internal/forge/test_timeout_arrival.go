// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
)

// maxTimeoutErrorParts bounds the walk over the joined errors of one file.
const maxTimeoutErrorParts = 4 * maxTimeoutWorkflowLines

// arrivalWindows are the arrival entries of one run of the gate. A window holds what the former
// engine pin accepted, for the file as it was on the day of the update.
type arrivalWindows struct {
	entries []config.Exception
	used    []bool
	// ordinary are the rule's other entries.
	ordinary []config.Exception
	today    time.Time
	warned   []string
	// undated marks a file adoption would date and no arrival entry names.
	undated bool
}

// splitArrivals parts the arrival entries from the ordinary ones: each kind excuses other findings.
func splitArrivals(entries []config.Exception, today time.Time) ([]config.Exception, *arrivalWindows) {
	windows := &arrivalWindows{today: today}
	var ordinary []config.Exception
	for _, entry := range entries {
		if entry.Arrived == "" {
			ordinary = append(ordinary, entry)
			continue
		}
		windows.entries = append(windows.entries, entry)
	}
	windows.used, windows.ordinary = make([]bool, len(windows.entries)), ordinary
	return ordinary, windows
}

// AdoptionDates reports whether adoption may date the file path: an entry can name it, and the
// former engine's scan refuses nothing in it, or a live entry of ordinary, one rule's, excepts it.
func AdoptionDates(ordinary []config.Exception, path string, formerRefused bool, today time.Time) bool {
	excepted, _ := config.ExceptionFor(ordinary, path, today, nil)
	return config.ExceptionCanName(path) && (!formerRefused || excepted != nil)
}

// judge takes a file with datable invocations, those only the newer check refuses. In a file an
// arrival entry names, what the former engine's scan refuses joins long, for an ordinary entry or
// a failure, and the window excuses the datable ones while the file is the text the entry was
// written for. judge returns the datable ones nothing excuses.
func (w *arrivalWindows) judge(file workflowFile, long, datable []string) (timeouts, refused []string) {
	if len(datable) == 0 {
		return long, nil
	}
	former := formerTimeoutFindings(file)
	live, expired := config.ExceptionFor(w.entries, file.Name, w.today, w.used)
	if live == nil && expired == nil {
		w.undated = w.undated || AdoptionDates(w.ordinary, file.Name, len(former) > 0, w.today)
		return long, datable
	}
	for _, finding := range former {
		if !slices.Contains(long, finding) {
			long = append(long, finding)
		}
	}
	if live == nil {
		return long, append(datable, fmt.Sprintf("[FAIL] %s: the arrival entry for %s expired %s, so the rule is in force",
			testTimeoutGate, file.Name, expired.Expires))
	}
	if ghworkflow.WindowDigest(file.Name, file.Data) != live.SHA256 {
		return long, append(datable, fmt.Sprintf("[FAIL] %s: the arrival entry for %s is void: the file changed since the update of %s, "+
			"so the rule is in force", testTimeoutGate, file.Name, live.Entered))
	}
	for _, finding := range datable {
		w.warned = append(w.warned, fmt.Sprintf("[WARN] %s: %s; %s", testTimeoutGate, plainFindings([]string{finding}), live.ArrivalNotice(w.today)))
	}
	return long, nil
}

// notes are the warnings of the run: what a window excused, and each entry with nothing to excuse
// in a file read in full, which the next adoption removes.
func (w *arrivalWindows) notes(unreadable map[string]bool) []string {
	for i, entry := range w.entries {
		if !w.used[i] && !unreadable[entry.Target()] {
			w.warned = append(w.warned, fmt.Sprintf("[WARN] %s: the arrival entry for %s excuses nothing any more; "+
				"the next praetorctl adopt removes it", testTimeoutGate, entry.Target()))
		}
	}
	return w.warned
}

// hint is the closing line of a failure that adoption could turn into a window.
func (w *arrivalWindows) hint(ctx context.Context, ask func(context.Context) string) []string {
	if !w.undated || ask == nil {
		return nil
	}
	if line := ask(ctx); line != "" {
		return []string{line}
	}
	return nil
}

// plainFindings joins findings without their gate prefix, for a line that carries its own.
func plainFindings(findings []string) string {
	plain := make([]string, len(findings))
	for i, finding := range findings {
		plain[i] = strings.TrimPrefix(finding, "[FAIL] "+testTimeoutGate+": ")
	}
	return strings.Join(plain, "; ")
}

// ArrivalFiles are the files of a repository an arrival window of the test-timeout rule concerns.
type ArrivalFiles struct {
	// Datable maps each file with invocations only the newer check refuses to the digest of its text.
	Datable map[string]string
	// Former marks the datable files the former engine's scan refuses as well.
	Former map[string]bool
	// Unread marks the files with a call nothing can date.
	Unread map[string]bool
}

// ArrivalTestTimeoutFiles reads which workflow and Makefile paths of root an arrival entry may date.
func ArrivalTestTimeoutFiles(ctx context.Context, root string) (ArrivalFiles, error) {
	found := ArrivalFiles{Datable: map[string]string{}, Former: map[string]bool{}, Unread: map[string]bool{}}
	files, err := readTestTimeoutFiles(ctx, root)
	if err != nil {
		return found, err
	}
	for _, file := range files {
		_, failure := fileTimeouts(file)
		datable, failed := splitUnverifiable(failure)
		if len(failed) > 0 {
			found.Unread[file.Name] = true
		}
		if len(datable) > 0 {
			found.Datable[file.Name] = ghworkflow.WindowDigest(file.Name, file.Data)
			found.Former[file.Name] = len(formerTimeoutFindings(file)) > 0
		}
	}
	return found, nil
}

// splitUnverifiable walks the joined errors of one file in their order and parts the invocations
// an arrival may date from the other errors. A walk past its bound dates nothing.
func splitUnverifiable(err error) (datable, other []string) {
	if err == nil {
		return nil, nil
	}
	stack := []error{err}
	for walked := 0; walked < maxTimeoutErrorParts && len(stack) > 0; walked++ {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if joined, ok := next.(interface{ Unwrap() []error }); ok {
			for _, part := range slices.Backward(joined.Unwrap()) {
				stack = append(stack, part)
			}
			continue
		}
		if errors.Is(next, errUnverifiable) {
			datable = append(datable, next.Error())
		} else {
			other = append(other, next.Error())
		}
	}
	if len(stack) > 0 {
		return nil, []string{err.Error()}
	}
	return datable, other
}
