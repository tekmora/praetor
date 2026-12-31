// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
)

// checkProgram refuses a step of the workstation that names no program, before it takes a place in the queue. `praetorctl admit status` waited
// there, once for an hour, and could only fail in the end. A step that an executor runs is not judged: that has programs of its own.
func (o admitOptions) checkProgram() error {
	for _, word := range []string{o.argv[0], admission.UnscopedStep(o.argv)[0]} {
		if _, err := exec.LookPath(word); err != nil {
			return admitStatus(2, fmt.Errorf("admit: %s names no program here, so nothing was queued; praetorctl admit --list reads the queue, "+
				"and --remote sends a program that only an executor has", logWord(word)))
		}
	}
	return nil
}

// localSlots returns the builder limit of a step that has a program to run here.
func (o admitOptions) localSlots() (int, error) {
	limit, err := parseLocalBuilderLimit(o.builderLimit)
	if err != nil {
		return 0, err
	}
	return limit, o.checkProgram()
}

// listAdmitQueue is `praetorctl admit --list`.
func listAdmitQueue(ctx context.Context, out io.Writer) error {
	queue, err := admission.ReadLocalQueue(ctx)
	if err != nil {
		return fmt.Errorf("admit: read the queue: %w", err)
	}
	_, err = io.WriteString(out, queueText(queue))
	return err
}

// queueText lists the running builders and the steps that wait for one, in the order in which a free slot asks them.
func queueText(queue admission.LocalQueue) string {
	lines := []string{fmt.Sprintf("%d local builder(s) running, %d step(s) waiting", queue.Builders, len(queue.Waiting))}
	for i, step := range queue.Waiting {
		line := fmt.Sprintf("%d. step of pid %d", i+1, step.PID)
		if step.Lands {
			line = fmt.Sprintf("%d. push or landing of pid %d", i+1, step.PID)
		}
		line += ", waits " + step.Waited.Round(time.Second).String()
		if step.Limit > 0 {
			line += fmt.Sprintf(", builder limit %d", step.Limit)
		}
		if step.Parked {
			line += ", held by its own host check"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n") + "\n"
}
