// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// workflowGate is one gate of praetorctl audit over the workflow files of a repository, which adoption reads and mostly does not write.
type workflowGate struct {
	name  string
	judge func(context.Context) (string, error)
}

// WorkflowGateNames are the gates of praetorctl audit an adoption judges at its end (workflowGates), in their order.
// TestRunAuditGates_EveryGateHasAnAnswerForAdoption holds them against the gates the audit runs.
func WorkflowGateNames() []string {
	var names []string
	for _, gate := range (&adoptSession{}).workflowGates(nil, time.Time{}) {
		names = append(names, gate.name)
	}
	return names
}

// workflowGates are the gates that can refuse a repository for a workflow of its own, in the order of the audit and with its functions.
func (s *adoptSession) workflowGates(exceptions []config.Exception, today time.Time) []workflowGate {
	root := s.repoPath
	return []workflowGate{
		{"Workflow triggers", func(ctx context.Context) (string, error) {
			return forge.AuditWorkflowTriggers(ctx, forge.WorkflowTriggerOptions{Root: root, Exceptions: exceptions, Today: today,
				CalleesNotRead: "adoption reads no forge"})
		}},
		{"Test timeouts", func(ctx context.Context) (string, error) {
			return forge.AuditTestTimeouts(ctx, forge.TestTimeoutOptions{Root: root, Exceptions: exceptions, Today: today})
		}},
		{buildWarningsGate, func(ctx context.Context) (string, error) {
			return AuditBuildWarnings(ctx, BuildWarningsOptions{Root: root, Exceptions: exceptions, Today: today})
		}},
		{releaseTokenGate, func(ctx context.Context) (string, error) {
			return AuditReleaseToken(ctx, ReleaseTokenOptions{Root: root, Exceptions: exceptions, Today: today})
		}},
		{declaredLintersGate, func(ctx context.Context) (string, error) {
			return AuditDeclaredLinters(ctx, DeclaredLintersOptions{RootDir: root, Policy: s.policy, Exceptions: exceptions, Today: today})
		}},
	}
}

// reportWorkflowRefusals warns with the text of each refusal that praetorctl audit would give for a workflow, so that one run names them
// all (#2253). A refusal fails no adoption. A dry run cannot judge files it did not write and names the gates that wait.
func (s *adoptSession) reportWorkflowRefusals(ctx context.Context) {
	if s.opts.DryRun {
		s.report.addWarning("not judged in a dry run, since the files are only planned: %s; an adoption names what praetorctl audit refuses there",
			strings.Join(WorkflowGateNames(), ", "))
		return
	}
	data, err := contextopt.ReadSnapshot(ctx, filepath.Join(s.repoPath, manifestFile))
	if err != nil {
		s.report.addWarning("the workflows were not judged as praetorctl audit judges them: %v", err)
		return
	}
	manifest, err := config.DecodeManifest(data)
	if err != nil {
		s.report.addWarning("the workflows were not judged as praetorctl audit judges them: %v", err)
		return
	}
	ctx = forge.WithOfflineWorkflowAudit(ctx, "praetorctl adopt") // a process-wide reader of called workflows stays unused
	for _, gate := range s.workflowGates(manifest.Exceptions, time.Now()) {
		if line, err := gate.judge(ctx); err != nil {
			s.report.addWarning("%s", strings.TrimPrefix(line+"\n"+err.Error(), "\n"))
		}
	}
}
