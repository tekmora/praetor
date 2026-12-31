// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// AuditRetiredReuseLock fails on an unedited hosted REUSE gate of an earlier release that installs
// reuse from the lock at reuseRequirementsFile, and returns a warning about an unedited lock left
// behind without one. praetorctl adopt is the way out of both: it renders the gate on the pinned
// image, or removes it, and takes the lock out unless a file still names it (retireReuseLock). An
// edited gate or lock is the repository's and passes, and so does a lock that cannot be read
// (unreadReuseLock).
func AuditRetiredReuseLock(ctx context.Context, root string) (string, error) {
	gate, exists, err := contextopt.ObserveSnapshotIn(ctx, root, reuseWorkflowFile)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s not checked: %w", reuseWorkflowFile, err)
	}
	if exists && strings.Contains(string(gate), reuseRequirementsFile) {
		unedited, err := isReuseRendering(gate)
		if err != nil {
			return "", fmt.Errorf("[FAIL] %s not checked: %w", reuseWorkflowFile, err)
		}
		if unedited {
			return "", fmt.Errorf("[FAIL] %s is an earlier Praetor REUSE gate that installs reuse from %s, which no "+
				"release writes any more; run praetorctl adopt to move it to the pinned image", reuseWorkflowFile,
				reuseRequirementsFile)
		}
	}
	lock, exists, err := contextopt.ObserveSnapshotIn(ctx, root, reuseRequirementsFile)
	if err != nil {
		return unreadReuseLock(ctx, err)
	}
	if !exists || !isPriorRendering(lock, retiredReuseLockDigests) {
		return "", nil
	}
	return reuseRequirementsFile + " is the lock of an earlier REUSE gate, which no Praetor gate reads now: " +
		"praetorctl adopt removes it, or names what still reads it", nil
}

// unreadReuseLock is the audit answer for a lock that cannot be read safely, err, such as a symbolic link: no release wrote one,
// and adoption keeps it and says why (retireReuseLock), so audit passes it with the same reason. An ended context is an error.
func unreadReuseLock(ctx context.Context, err error) (string, error) {
	reason, err := uninspectableReason(ctx, err)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s not checked: %w", reuseRequirementsFile, err)
	}
	return reuseRequirementsFile + " is kept: " + reason + "; no Praetor gate reads it", nil
}

// AuditPluranoLicenceCaller requires an existing plurano REUSE workflow to be a
// single reusable workflow job pinned to a full commit SHA.
func AuditPluranoLicenceCaller(ctx context.Context, root, owner string) error {
	if !isPluranoOwner(owner) {
		return nil
	}
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, root, reuseWorkflowFile)
	if err != nil {
		return fmt.Errorf("[FAIL] %s licence caller not checked: %w", reuseWorkflowFile, err)
	}
	if !exists {
		return nil
	}
	if !pluranoLicenceCaller(data) {
		return fmt.Errorf("[FAIL] %s must call uses: %s@<40-hex commit SHA> (praetorctl adopt renders uses: %s@%s); run praetorctl adopt to repair it",
			reuseWorkflowFile, forge.PluranoHoristesLicenceAction,
			forge.PluranoHoristesLicenceAction, forge.PluranoHoristesLicenceWorkflowSHA)
	}
	return nil
}

// pluranoLicenceCaller accepts only one job that calls the shared workflow at a
// full SHA. A copied gate's step-level uses cannot satisfy this check.
func pluranoLicenceCaller(data []byte) bool {
	if strings.Count(string(data), "\n") >= managedasset.MaxWorkflowLines {
		return false
	}
	var workflow struct {
		Jobs map[string]struct {
			Uses  string `yaml:"uses"`
			Steps []any  `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil || len(workflow.Jobs) != 1 {
		return false
	}
	for _, job := range workflow.Jobs {
		pin, ok := util.ParseSHAPin(job.Uses)
		return ok && pin.Action == forge.PluranoHoristesLicenceAction &&
			forge.IsFullCommitSHA(pin.SHA) && len(job.Steps) == 0
	}
	return false
}
