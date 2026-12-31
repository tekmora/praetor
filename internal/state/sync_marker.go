// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package state

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// Only whole marker lines participate. The snapshot byte limit bounds the number
// of matches well below maxScannedLines even in a file made entirely of markers.
// The last marker of a file alone has log and ledger (supersedeMarkers).
var worktreeMarker = regexp.MustCompile(`(?m)^<!-- praetor-state:v2 (?:log:([a-f0-9]{64}) ledger:([a-f0-9]{64}) )?` +
	`tree:([a-f0-9]{64}) at:([a-f0-9]{16}) -->$`)

// Capture groups in worktreeMarker. Group zero holds the complete line.
const (
	markerLog = iota + 1
	markerLedger
	markerTree
	markerAt
)

type syncBinding struct {
	ledger, tree, at string
}

// marker renders the line behind log and returns it with its log digest, which
// covers the bytes in front of the line and the other fields of the line itself.
func (b syncBinding) marker(log string) (line, digest string) {
	fields := fmt.Sprintf("ledger:%s tree:%s at:%s", b.ledger, b.tree, b.at)
	digest = stateDigest([]byte(log + fields))
	return fmt.Sprintf("<!-- praetor-state:v2 log:%s %s -->\n", digest, fields), digest
}

// supersedeMarkers takes log and ledger from every marker of a file that gets a
// new entry. A file cut behind an earlier entry then ends with a marker that
// cannot stand last. The tree digest stays for the worktree that wrote it.
func supersedeMarkers(log string) string {
	return worktreeMarker.ReplaceAllString(log, "<!-- praetor-state:v2 tree:$3 at:$4 -->")
}

// stateDigest is the SHA-256 of data in hexadecimal digits.
func stateDigest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// digestStateParts is the digest of parts as a JSON array, so that no two lists of parts share one.
func digestStateParts(parts []string) (string, error) {
	data, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	return stateDigest(data), nil
}

// Canonicalize both paths independently. A linked checkout can share a ledger,
// and Windows short and long spellings of either root must agree (#135).
func bindStateV2(ctx context.Context, ledger string, snap *StateSnapshot) (syncBinding, error) {
	var b syncBinding
	root, err := util.ResolveExistingPath(ctx, ledger)
	if err != nil {
		return b, err
	}
	ledgers, err := bindWorkingDirLedgers(ctx, root)
	if err != nil {
		return b, err
	}
	sidecars, err := bindWorkingDirSidecars(ctx, root)
	if err != nil {
		return b, err
	}
	parts := append([]string{"praetor-state:v2", root}, ledgers...)
	b.ledger, err = digestStateParts(append(parts, sidecars...))
	if err != nil {
		return b, err
	}
	tree, err := util.ResolveExistingPath(ctx, snap.RepoPath)
	if err != nil {
		return b, err
	}
	b.at = stateDigest([]byte(tree))[:16]
	parts = []string{"praetor-state:v2", tree, snap.GitState, snap.Branch, snap.HeadSHA}
	if snap.GitState == "available" || snap.GitState == "unborn" {
		git, err := stateGitBinding(ctx, tree, snap.GitState)
		if err != nil {
			return b, err
		}
		parts = append(parts, git...)
	}
	b.tree, err = digestStateParts(parts)
	return b, err
}

// staleState says which part of the marker differs and how to renew it.
func staleState(part string) error {
	return fmt.Errorf("state synchronization stale; %s differs; run praetorctl state sync . after staging and ledger updates", part)
}

// verifyStateContent uses a single snapshot, including when compaction later
// compares those exact bytes before replacing the file.
func verifyStateContent(ctx context.Context, rootPath string, content []byte) error {
	if legacy := syncMarker.FindSubmatchIndex(content); legacy != nil {
		return verifyLegacyState(ctx, rootPath, content, legacy)
	}
	log := string(content)
	markers := worktreeMarker.FindAllStringSubmatch(log, maxScannedLines)
	if len(markers) == 0 {
		if strings.Contains(log, "\n<!-- praetor-state:") {
			return staleState("log")
		}
		return missingWorktreeSync()
	}
	last := markers[len(markers)-1]
	prefix, ok := strings.CutSuffix(log, last[0]+"\n")
	written := syncBinding{ledger: last[markerLedger], tree: last[markerTree], at: last[markerAt]}
	if _, digest := written.marker(prefix); !ok || digest != last[markerLog] {
		return staleState("log")
	}
	snap, err := InspectState(ctx, rootPath)
	if err != nil {
		return err
	}
	current, err := bindStateV2(ctx, ledgerRoot(ctx, rootPath), snap)
	if err != nil {
		return err
	}
	if current.ledger != last[markerLedger] {
		return staleState("ledger")
	}
	return current.verifyTree(markers)
}

// verifyTree compares b with the newest marker of the same worktree.
func (b syncBinding) verifyTree(markers [][]string) error {
	for i := len(markers) - 1; i >= 0; i-- {
		if markers[i][markerAt] != b.at {
			continue
		}
		if markers[i][markerTree] != b.tree {
			return staleState("tree")
		}
		return nil
	}
	return missingWorktreeSync()
}

// missingWorktreeSync says that no marker of the file is of this worktree.
func missingWorktreeSync() error {
	return fmt.Errorf("state synchronization missing for this worktree; run `praetorctl state sync .`")
}
