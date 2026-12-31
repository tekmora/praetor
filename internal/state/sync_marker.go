// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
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
	former           string // the binding of the former marker, for a sync alone (bindStateWrite)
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

// bindingInputs are what the markers of both kinds cover, read once: Git answers slowly in a large checkout.
type bindingInputs struct {
	root, tree             string // the folder of the ledger and the checkout, each in its canonical spelling
	ledgers, sidecars, git []string
}

// readBindingInputs canonicalizes both paths independently. A linked checkout can share a ledger,
// and Windows short and long spellings of either root must agree (#135).
func readBindingInputs(ctx context.Context, ledger string, snap *StateSnapshot) (in bindingInputs, err error) {
	if in.root, err = util.ResolveExistingPath(ctx, ledger); err != nil {
		return in, err
	}
	in.tree = in.root
	if snap.RepoPath != "" {
		if in.tree, err = util.ResolveExistingPath(ctx, snap.RepoPath); err != nil {
			return in, err
		}
	}
	if in.ledgers, err = bindWorkingDirLedgers(ctx, in.root); err != nil {
		return in, err
	}
	if in.sidecars, err = bindWorkingDirSidecars(ctx, in.root); err != nil {
		return in, err
	}
	if snap.GitState == "available" || snap.GitState == "unborn" {
		in.git, err = stateGitBinding(ctx, in.tree, snap.GitState)
	}
	return in, err
}

// v1 is the combined binding of the former marker, with its exact inputs and their order.
func (in bindingInputs) v1(snap *StateSnapshot) (string, error) {
	parts := []string{"praetor-state:v1", in.root, snap.GitState, snap.Branch, snap.HeadSHA}
	return digestStateParts(slices.Concat(parts, in.ledgers, in.sidecars, in.git))
}

// v2 is the binding of the present marker, with one digest for the ledger and one for the worktree.
func (in bindingInputs) v2(snap *StateSnapshot) (b syncBinding, err error) {
	b.at = stateDigest([]byte(in.tree))[:16]
	if b.ledger, err = digestStateParts(slices.Concat([]string{"praetor-state:v2", in.root}, in.ledgers, in.sidecars)); err != nil {
		return b, err
	}
	b.tree, err = digestStateParts(slices.Concat([]string{"praetor-state:v2", in.tree, snap.GitState, snap.Branch, snap.HeadSHA}, in.git))
	return b, err
}

// bindStateV2 is the binding a verification compares with the newest markers.
func bindStateV2(ctx context.Context, ledger string, snap *StateSnapshot) (syncBinding, error) {
	in, err := readBindingInputs(ctx, ledger, snap)
	if err != nil {
		return syncBinding{}, err
	}
	return in.v2(snap)
}

// bindStateWrite is bindStateV2 for a sync, which writes the former marker too.
func bindStateWrite(ctx context.Context, ledger string, snap *StateSnapshot) (syncBinding, error) {
	in, err := readBindingInputs(ctx, ledger, snap)
	if err != nil {
		return syncBinding{}, err
	}
	b, err := in.v2(snap)
	if err == nil {
		b.former, err = in.v1(snap)
	}
	return b, err
}

// companion is the former marker behind log, which ends with a present one. A praetorctl from before the present marker reads only a former
// one at the very end of the file: the hooks of a branch or a clone that build an older engine do. This engine never judges it.
func (b syncBinding) companion(log string) string {
	log = strings.TrimSuffix(log, "\n")
	return "<!-- praetor-state:v1 sha256:" + stateLogHash(b.former, []byte(log)) + " -->\n"
}

// companionSize is the length of companion, whose digest has a fixed width.
const companionSize = len("<!-- praetor-state:v1 sha256: -->\n") + 2*sha256.Size

// withoutCompanion is content without the former marker that stands directly behind a present one, and whether there was one.
func withoutCompanion(content []byte) ([]byte, bool) {
	match := syncMarker.FindIndex(content)
	if match == nil {
		return content, false
	}
	line := content[bytes.LastIndexByte(content[:match[0]], '\n')+1 : match[0]]
	if !worktreeMarker.Match(line) {
		return content, false
	}
	return content[:match[0]+1], true
}

// staleState says which part of the marker differs and how to renew it.
func staleState(part string) error {
	return fmt.Errorf("state synchronization stale; %s differs; run praetorctl state sync . after staging and ledger updates", part)
}

// verifyStateContent uses a single snapshot, including when compaction later
// compares those exact bytes before replacing the file.
func verifyStateContent(ctx context.Context, rootPath string, content []byte) error {
	content, _ = withoutCompanion(content)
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
