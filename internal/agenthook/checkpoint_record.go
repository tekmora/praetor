// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/topology"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The session records that .config/lefthook/scripts/common_session.py writes below the Git common
// directory, and its bounds on them.
const (
	checkpointSessionsDir = "praetor-checkpoint/sessions"
	checkpointProbePrefix = "probe-"
	// checkpointPendingPrefix names the file of an observation that has not ended.
	checkpointPendingPrefix = "pending-"
	checkpointRecordLimit   = 512 * 1024
	checkpointMarkLimit     = 1024
	// checkpointMarkerReader is the line of an evaluator that reads the marker files itself.
	checkpointMarkerReader = "return common.session_worktrees(record_file)"
)

// checkpointSessionScope keeps the hash for an evaluator that sees all the session owns. One that
// reads the list alone gets none while that list may fall short, and judges by recent activity.
// Nothing is written: a recorder of such a checkout rewrites the list without a marker, so what it
// adds beside a replace would be lost.
func checkpointSessionScope(ctx context.Context, root string, evaluator []byte, hash string) string {
	if bytes.Contains(evaluator, []byte(checkpointMarkerReader)) {
		return hash
	}
	common, err := topology.GitCommonDir(ctx, root)
	if err != nil {
		return ""
	}
	if !checkpointListCovers(ctx, filepath.Join(common, filepath.FromSlash(checkpointSessionsDir)), hash) {
		return ""
	}
	return hash
}

// checkpointListCovers reports whether the list of one session names the worktree of every marker
// file, with nothing else beside them but probe files. A pending- file is a recorder that did not
// end, so it and everything unreadable fail.
func checkpointListCovers(ctx context.Context, sessions, hash string) bool {
	marks := filepath.Join(sessions, hash+".d")
	names, err := checkpointMarkNames(marks)
	if err != nil {
		return false
	}
	if len(names) == 0 {
		return true
	}
	var listed []string
	if readCheckpointRecord(sessions, hash+".json", &listed) != nil {
		return false
	}
	for _, name := range names {
		var path *string // stays nil for a marker that names no worktree
		if ctx.Err() != nil || !strings.HasSuffix(name, ".json") || readCheckpointRecord(marks, name, &path) != nil {
			return false
		}
		if path == nil || !slices.Contains(listed, *path) {
			return false
		}
	}
	return true
}

// checkpointMarkNames returns the files of one marker folder without its probe files. A folder
// that is not there holds none.
func checkpointMarkNames(marks string) (names []string, err error) {
	if _, statErr := os.Lstat(marks); errors.Is(statErr, os.ErrNotExist) {
		return nil, nil
	}
	// #nosec G304 -- marks is a session folder below this repository's Git common directory.
	folder, err := os.Open(marks)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, folder.Close()) }()
	entries, err := folder.ReadDir(checkpointMarkLimit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > checkpointMarkLimit {
		return nil, errors.New("more marker files than a session record holds")
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), checkpointProbePrefix) {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}

// readCheckpointRecord decodes one bounded JSON file of a session.
func readCheckpointRecord(dir, name string, into any) error {
	data, err := util.ReadConfinedLimited(dir, name, checkpointRecordLimit)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}
