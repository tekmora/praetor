// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"context"
	"time"
)

// TargetFileReaderFunc is the signature for reading a file at a target ref.
type TargetFileReaderFunc = func(ctx context.Context, repoDir, headRef, rel string) ([]byte, bool, error)

// ReadTargetFileDefault exposes the default targetFileReader for test wrappers.
var ReadTargetFileDefault = readTargetFile

// ParseRemoteDefaultBranchForTest exposes parseRemoteDefaultBranch for boundary testing.
var ParseRemoteDefaultBranchForTest = parseRemoteDefaultBranch

// SetTargetFileReaderForTest replaces targetFileReader and returns a restore function.
func SetTargetFileReaderForTest(fn TargetFileReaderFunc) func() {
	orig := targetFileReader
	targetFileReader = fn
	return func() {
		targetFileReader = orig
	}
}

// SetGitReadTimeoutForTest replaces the limit of one git read and returns a restore function.
func SetGitReadTimeoutForTest(limit time.Duration) (restore func()) {
	before := gitReadTimeout
	gitReadTimeout = limit
	return func() { gitReadTimeout = before }
}

// SetIdentityLimitForTest replaces the bounds of one comparison by function and returns a restore function.
func SetIdentityLimitForTest(files, fileBytes, totalBytes int) (restore func()) {
	before := identityLimit
	identityLimit.files, identityLimit.fileBytes, identityLimit.totalBytes = files, fileBytes, totalBytes
	return func() { identityLimit = before }
}
