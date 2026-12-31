// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package needs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/semver"
	"github.com/cordanaLLM/praetor/internal/util"
)

// FrameworkRevision is the state of the framework checkout an index was observed from. It names the source and says nothing about its
// compatibility, which FrameworkIndex.Version leaves unverified.
type FrameworkRevision struct {
	// Commit is the full name of the commit that is checked out.
	Commit string `json:"commit"`
	// Tag is the version tag of the root module on that commit, the highest of several; empty when there is none, and when TagUnread says
	// that the tags could not be listed or compared.
	Tag       string `json:"tag,omitempty"`
	TagUnread bool   `json:"tag_unread,omitempty"`
	// Tree is "clean", "changed" when a tracked file differs from Commit or a file that Git does not ignore is new, or "not compared".
	Tree string `json:"tree"`
}

// The values of FrameworkRevision.Tree.
const (
	frameworkTreeClean      = "clean"
	frameworkTreeChanged    = "changed"
	frameworkTreeUncompared = "not compared"
)

const (
	frameworkTreeTimeout = 20 * time.Second
	maxFrameworkTagBytes = 1 << 16
)

// observeFrameworkRevision sets the revision of index's checkout, and what of it git could not read. A checkout in no
// repository, in one without a commit, or in a folder the commit does not hold has neither. The inventory does not depend on it, so a failed
// read never fails the inspection.
func observeFrameworkRevision(ctx context.Context, index *FrameworkIndex) {
	revision, unread := readFrameworkRevision(ctx, index.RootPath)
	index.Revision, index.RevisionUnread = revision, strings.Join(unread, ", and ")
}

// What git could not tell about a checkout. The words of git stay out: they span lines and name folders of the host, and the report is passed on.
const (
	unreadCommit = "git could not read the commit"
	unreadTags   = "git could not list the tags"
	unreadLong   = "a version tag has a number that is too large to compare"
	unreadTree   = "git could not compare the working tree"
	movedHead    = "another commit was checked out during the comparison"
	unrunFilter  = "the checkout has a clean or process filter, which is not run"
	unreadParts  = "the checkout has submodules, which are not compared"
)

// readFrameworkRevision reads the revision of the checkout at root, or nil where there is no commit to name, and lists what git could not tell.
// Tags that cannot be listed and a working tree that cannot be compared leave the rest of the revision.
func readFrameworkRevision(ctx context.Context, root string) (revision *FrameworkRevision, unread []string) {
	topLevel, commit, err := frameworkCommit(ctx, root)
	switch {
	case err != nil:
		return nil, []string{unreadCommit}
	case commit == "":
		return nil, nil
	}
	revision = &FrameworkRevision{Commit: commit}
	if util.SameDirectory(root, topLevel) {
		if revision.Tag, err = rootModuleTagAt(ctx, root, commit); err != nil {
			reason := unreadTags
			if errors.Is(err, errLongVersion) {
				reason = unreadLong
			}
			revision.TagUnread, unread = true, append(unread, reason)
		}
	}
	tree, reason := frameworkTree(ctx, root, commit)
	if reason != "" {
		unread = append(unread, reason)
	}
	revision.Tree = tree
	return revision, unread
}

// frameworkTree says whether the checkout at root is commit, or why it cannot tell. Git compares with the commit that is checked out at that
// moment, so the answer holds only when that is still commit afterwards.
func frameworkTree(ctx context.Context, root, commit string) (tree, unread string) {
	changes, err := frameworkChanges(ctx, root)
	switch {
	case errors.Is(err, errSubmodules):
		return frameworkTreeUncompared, unreadParts
	case errors.Is(err, util.ErrGitStatusFilters):
		return frameworkTreeUncompared, unrunFilter
	case err != nil:
		return frameworkTreeUncompared, unreadTree
	}
	now, err := util.ResolveGitCommit(ctx, root, "HEAD")
	switch {
	case err != nil:
		return frameworkTreeUncompared, unreadCommit
	case now != commit:
		return frameworkTreeUncompared, movedHead
	case len(changes) > 0:
		return frameworkTreeChanged, ""
	}
	return frameworkTreeClean, ""
}

// errSubmodules says that a checkout has submodules. git status would run the filters their own configuration names.
var errSubmodules = errors.New("the checkout has submodules")

// frameworkChanges lists what differs from the commit in a checkout without submodules.
func frameworkChanges(ctx context.Context, root string) ([]string, error) {
	entries, err := util.RunGitProbeWithin(ctx, root, util.MaxCommandOutputBytes, frameworkTreeTimeout, "ls-files", "--stage", "-z", "--", ":/")
	if err != nil {
		return nil, fmt.Errorf("list the index: %w", err)
	}
	if strings.Contains("\x00"+string(entries.Stdout), "\x00160000 ") {
		return nil, errSubmodules
	}
	return util.GitWorkingTreeChanges(ctx, root, frameworkTreeTimeout)
}

// frameworkCommit returns the commit that holds the folder root and the top folder of its repository, or "" where no commit does.
func frameworkCommit(ctx context.Context, root string) (topLevel, commit string, err error) {
	topLevel, found, err := util.GitRepositoryRoot(ctx, root)
	if err != nil || !found {
		return "", "", err
	}
	committed, err := util.GitHeadCommitted(ctx, root)
	if err != nil || !committed {
		return "", "", err
	}
	// A copy without git data can lie in a folder another repository ignores: the commit around it is none of the copy.
	_, absent, err := util.RunGitProbeStatus(ctx, root, 128, "rev-parse", "--verify", "--quiet", "HEAD:./")
	if err != nil || absent != 0 {
		return "", "", err
	}
	commit, err = util.ResolveGitCommit(ctx, root, "HEAD")
	return topLevel, commit, err
}

// errLongVersion says that a version tag has a number no int holds. Which tag is the highest is unknown then.
var errLongVersion = errors.New("a version tag has a number that is too large")

// rootModuleTagAt returns the highest version tag of the root module on commit, or "". Of several tags for one version the first name with a
// v counts, since Go reads that form alone, and else the first name.
func rootModuleTagAt(ctx context.Context, root, commit string) (string, error) {
	tags, err := util.RunGitProbe(ctx, root, maxFrameworkTagBytes, "for-each-ref", "--points-at="+commit, "--format=%(refname:strip=2)", "refs/tags")
	if err != nil {
		return "", fmt.Errorf("list the tags on %s: %w", commit, err)
	}
	var highest string
	var best semver.Version
	for tag := range strings.Lines(string(tags.Stdout)) {
		tag = strings.TrimRight(tag, "\r\n")
		// The tag of a nested module has its folder in front, as core/v0.14.2, and is no version here. Git takes a name that begins with a
		// no-break space, which Parse would trim.
		if strings.TrimSpace(tag) != tag || !semver.Valid(tag) {
			continue
		}
		version, ok := semver.Parse(tag)
		if !ok {
			return "", fmt.Errorf("tag %s: %w", tag, errLongVersion)
		}
		if order := semver.Compare(version, best); highest == "" || order > 0 || order == 0 && winsTie(tag, highest) {
			highest, best = tag, version
		}
	}
	return highest, nil
}

// winsTie reports whether tag goes before other, a tag of the same version, because it alone has a v.
func winsTie(tag, other string) bool {
	return strings.HasPrefix(tag, "v") && !strings.HasPrefix(other, "v")
}

// formatFrameworkRevision renders the line that names the source of an index observed from a checkout, or nothing for any other index.
func formatFrameworkRevision(index *FrameworkIndex) string {
	switch {
	case index.Basis != FrameworkSourceObserved:
		return ""
	case index.Revision == nil && index.RevisionUnread != "":
		return fmt.Sprintf("Framework source: revision not read (%s)\n", index.RevisionUnread)
	case index.Revision == nil:
		return "Framework source: no commit, the checkout is in no git repository, in an empty one or in none of its commits\n"
	}
	tag, tree, reason := "no version tag of the root module", index.Revision.Tree+" tree", ""
	switch {
	case index.Revision.TagUnread:
		tag = "version tag not read"
	case index.Revision.Tag != "":
		tag = "tag " + index.Revision.Tag
	}
	if index.Revision.Tree == frameworkTreeUncompared {
		tree = "tree not compared"
	}
	if index.RevisionUnread != "" {
		reason = " (" + index.RevisionUnread + ")"
	}
	return fmt.Sprintf("Framework source: commit %s, %s, %s%s\n", index.Revision.Commit, tag, tree, reason)
}
