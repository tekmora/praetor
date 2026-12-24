// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// maxOutsideFileBytes bounds one file of settings or attributes that no snapshot holds.
const maxOutsideFileBytes = 64 << 10

// harmlessLine is a line that cannot change what a checkout holds: a blank one, a comment, or a plain pattern
// that only says how a diff shows a file, as the lines Git for Windows ships do.
var harmlessLine = regexp.MustCompile(`^\s*(#.*|[^\s#"\[]\S*(\s+[-!]?diff(=\S*)?)+\s*)?$`)

// movingVariables move what Git reads for a checkout to a place no bundle follows.
var movingVariables = [...]string{"GIT_ATTR_SOURCE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE"}

// outsideState names the first thing Git has here that no bundle holds and that can give a file or the
// history another content on an executor, or returns "".
func outsideState(ctx context.Context, entries []util.GitTreeEntry, prefix string) string {
	for _, name := range movingVariables {
		if _, set := os.LookupEnv(name); set {
			return name + " is not in the snapshot"
		}
	}
	if strayAttributes(entries, prefix) {
		return "an untracked .gitattributes is not in the snapshot"
	}
	for _, check := range [...]func(context.Context) string{outsideGoSettings, outsideSettings, outsideFilters, outsideAttributes, outsideHistory} {
		if why := check(ctx); why != "" {
			return why
		}
	}
	return ""
}

// strayAttributes reports a .gitattributes here, in a folder of the tree, that the tree does not hold. Git
// reads it, and the count of untracked files misses one that is also ignored.
func strayAttributes(entries []util.GitTreeEntry, prefix string) bool {
	held, folders := map[string]bool{}, []string{""}
	for _, entry := range entries {
		switch {
		case entry.Type == "tree":
			folders = append(folders, entry.Path+"/")
		case path.Base(entry.Path) == ".gitattributes":
			held[entry.Path] = true
		}
	}
	root := strings.Repeat("../", strings.Count(prefix, "/"))
	return slices.ContainsFunc(folders, func(folder string) bool {
		name := folder + ".gitattributes"
		_, err := os.Lstat(filepath.FromSlash(root + name))
		return !held[name] && !errors.Is(err, fs.ErrNotExist)
	})
}

// outsideSettings reads, as the user's Git does, the keys that move the source of attributes or leave the
// checkout without some of its objects.
func outsideSettings(ctx context.Context) string {
	keys, err := userGit(ctx, "config", "-z", "--name-only", "--get-regexp", `^(attr\.tree|extensions\.partialclone|remote\..*\.promisor)$`)
	switch {
	case err != nil:
		return "the Git settings cannot be read"
	case strings.Contains(keys, "attr.tree\x00"):
		return "attr.tree is not in the snapshot"
	case keys != "":
		return "a partial clone can lack objects"
	}
	return ""
}

// outsideFilters names a filter that a tracked file selects: the file here is what that program wrote, or is
// read through it, and an executor has the index alone.
func outsideFilters(ctx context.Context) string {
	if filtered(ctx) {
		return "a tracked file selects a Git filter, which an executor does not have"
	}
	return ""
}

// outsideAttributes names an attribute file that no snapshot holds and that has a line which can change what
// a checkout holds (working-tree-encoding, eol, ident): a file here then differs from the one an executor
// writes although both comparisons find nothing. Git names the user's file and the system's itself.
func outsideAttributes(ctx context.Context) string {
	info, infoErr := gitPath(ctx, "info/attributes")
	user, userErr := attributesFile(ctx, "GIT_ATTR_GLOBAL", userAttributesDefault)
	system, systemErr := attributesFile(ctx, "GIT_ATTR_SYSTEM", systemAttributesDefault)
	switch {
	case infoErr != nil || holdsLine(info):
		return "info/attributes is not in the snapshot"
	case userErr != nil || user != "" && user != os.DevNull && (!filepath.IsAbs(user) || holdsLine(user)):
		return "the user's attributes file is not in the snapshot"
	case systemErr != nil || system != "" && holdsLine(system):
		return "the system's attributes file is not in the snapshot"
	}
	return ""
}

// outsideHistory names Git state that gives HEAD another content or history than the bundle carries.
func outsideHistory(ctx context.Context) string {
	shallow, err := util.RunGitProbe(ctx, "", 8192, "rev-parse", "--is-shallow-repository")
	if err != nil || strings.TrimSpace(string(shallow.Stdout)) != "false" {
		return "a shallow clone lacks history"
	}
	replaced, err := util.RunGitProbe(ctx, "", 8192, "for-each-ref", "--count=1", "--format=%(objecttype)", "refs/replace/")
	if err != nil || len(replaced.Stdout) != 0 {
		return "replace refs are not in the snapshot"
	}
	grafts, err := gitPath(ctx, "info/grafts")
	if err != nil || holdsLine(grafts) {
		return "info/grafts is not in the snapshot"
	}
	return ""
}

// attributesFile names the attributes file Git reads under variable. Git before 2.42 has no such variable
// and ends with its usage status: then the default place of the file stands.
func attributesFile(ctx context.Context, variable string, older func(context.Context) (string, error)) (string, error) {
	out, err := userGit(ctx, "var", variable)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 129 {
		return older(ctx)
	}
	return strings.TrimSuffix(out, "\n"), err
}

// userAttributesDefault is core.attributesFile, else the file Git looks for without that setting.
func userAttributesDefault(ctx context.Context) (string, error) {
	out, err := userGit(ctx, "config", "--path", "--get", "core.attributesFile")
	if err != nil || out != "" {
		return strings.TrimSuffix(out, "\n"), err
	}
	return util.GitUserFileDefault("attributes"), nil
}

// systemAttributesDefault is the system's file of a Git that was installed under /usr.
func systemAttributesDefault(context.Context) (string, error) {
	return "/etc/gitattributes", nil
}

// userGit answers one question under the command environment of the caller, so Git reads the configuration
// a checkout of this user read. Git exits 1 when it has nothing to answer, which gives "".
func userGit(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, util.GitProbeTimeout)
	defer cancel()
	out, err := util.RunGitBytes(ctx, "", util.MaxCommandOutputBytes, args...)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "", nil
	}
	return string(out.Stdout), err
}

// holdsLine reports a file with a line that is not harmless. A file that is not there has none, and one that
// cannot be read counts as having one.
func holdsLine(file string) bool {
	data, err := util.ReadFileLimited(file, maxOutsideFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	lines := strings.Split(string(data), "\n")
	return err != nil || slices.ContainsFunc(lines, func(line string) bool { return !harmlessLine.MatchString(line) })
}
