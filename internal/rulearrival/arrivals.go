// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package rulearrival holds the register of rules that need a judgment and can refuse an adopter
// at an engine pin update (arrivals.yaml), and answers whether one of them is newer than the
// engine a repository pinned before. praetorctl adopt writes a dated exceptions entry for such a
// rule, so the adopter's own day of the update starts the window
// (docs/adr/0023-dated-arrival-of-new-rules.md).
package rulearrival

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

const (
	// Path is the register's path in the engine repository, read at a previous pin.
	Path = "internal/rulearrival/arrivals.yaml"
	// SourceFile is the Go file carrying the go:embed directive over the register.
	SourceFile = "internal/rulearrival/arrivals.go"
	// EmbedDirective is the exact go:embed line SourceFile declares (bootstrap capture).
	EmbedDirective = "//go:embed arrivals.yaml"
)

const (
	// maxRows bounds the register.
	maxRows = 256
	// maxChangeBytes bounds one row's wanted change, so the entry's reason stays within its bound.
	maxChangeBytes = 512
	// maxRegisterBytes bounds the register read at a previous pin.
	maxRegisterBytes = 1 << 18
	// maxAnswerBytes bounds git's one-line answers.
	maxAnswerBytes = 4096
)

//go:embed arrivals.yaml
var embedded []byte

// Row is one rule of the register.
type Row struct {
	ID       string `yaml:"id"`
	Rule     string `yaml:"rule"`
	Commit   string `yaml:"commit,omitempty"`
	Release  string `yaml:"release,omitempty"`
	Category string `yaml:"category"`
	Change   string `yaml:"change"`
}

// register is the closed schema of arrivals.yaml: an unknown field is refused.
type register struct {
	Arrivals []Row `yaml:"arrivals"`
}

var (
	rowID      = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+){0,15}$`)
	rowRule    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	rowCommit  = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	rowRelease = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+[-+._0-9A-Za-z]{0,64}$`)
)

// windowCategories are the MEL categories that bound a window by themselves. Category A states
// its own expiry, which an arrival cannot.
var windowCategories = []string{"B", "C", "D"}

// ErrUnknownRow says the engine's register holds no row of that id.
var ErrUnknownRow = errors.New("no row of the arrival register")

// Parse reads a register and refuses, naming it, an unknown field, a repeated or malformed id,
// a category that bounds no window, a commit that is no commit id and a missing text.
func Parse(data []byte) ([]Row, error) {
	var parsed register
	if err := util.DecodeYAMLStrict(data, &parsed); err != nil {
		return nil, fmt.Errorf("arrival register: %w", err)
	}
	if len(parsed.Arrivals) > maxRows {
		return nil, fmt.Errorf("arrival register: %d rows; maximum is %d", len(parsed.Arrivals), maxRows)
	}
	seen := make(map[string]bool, len(parsed.Arrivals))
	for i := 0; i < len(parsed.Arrivals) && i < maxRows; i++ {
		row := parsed.Arrivals[i]
		if problem := row.problem(); problem != "" {
			return nil, fmt.Errorf("arrival register: row %d (id %q): %s", i, row.ID, problem)
		}
		if seen[row.ID] {
			return nil, fmt.Errorf("arrival register: row %d repeats id %q", i, row.ID)
		}
		seen[row.ID] = true
	}
	return parsed.Arrivals, nil
}

// problem names why one row is refused, or returns "".
func (r Row) problem() string {
	switch {
	case !rowID.MatchString(r.ID):
		return "id must be lower-case words joined by hyphens"
	case !rowRule.MatchString(r.Rule):
		return fmt.Sprintf("rule %q is no exceptions rule name", r.Rule)
	case r.Commit != "" && !rowCommit.MatchString(r.Commit):
		return fmt.Sprintf("commit %q is no commit id of 7 to 40 lower-case hexadecimal characters", r.Commit)
	case r.Release != "" && !rowRelease.MatchString(r.Release):
		return fmt.Sprintf("release %q is no release tag", r.Release)
	case !slices.Contains(windowCategories, r.Category):
		return fmt.Sprintf("category %q is unknown; a window takes %s", r.Category, strings.Join(windowCategories, ", "))
	case !oneLine(r.Change, maxChangeBytes):
		return fmt.Sprintf("change must be one line of 1 to %d bytes", maxChangeBytes)
	}
	return ""
}

// oneLine reports whether text is one line of 1 to limit bytes.
func oneLine(text string, limit int) bool {
	return strings.TrimSpace(text) != "" && len(text) <= limit && !strings.ContainsFunc(text, unicode.IsControl)
}

// Rows returns the register this engine carries.
func Rows() ([]Row, error) {
	return Parse(embedded)
}

// Find returns the row id of this engine's register, or ErrUnknownRow.
func Find(id string) (Row, error) {
	rows, err := Rows()
	if err != nil {
		return Row{}, err
	}
	for i := 0; i < len(rows) && i < maxRows; i++ {
		if rows[i].ID == id {
			return rows[i], nil
		}
	}
	return Row{}, fmt.Errorf("%w: %q", ErrUnknownRow, id)
}

// Days is the length of the row's window.
func (r Row) Days() int {
	days, _ := rules.CategoryDays(r.Category)
	return days
}

// NewSince reports whether the row's rule is newer than previous, a commit id or tag of the engine
// checkout at source. A row with a commit is new when previous does not contain that commit; a row
// without one, when the register at previous holds no row of its id. A previous pin or row commit
// the checkout does not hold is an error naming it: the question is not answered.
func (r Row) NewSince(ctx context.Context, source, previous string) (bool, error) {
	pin, err := engineCommit(ctx, source, previous, "the previous engine pin")
	if err != nil {
		return false, err
	}
	if r.Commit == "" {
		return r.absentAt(ctx, source, pin)
	}
	return r.notContainedIn(ctx, source, pin)
}

// engineCommit resolves name, described by what, in the engine checkout at source.
func engineCommit(ctx context.Context, source, name, what string) (string, error) {
	commit, err := util.ResolveGitCommit(ctx, source, name)
	if err != nil {
		return "", fmt.Errorf("resolve %s %s in engine source %s: %w", what, name, source, err)
	}
	if commit == "" {
		return "", fmt.Errorf("engine source %s does not hold %s %s; fetch the engine's full history and rerun", source, what, name)
	}
	return commit, nil
}

// notContainedIn reports whether pin does not contain the row's commit. A shallow checkout cuts
// history, so its "not contained" answers nothing and is an error.
func (r Row) notContainedIn(ctx context.Context, source, pin string) (bool, error) {
	commit, err := engineCommit(ctx, source, r.Commit, "the commit of register row "+r.ID)
	if err != nil {
		return false, err
	}
	_, status, err := util.RunGitProbeStatus(ctx, source, maxAnswerBytes, "merge-base", "--is-ancestor", commit, pin)
	if err != nil {
		return false, fmt.Errorf("compare engine pin %s with commit %s of register row %s: %w", pin, commit, r.ID, err)
	}
	if status == 0 {
		return false, nil
	}
	shallow, err := ShallowCheckout(ctx, source)
	if err != nil {
		return false, err
	}
	if shallow {
		return false, fmt.Errorf("engine source %s is shallow, so it cannot show whether engine pin %s holds register row %s; "+
			"fetch the engine's full history and rerun", source, pin, r.ID)
	}
	return true, nil
}

// ShallowCheckout reports whether the checkout at dir has cut history; a directory outside any
// repository has none to cut. Any answer but "false" counts as cut.
func ShallowCheckout(ctx context.Context, dir string) (bool, error) {
	answer, err := util.RunGitProbe(ctx, dir, maxAnswerBytes, "rev-parse", "--is-shallow-repository")
	if util.GitAnsweredNotARepository(answer, err) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check the history of %s: %w", dir, err)
	}
	return strings.TrimSpace(string(answer.Stdout)) != "false", nil
}

// absentAt reports whether the register at pin holds no row of this id; a pin from before the
// register holds none.
func (r Row) absentAt(ctx context.Context, source, pin string) (bool, error) {
	listed, err := util.RunGitProbe(ctx, source, maxAnswerBytes, "ls-tree", "--full-tree", "--name-only", pin, "--", Path)
	if err != nil {
		return false, fmt.Errorf("list %s at engine pin %s: %w", Path, pin, err)
	}
	if strings.TrimSpace(string(listed.Stdout)) == "" {
		return true, nil
	}
	blob, err := util.RunGitProbe(ctx, source, maxRegisterBytes, "cat-file", "blob", pin+":"+Path)
	if err != nil {
		return false, fmt.Errorf("read %s at engine pin %s: %w", Path, pin, err)
	}
	// An earlier register may carry other fields than this engine's schema: only its ids count.
	var earlier struct {
		Arrivals []struct {
			ID string `yaml:"id"`
		} `yaml:"arrivals"`
	}
	if err := util.DecodeYAMLDocument(blob.Stdout, &earlier, util.YAMLDocumentOptions{}); err != nil {
		return false, fmt.Errorf("parse %s at engine pin %s: %w", Path, pin, err)
	}
	for i := 0; i < len(earlier.Arrivals) && i < maxRows; i++ {
		if earlier.Arrivals[i].ID == r.ID {
			return false, nil
		}
	}
	return true, nil
}
