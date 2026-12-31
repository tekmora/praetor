package forge

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Invariant bounds adhering to HISS-02.
const (
	MaxIssuesLimit       = 1000
	MaxLinesLimit        = 2000
	MaxDependenciesLimit = 100
)

// IssueSpec represents a declarative specification for an issue across forges.
type IssueSpec struct {
	ID        int      `json:"id,omitempty" yaml:"id,omitempty"`
	Title     string   `json:"title" yaml:"title"`
	Body      string   `json:"body" yaml:"body"`
	State     string   `json:"state" yaml:"state"` // "open", "closed"
	Labels    []string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Assignees []string `json:"assignees,omitempty" yaml:"assignees,omitempty"`
	Milestone string   `json:"milestone,omitempty" yaml:"milestone,omitempty"`
	DependsOn []string `json:"depends_on,omitempty" yaml:"depends_on,omitempty"`
	// SubIssues is the forge's sub-issue progress of a listed issue (GitHub's
	// sub_issues_summary). It is read, never declared, so it has no YAML form.
	SubIssues *SubIssueSummary `json:"sub_issues_summary,omitempty" yaml:"-"`
	// Identity names the planned issue whatever its title says. An IssueBatch writes it into the body as a marker line and finds the
	// issue by it again. Empty, the title is the identity.
	Identity string `json:"-" yaml:"-"`
	// URL is the web address of a listed issue. It is read, never declared.
	URL string `json:"-" yaml:"-"`
}

// SubIssueSummary counts the sub-issues GitHub attaches to an issue and how many of them
// are closed. The planning sync reads it and never writes sub-issues.
type SubIssueSummary struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
}

// IssueRef represents a parsed cross-repository or local issue reference.
type IssueRef struct {
	Owner  string `json:"owner,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Number int    `json:"number"`
	Raw    string `json:"raw"`
}

// IssueResponse represents the result of synchronizing or creating an issue.
type IssueResponse struct {
	Number int    `json:"number"`
	URL    string `json:"url"`
	State  string `json:"state"`
}

// Compiled regex for Depends-On tags: "Depends-On: [owner/repo]#123" or "Depends-On: [repo]#123" or "Depends-On: #123"
var dependsOnRegex = regexp.MustCompile(`(?i)depends-on:\s*(?:([a-zA-Z0-9_\-\.]+)/)?([a-zA-Z0-9_\-\.]+)?#(\d+)`)

// ParseIssueDependencies extracts cross-reference dependency tags from text.
func ParseIssueDependencies(body string) []IssueRef {
	if strings.TrimSpace(body) == "" {
		return []IssueRef{}
	}

	lines := strings.Split(body, "\n")
	var refs []IssueRef

	for i := 0; i < len(lines) && i < MaxLinesLimit; i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}

		matches := dependsOnRegex.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			if len(refs) >= MaxDependenciesLimit {
				break
			}
			num, err := strconv.Atoi(m[3])
			if err != nil {
				continue
			}

			refs = append(refs, IssueRef{
				Owner:  m[1],
				Repo:   m[2],
				Number: num,
				Raw:    m[0],
			})
		}
	}

	return refs
}

// SyncReport summarises what a declarative issue synchronization changed on the forge.
type SyncReport struct {
	Created int `json:"created"`
	Updated int `json:"updated"`
	// Unchanged counts specs that already exist and carry no labels or state to converge.
	Unchanged int `json:"unchanged"`
}

// validateIssueBatch checks the whole batch before any write happens, so that a malformed
// spec in the middle of a batch cannot leave a half-created set of issues behind.
func validateIssueBatch(ctx context.Context, f Forge, issues []IssueSpec) error {
	if f == nil {
		return errors.New("forge driver cannot be nil")
	}
	if ctx == nil {
		return errors.New("context cannot be nil")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("context cancelled before issue sync: %w", err)
	}
	if len(issues) > MaxIssuesLimit {
		return fmt.Errorf("issue count %d exceeds maximum allowed batch limit of %d", len(issues), MaxIssuesLimit)
	}
	seen := make(map[string]bool, len(issues))
	for i := 0; i < len(issues) && i < MaxIssuesLimit; i++ {
		title := strings.TrimSpace(issues[i].Title)
		if title == "" {
			return fmt.Errorf("issue at index %d has empty title", i)
		}
		if seen[title] {
			return &IssueTitleConflictError{Title: title, Source: "planned"}
		}
		seen[title] = true
	}
	if err := validateIdentities(issues); err != nil {
		return err
	}
	return f.Authenticate(ctx)
}

// plannedTitles returns the trimmed titles of planned, under which an issue batch keeps the issues it
// found or created for them.
func plannedTitles(planned []IssueSpec) map[string]bool {
	titles := make(map[string]bool, len(planned))
	for i := 0; i < len(planned) && i < MaxIssuesLimit; i++ {
		titles[strings.TrimSpace(planned[i].Title)] = true
	}
	return titles
}

// listAllIssues returns the whole issue inventory of the forge, or an error where it is too large to be one.
func listAllIssues(ctx context.Context, f Forge) ([]IssueSpec, error) {
	current, err := f.ListIssues(ctx, "all")
	if err != nil {
		return nil, fmt.Errorf("failed listing existing issues on %s: %w", f.Name(), err)
	}
	if len(current) > MaxListedIssuesLimit {
		return nil, &IssueListIncompleteError{Limit: MaxListedIssuesLimit}
	}
	return current, nil
}

// IssueUpsertOutcome names what resolving one planned issue did on the forge.
type IssueUpsertOutcome string

const (
	// IssueCreated means no existing issue carried the marker or the title, so one was created.
	IssueCreated IssueUpsertOutcome = "created"
	// IssueUpdated means an existing issue's labels or state were converged, or it got its marker line.
	IssueUpdated IssueUpsertOutcome = "updated"
	// IssueUnchanged means the issue existed already and was left as it was.
	IssueUnchanged IssueUpsertOutcome = "unchanged"
)

// IssueUpsertResult is the issue a planned spec resolved to. Number is always the
// real issue number, so a later spec can reference it. URL is set only for a
// created issue: an issue inventory carries no URL.
type IssueUpsertResult struct {
	IssueResponse
	Outcome IssueUpsertOutcome `json:"outcome"`
}

// IssueBatch is a validated batch of planned issues bound to one forge, together
// with the existing issues their markers or titles select. Every check SyncIssues makes before
// its first write happens when the batch is prepared, so a caller that must write
// issues one at a time, because a later body cites an earlier issue's number, gets
// the same all-or-nothing validation and finds the same issues.
type IssueBatch struct {
	forge    Forge
	planned  map[string]bool
	existing map[string]IssueSpec
	listed   map[int]bool
	address  string
}

// ErrIssueGone says that the forge shows no issue of a number: it was deleted, it never existed, or it moved to a repository the token
// cannot read.
var ErrIssueGone = errors.New("the forge has no such issue")

// ErrNotAnIssue says that a number belongs to a pull request, or to an issue that moved and is read under another number.
var ErrNotAnIssue = errors.New("the number is no issue here")

// PrepareIssueBatch validates planned and finds the existing issue of each without
// mutating anything: the one that carries the marker of its Identity, else the one with
// its trimmed title. Duplicate planned titles or identities, an incomplete inventory, a
// marker on two existing issues and a title shared by two all fail here.
func PrepareIssueBatch(ctx context.Context, f Forge, planned []IssueSpec) (*IssueBatch, error) {
	if err := validateIssueBatch(ctx, f, planned); err != nil {
		return nil, err
	}
	titles := plannedTitles(planned)
	current, err := listAllIssues(ctx, f)
	if err != nil {
		return nil, err
	}
	existing, err := resolveIssues(planned, current)
	if err != nil {
		return nil, err
	}
	listed := make(map[int]bool, len(current))
	for i := range current {
		listed[current[i].ID] = true
	}
	return &IssueBatch{forge: f, planned: titles, existing: existing, listed: listed, address: issueAddress(current)}, nil
}

// Address returns the web address of the issues in the inventory up to the number, or "" when no listed issue has one.
func (b *IssueBatch) Address() string { return b.address }

// issueAddress returns the web address of a listed issue up to its number.
func issueAddress(issues []IssueSpec) string {
	for i := range issues {
		if prefix, ok := strings.CutSuffix(issues[i].URL, "/"+strconv.Itoa(issues[i].ID)); ok {
			return prefix + "/"
		}
	}
	return ""
}

// Listed reports whether the inventory of the batch holds an issue of that number, or Ensure created it since.
func (b *IssueBatch) Listed(number int) bool { return b.listed[number] }

// Ensure resolves spec to its existing issue, which it leaves untouched, or creates the
// issue when there is none. An issue found by its title that lacks the marker of the
// spec's Identity gets that line once, and nothing else of it changes. A created issue
// joins the index, so ensuring the same title again resolves to it instead of creating a
// duplicate.
// A spec whose title was not part of the prepared batch is refused: its title was
// never checked against the existing issues.
func (b *IssueBatch) Ensure(ctx context.Context, spec IssueSpec) (*IssueUpsertResult, error) {
	current, found, err := b.lookup(spec)
	if err != nil {
		return nil, err
	}
	if found && spec.Identity != "" && issueIdentity(current.Body) != spec.Identity {
		return b.adopt(ctx, spec, current)
	}
	if found {
		return &IssueUpsertResult{IssueResponse: IssueResponse{Number: current.ID, State: current.State}, Outcome: IssueUnchanged}, nil
	}
	if spec.Body, err = withIssueMarker(spec.Body, spec.Identity); err != nil {
		return nil, fmt.Errorf("failed to mark issue %q: %w", spec.Title, err)
	}
	created, err := b.forge.CreateIssue(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("failed to create issue %q on %s: %w", spec.Title, b.forge.Name(), err)
	}
	if created == nil {
		return nil, fmt.Errorf("%s created issue %q but returned no issue", b.forge.Name(), spec.Title)
	}
	b.listed[created.Number] = true
	b.existing[strings.TrimSpace(spec.Title)] = IssueSpec{ID: created.Number, Title: spec.Title, Body: spec.Body, State: created.State}
	return &IssueUpsertResult{IssueResponse: *created, Outcome: IssueCreated}, nil
}

// Upsert is Ensure followed, for an issue that already existed, by converging its
// labels and state onto the spec when the spec sets any.
func (b *IssueBatch) Upsert(ctx context.Context, spec IssueSpec) (*IssueUpsertResult, error) {
	result, err := b.Ensure(ctx, spec)
	if err != nil || result.Outcome == IssueCreated || (len(spec.Labels) == 0 && spec.State == "") {
		return result, err
	}
	if err := b.forge.UpdateIssue(ctx, result.Number, spec.Labels, spec.State); err != nil {
		return nil, fmt.Errorf("failed to update issue %q (#%d) on %s: %w", spec.Title, result.Number, b.forge.Name(), err)
	}
	if spec.State != "" {
		result.State = spec.State
	}
	result.Outcome = IssueUpdated
	return result, nil
}

// lookup returns the existing issue that was found for the title of spec, refusing a spec outside
// the prepared batch.
func (b *IssueBatch) lookup(spec IssueSpec) (IssueSpec, bool, error) {
	title := strings.TrimSpace(spec.Title)
	if b == nil || b.forge == nil || !b.planned[title] {
		return IssueSpec{}, false, fmt.Errorf("issue %q is not part of the prepared batch", spec.Title)
	}
	current, found := b.existing[title]
	return current, found, nil
}

// Existing returns the issue spec resolves to: the one the forge's inventory held for it
// when the batch was prepared, body included, or the one Ensure created
// for it since, with the body it was created with. found is false for a title the batch
// has not resolved, and an error refuses a spec outside the prepared batch.
func (b *IssueBatch) Existing(spec IssueSpec) (current IssueSpec, found bool, err error) {
	return b.lookup(spec)
}

// SyncIssues converges a declarative batch of issues onto the target forge. It is an
// upsert keyed on the issue title: re-running the same batch updates the existing issues
// instead of creating duplicates. Planned titles must be unique after trimming;
// incomplete inventories or ambiguous selected titles fail before any mutation.
func SyncIssues(ctx context.Context, f Forge, issues []IssueSpec) (*SyncReport, error) {
	batch, err := PrepareIssueBatch(ctx, f, issues)
	if err != nil {
		return nil, err
	}

	rep := &SyncReport{}
	for i := 0; i < len(issues) && i < MaxIssuesLimit; i++ {
		if err := ctx.Err(); err != nil {
			return rep, fmt.Errorf("context cancelled during issue batch sync at index %d: %w", i, err)
		}
		result, err := batch.Upsert(ctx, issues[i])
		if err != nil {
			return rep, err
		}
		switch result.Outcome {
		case IssueCreated:
			rep.Created++
		case IssueUpdated:
			rep.Updated++
		default:
			rep.Unchanged++
		}
	}

	return rep, nil
}
