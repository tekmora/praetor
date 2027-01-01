package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	defaultHTTPTimeout  = 15 * time.Second
	maxHTTPResponseBody = 16 * 1024 * 1024 // 16 MB read bound (HISS-02)
	// issuesPerPage is the maximum page size the GitHub REST API accepts; every paginated
	// listing (issues, milestones, rulesets) requests it.
	issuesPerPage = 100
	// maxIssuePages bounds issue pagination (HISS-02): at most 2000 issues per listing.
	maxIssuePages = MaxListedIssuesLimit / issuesPerPage
	// maxMilestonePages bounds milestone pagination (HISS-02): at most 5000 milestones,
	// the same bound the milestone package applies to its own listing.
	maxMilestonePages = 50
	// maxRulesetPages bounds ruleset pagination (HISS-02): at most 1000 rulesets.
	maxRulesetPages = 10
	// maxListedRulesets bounds iteration over a completed ruleset listing.
	maxListedRulesets = maxRulesetPages * issuesPerPage
	// MaxLabelsLimit bounds a label taxonomy (ParseLabelTaxonomy) and so a single label
	// reconciliation batch (HISS-02): one bound, so a taxonomy that validates can be written.
	MaxLabelsLimit = 1000
)

// errPageCeiling marks a listing that still returned full pages at its page bound: the
// listing is incomplete, so an entry missing from it proves nothing.
var errPageCeiling = errors.New("listing exceeds its page bound")

// ErrRepositoryUnresolved is returned when no repository coordinates are available. The
// driver never falls back to a hard-coded repository: a mutating call against the wrong
// repository is worse than a failed call.
var ErrRepositoryUnresolved = errors.New(
	"github repository is unresolved: set repository.owner and repository.name in .standards.yaml, " +
		"call SetRepository, or export GITHUB_REPOSITORY=<owner>/<repo>")

// DefaultRequiredStatusChecks returns the status check contexts a praetor-governed branch
// must require remotely. They mirror the declarative ruleset synthesized into
// .github/rulesets/main.json.
func DefaultRequiredStatusChecks() []string {
	return []string{
		"Standards & Invariant Verification Gate",
		"DCO 1.1 & REUSE Compliance Gate",
		"Go Vulnerability & AST Security Scan",
	}
}

// GitHubDriver implements Forge for GitHub using GitHub Apps / Personal Access Tokens.
type GitHubDriver struct {
	Token      string
	Endpoint   string
	Owner      string
	Repo       string
	HTTPClient *http.Client
	// RulesetName overrides the remote ruleset name. Empty means "<branch>-branch-protection".
	RulesetName string
	// ProtectedRefs are the ref patterns the remote ruleset must include, such as
	// RepositoryRulesetRefs(branch). Empty means "refs/heads/<branch>" alone.
	ProtectedRefs []string
	// RequiredStatusChecks are the check contexts pushed into the remote ruleset.
	RequiredStatusChecks []string
	// StrictStatusChecks requires branches to be up to date before merging.
	StrictStatusChecks bool
	guard              *PublicTextGuard
}

// SetPublicTextGuard overrides the public text guard for this driver.
func (g *GitHubDriver) SetPublicTextGuard(guard *PublicTextGuard) {
	g.guard = guard
}

func (g *GitHubDriver) guardText(ctx context.Context, texts ...string) error {
	guard := g.guard
	if guard == nil {
		guard = DefaultPublicTextGuard()
	}
	return guard.Check(ctx, texts...)
}

// NewGitHubDriver initializes a GitHub driver. util.GitHubAPIBase normalizes the endpoint:
// an empty endpoint or the github.com web origin selects https://api.github.com.
func NewGitHubDriver(token string, endpoint string) *GitHubDriver {
	return &GitHubDriver{
		Token:    token,
		Endpoint: util.GitHubAPIBase(endpoint),
		HTTPClient: &http.Client{
			Timeout: defaultHTTPTimeout,
		},
		RequiredStatusChecks: DefaultRequiredStatusChecks(),
		StrictStatusChecks:   true,
	}
}

// SetRepository configures the target repository owner and name.
func (g *GitHubDriver) SetRepository(owner, repo string) {
	g.Owner = owner
	g.Repo = repo
}

// resolveRepository returns the target owner and repository, falling back to the
// GITHUB_REPOSITORY environment variable used by GitHub Actions. It fails closed: an
// incomplete coordinate is ErrRepositoryUnresolved, and an owner or name that
// util.ValidateGitHubRepositoryIdentity rejects ("..", "/", URL delimiters) is an error
// before it can reach an API path.
func (g *GitHubDriver) resolveRepository() (string, string, error) {
	owner, repo := g.Owner, g.Repo
	if owner == "" || repo == "" {
		envOwner, envRepo, ok := strings.Cut(os.Getenv("GITHUB_REPOSITORY"), "/")
		if ok && envOwner != "" && envRepo != "" {
			owner, repo = envOwner, envRepo
		}
	}
	if owner == "" || repo == "" {
		return "", "", ErrRepositoryUnresolved
	}
	if err := util.ValidateGitHubRepositoryIdentity(owner, repo); err != nil {
		return "", "", fmt.Errorf("github repository: %w", err)
	}
	return owner, repo, nil
}

// TargetRepository reports the resolved "owner/repo" coordinate the driver will mutate.
func (g *GitHubDriver) TargetRepository() (string, error) {
	owner, repo, err := g.resolveRepository()
	if err != nil {
		return "", err
	}
	return owner + "/" + repo, nil
}

// repoPath constructs an API path for the targeted repository. An empty subpath names the
// repository itself, /repos/<owner>/<repo>, with no trailing slash.
func (g *GitHubDriver) repoPath(subpath string) (string, error) {
	owner, repo, err := g.resolveRepository()
	if err != nil {
		return "", err
	}
	base := fmt.Sprintf("/repos/%s/%s", owner, repo)
	if sub := strings.TrimPrefix(subpath, "/"); sub != "" {
		return base + "/" + sub, nil
	}
	return base, nil
}

func (g *GitHubDriver) Name() string {
	return "github"
}

func (g *GitHubDriver) Authenticate(ctx context.Context) error {
	if ctx == nil {
		return errors.New("github authentication: context cannot be nil")
	}
	if g.Token == "" {
		return errors.New("github authentication failed: token is empty")
	}
	return nil
}

func marshalPayload(payload any) (io.Reader, error) {
	if payload == nil {
		return nil, nil
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed encoding request payload: %w", err)
	}
	return bytes.NewReader(data), nil
}

// sendRequest handles authenticated GitHub REST requests. Each GET carries an explicit
// deadline through the body read, including when the supplied client has no timeout.
func (g *GitHubDriver) sendRequest(ctx context.Context, method, path string, payload any) (respBody []byte, statusCode int, err error) {
	if err := g.Authenticate(ctx); err != nil {
		return nil, 0, err
	}
	if method == http.MethodGet {
		timeout := defaultHTTPTimeout
		if g.HTTPClient != nil && g.HTTPClient.Timeout > 0 {
			timeout = g.HTTPClient.Timeout
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return g.readRequest(ctx, method, path, payload)
}

// readRequest performs an HTTP request and reads the bounded response body.
func (g *GitHubDriver) readRequest(ctx context.Context, method, path string, payload any) (respBody []byte, statusCode int, err error) {
	resp, err := g.openRequest(ctx, method, path, payload, "application/vnd.github+json")
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close response body (%s %s): %w", method, path, closeErr))
		}
	}()
	return readBoundedResponseBody(resp.Body, resp.StatusCode)
}

// readBoundedResponseBody reads up to maxHTTPResponseBody from body.
func readBoundedResponseBody(body io.Reader, statusCode int) ([]byte, int, error) {
	data, readErr := io.ReadAll(io.LimitReader(body, maxHTTPResponseBody))
	if readErr != nil {
		return nil, statusCode, fmt.Errorf("failed reading response body: %w", readErr)
	}
	return data, statusCode, nil
}

// openRequest shares request construction with anonymous, read-only release access.
// The caller owns the response body and supplies a context deadline.
func (g *GitHubDriver) openRequest(ctx context.Context, method, path string, payload any, accept string) (*http.Response, error) {
	bodyReader, err := marshalPayload(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, method, g.Endpoint+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed constructing http request: %w", err)
	}

	if g.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.Token)
	}
	req.Header.Set("User-Agent", "praetor-governance-engine")
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := g.HTTPClient
	if client == nil {
		// HISS-02: avoid the unbounded ambient http.DefaultClient.
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github api request failed (%s %s): %w", method, path, err)
	}
	return resp, nil
}

// rulesetName returns the remote ruleset name for a branch.
func (g *GitHubDriver) rulesetName(branch string) string {
	if g.RulesetName != "" {
		return g.RulesetName
	}
	return branch + "-branch-protection"
}

type ghRulesetRaw struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	SourceType string `json:"source_type"`
	Source     string `json:"source"`
	// Enforcement is active, evaluate or disabled; GitHub applies the rules of an active
	// ruleset only.
	Enforcement string `json:"enforcement"`
}

// pageVisitor consumes one page of a GitHub REST listing. It returns the number of raw
// entries on the page and whether the walk may stop because the caller found its entry.
type pageVisitor func(body []byte) (rawCount int, done bool, err error)

// walkPages follows a GitHub REST listing page by page, requesting issuesPerPage entries
// per page, up to maxPages pages (HISS-02). A page shorter than issuesPerPage ends the
// listing. A listing that still returns full pages at the bound yields errPageCeiling, so
// no caller mistakes a truncated listing for a complete one. query holds extra
// "key=value&" parameters and may be empty; what names the listing in errors.
func (g *GitHubDriver) walkPages(ctx context.Context, base, query, what string, maxPages int, visit pageVisitor) error {
	for page := 1; page <= maxPages; page++ {
		path := fmt.Sprintf("%s?%sper_page=%d&page=%d", base, query, issuesPerPage, page)
		body, status, err := g.sendRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return fmt.Errorf("failed listing %s: %w", what, err)
		}
		if status != http.StatusOK {
			return fmt.Errorf("unexpected status %d listing %s: %s", status, what, util.BodyPreview(body))
		}
		rawCount, done, err := visit(body)
		if err != nil {
			return err
		}
		if done || rawCount < issuesPerPage {
			return nil
		}
	}
	return fmt.Errorf("%w: %s beyond %d pages of %d entries", errPageCeiling, what, maxPages, issuesPerPage)
}

// rulesetListing retains ownership and listing order across all pages of one repository.
type rulesetListing struct {
	repository string
	entries    []ghRulesetRaw
}

// readRulesetListing reads the complete, bounded listing before resolving any name.
func (g *GitHubDriver) readRulesetListing(ctx context.Context, listPath string) (rulesetListing, error) {
	repository, err := g.TargetRepository()
	if err != nil {
		return rulesetListing{}, err
	}
	list := rulesetListing{repository: repository}
	err = g.walkPages(ctx, listPath, "", "repository rulesets", maxRulesetPages, func(body []byte) (int, bool, error) {
		var page []ghRulesetRaw
		if err := json.Unmarshal(body, &page); err != nil {
			return 0, false, fmt.Errorf("failed parsing repository rulesets (raw: %q): %w", util.BodyPreview(body), err)
		}
		if page == nil {
			return 0, false, errors.New("unread repository rulesets: expected a listing array, got null")
		}
		if len(page) > issuesPerPage {
			return 0, false, fmt.Errorf("ruleset response exceeds %d entries", issuesPerPage)
		}
		list.entries = append(list.entries, page...)
		return len(page), false, nil
	})
	if err != nil {
		return rulesetListing{}, err
	}
	return list, nil
}

// ownedRuleset resolves name to its repository-owned entry. A zero entry means absence.
// Unread scope, a nonpositive owned ID, or duplicate owned names prevent resolution.
func (list rulesetListing) ownedRuleset(name string) (ghRulesetRaw, error) {
	var match ghRulesetRaw
	for i := 0; i < len(list.entries) && i < maxListedRulesets; i++ {
		entry := list.entries[i]
		if entry.Name != name {
			continue
		}
		owned, err := entry.repositoryOwned()
		if err != nil {
			return ghRulesetRaw{}, err
		}
		if !owned {
			continue
		}
		if entry.ID <= 0 {
			return ghRulesetRaw{}, fmt.Errorf("repository %s ruleset %q has unread id: expected a positive id, got %d", list.repository, name, entry.ID)
		}
		if match.ID != 0 {
			return ghRulesetRaw{}, fmt.Errorf("repository %s has duplicate ruleset %q: ids %d and %d", list.repository, name, match.ID, entry.ID)
		}
		match = entry
	}
	return match, nil
}

// findRulesetID returns the id of the repository-owned ruleset named name, or 0 when absent.
func (g *GitHubDriver) findRulesetID(ctx context.Context, listPath, name string) (int, error) {
	list, err := g.readRulesetListing(ctx, listPath)
	if err != nil {
		return 0, err
	}
	entry, err := list.ownedRuleset(name)
	return entry.ID, err
}

// repositoryOwned verifies ownership from the listing without narrowing aggregate protection
// reads. GitHub's repository rulesets API includes inherited rulesets by default, with the source
// type of the organisation or enterprise. The source name of an own ruleset is no test: after a
// rename it is the new name, while the old one still answers.
func (r ghRulesetRaw) repositoryOwned() (bool, error) {
	if r.SourceType == "" || r.Source == "" {
		return false, fmt.Errorf("ruleset %q id %d has unread scope (source_type=%q, source=%q)", r.Name, r.ID, r.SourceType, r.Source)
	}
	return r.SourceType == "Repository", nil
}

// protectedRefs returns the ref patterns the ruleset for branch must include.
func (g *GitHubDriver) protectedRefs(branch string) []string {
	if len(g.ProtectedRefs) > 0 {
		return append([]string(nil), g.ProtectedRefs...)
	}
	return []string{"refs/heads/" + branch}
}

// ReconcileProtection implements Forge: it converges the remote branch ruleset onto the
// resolved policy (ReconcileProtectionReport) and drops the list of settings the write
// lowered. A caller that reports what changed, as sync --remote does, calls
// ReconcileProtectionReport.
func (g *GitHubDriver) ReconcileProtection(ctx context.Context, branch string, policy *config.BranchProtectionPolicy) error {
	_, _, err := g.ReconcileProtectionReport(ctx, branch, policy)
	return err
}

// ReconcileProtectionReport converges the remote branch ruleset onto the resolved policy. It
// is a true reconciler: an existing ruleset of the same name is read, merged and updated in
// place, never duplicated, and a ruleset that does not read back converged is an error, not a
// warning. The merge never narrows the live ruleset beyond the policy (see mergeRuleset):
// refs, status checks, rules and parameters praetor does not render survive the update. Every
// parameter praetor renders takes the declared value, and each one whose live value was
// stricter is returned, so the caller names every setting the write lowered; it is returned
// with the readback error too, since the write happened. ReadBranchProtection reads what the
// branch then enforces, from every ruleset and the legacy protection object alike.
func (g *GitHubDriver) ReconcileProtectionReport(ctx context.Context, branch string, policy *config.BranchProtectionPolicy) ([]LoweredParameter, []KeptParameter, error) {
	listPath, name, desired, err := g.desiredProtection(ctx, branch, policy)
	if err != nil {
		return nil, nil, err
	}
	return g.convergeRuleset(ctx, branch, listPath, name, desired)
}

// convergeRuleset writes the desired ruleset named name (a new one, or the live one of that name
// merged and updated in place), reads it back and requires that it converged. It returns the
// parameters the merge lowered and kept, with the readback error too, since the write happened.
func (g *GitHubDriver) convergeRuleset(ctx context.Context, branch, listPath, name string, desired map[string]any) ([]LoweredParameter, []KeptParameter, error) {
	id, err := g.findRulesetID(ctx, listPath, name)
	if err != nil {
		return nil, nil, fmt.Errorf("reconcile branch protection for %s: %w", branch, err)
	}
	written, err := g.writeRuleset(ctx, listPath, id, desired)
	if err != nil {
		return nil, nil, fmt.Errorf("reconcile ruleset %q for %s: %w", name, branch, err)
	}
	readback, err := g.getRuleset(ctx, listPath, written.id)
	if err != nil {
		return written.lowered, written.kept, fmt.Errorf("read back ruleset %q: %w", name, err)
	}
	if err := rulesetConverged(readback, written.want); err != nil {
		return written.lowered, written.kept, fmt.Errorf("ruleset %q did not converge: %w", name, err)
	}
	return written.lowered, written.kept, nil
}

// desiredProtection checks the inputs of a protection reconcile and returns the ruleset
// listing path, the ruleset name and the ruleset the policy renders for branch.
func (g *GitHubDriver) desiredProtection(ctx context.Context, branch string, policy *config.BranchProtectionPolicy) (listPath, name string, desired map[string]any, err error) {
	if err := g.Authenticate(ctx); err != nil {
		return "", "", nil, err
	}
	if branch == "" {
		return "", "", nil, errors.New("reconcile protection: branch cannot be empty")
	}
	if policy == nil {
		return "", "", nil, errors.New("reconcile protection: policy cannot be nil")
	}
	if listPath, err = g.repoPath("rulesets"); err != nil {
		return "", "", nil, fmt.Errorf("reconcile branch protection for %s: %w", branch, err)
	}
	name = g.rulesetName(branch)
	rendered, err := protectionRuleset(name, g.protectedRefs(branch), *policy, g.RequiredStatusChecks, g.StrictStatusChecks)
	if err != nil {
		return "", "", nil, err
	}
	if desired, err = normalizeRuleset(rendered); err != nil {
		return "", "", nil, err
	}
	return listPath, name, desired, nil
}

// rulesetWrite is what writeRuleset wrote: the ruleset id, the document the readback must
// match, and the rendered parameters the merge lowered or kept on the live ruleset.
type rulesetWrite struct {
	id      int
	want    map[string]any
	lowered []LoweredParameter
	kept    []KeptParameter
}

// writeRuleset creates the desired ruleset when id is 0, and otherwise merges it into the
// live ruleset id and updates that in place, unless the merge changes nothing (rulesetUnchanged).
func (g *GitHubDriver) writeRuleset(ctx context.Context, listPath string, id int, desired map[string]any) (rulesetWrite, error) {
	if id == 0 {
		body, err := g.sendRuleset(ctx, http.MethodPost, listPath, desired, http.StatusCreated)
		if err != nil {
			return rulesetWrite{}, err
		}
		var created struct {
			ID int `json:"id"`
		}
		if err := json.Unmarshal(body, &created); err != nil || created.ID <= 0 {
			return rulesetWrite{}, fmt.Errorf("created ruleset response carries no id: %s", util.BodyPreview(body))
		}
		return rulesetWrite{id: created.ID, want: desired}, nil
	}
	live, err := g.getRuleset(ctx, listPath, id)
	if err != nil {
		return rulesetWrite{}, fmt.Errorf("read live ruleset: %w", err)
	}
	merged, lowered, kept, err := mergeRuleset(live, desired)
	if err != nil {
		return rulesetWrite{}, fmt.Errorf("merge live ruleset: %w", err)
	}
	unchanged, err := rulesetUnchanged(live, merged)
	if err != nil {
		return rulesetWrite{}, err
	}
	if !unchanged {
		if _, err := g.sendRuleset(ctx, http.MethodPut, fmt.Sprintf("%s/%d", listPath, id), merged, http.StatusOK); err != nil {
			return rulesetWrite{}, err
		}
	}
	return rulesetWrite{id: id, want: merged, lowered: lowered, kept: kept}, nil
}

// sendRuleset writes a ruleset document and requires the given success status.
func (g *GitHubDriver) sendRuleset(ctx context.Context, method, path string, doc map[string]any, want int) ([]byte, error) {
	body, status, err := g.sendRequest(ctx, method, path, doc)
	if err != nil {
		return nil, err
	}
	if status != want {
		return nil, fmt.Errorf("unexpected status %d from %s %s: %s", status, method, path, util.BodyPreview(body))
	}
	return body, nil
}

// LiveRuleset returns the ruleset for branch as GitHub reports it now, or nil when the
// repository has no ruleset of that name. ReconcileProtection never removes a live required
// check (mergeRuleset), so a caller that left a check off reads this to learn whether an
// earlier write still requires it.
func (g *GitHubDriver) LiveRuleset(ctx context.Context, branch string) ([]byte, error) {
	if err := g.Authenticate(ctx); err != nil {
		return nil, err
	}
	if branch == "" {
		return nil, errors.New("read live ruleset: branch cannot be empty")
	}
	listPath, err := g.repoPath("rulesets")
	if err != nil {
		return nil, fmt.Errorf("read live ruleset for %s: %w", branch, err)
	}
	name := g.rulesetName(branch)
	id, err := g.findRulesetID(ctx, listPath, name)
	if err != nil {
		return nil, fmt.Errorf("read live ruleset for %s: %w", branch, err)
	}
	if id == 0 {
		return nil, nil
	}
	body, err := g.readRuleset(ctx, listPath, id)
	if err != nil {
		return nil, fmt.Errorf("read live ruleset %q: %w", name, err)
	}
	return body, nil
}

// readRuleset returns the body of one repository ruleset, as GitHub sent it.
func (g *GitHubDriver) readRuleset(ctx context.Context, listPath string, id int) ([]byte, error) {
	path := fmt.Sprintf("%s/%d", listPath, id)
	body, status, err := g.sendRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d from GET %s: %s", status, path, util.BodyPreview(body))
	}
	return body, nil
}

// getRuleset reads one repository ruleset as a generic JSON object.
func (g *GitHubDriver) getRuleset(ctx context.Context, listPath string, id int) (map[string]any, error) {
	body, err := g.readRuleset(ctx, listPath, id)
	if err != nil {
		return nil, err
	}
	ruleset, err := jsonObject(body)
	if err != nil {
		return nil, fmt.Errorf("parse ruleset %d (raw: %q): %w", id, util.BodyPreview(body), err)
	}
	return ruleset, nil
}

// ReconcileLabels converges the repository label taxonomy. Every non-success status is an
// error: a label that was not written must never be reported as reconciled.
func (g *GitHubDriver) ReconcileLabels(ctx context.Context, labels []Label) error {
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if len(labels) > MaxLabelsLimit {
		return fmt.Errorf("label count %d exceeds maximum allowed batch limit of %d", len(labels), MaxLabelsLimit)
	}

	for i := 0; i < len(labels) && i < MaxLabelsLimit; i++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("context cancelled during label reconciliation at index %d: %w", i, err)
		}
		if err := g.reconcileLabel(ctx, labels[i]); err != nil {
			return err
		}
	}
	return nil
}

// reconcileLabel creates the label or updates it, and writes nothing when GitHub has it as declared.
func (g *GitHubDriver) reconcileLabel(ctx context.Context, l Label) error {
	if l.Name == "" {
		return errors.New("reconcile labels: label name cannot be empty")
	}
	payload := map[string]string{
		"name":        l.Name,
		"color":       l.Color,
		"description": l.Description,
	}
	path, err := g.repoPath("labels/" + url.PathEscape(l.Name))
	if err != nil {
		return fmt.Errorf("reconcile label %s: %w", l.Name, err)
	}
	body, status, err := g.sendRequest(ctx, http.MethodGet, path, nil)
	switch {
	case err != nil:
		return fmt.Errorf("failed reading label %s: %w", l.Name, err)
	case status == http.StatusNotFound:
		return g.createLabel(ctx, l.Name, payload)
	case status != http.StatusOK:
		return fmt.Errorf("unexpected status %d reading label %s: %s", status, l.Name, util.BodyPreview(body))
	case labelIs(body, l):
		return nil
	}
	body, status, err = g.sendRequest(ctx, http.MethodPatch, path, payload)
	if err != nil {
		return fmt.Errorf("failed updating label %s: %w", l.Name, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("unexpected status %d updating label %s: %s", status, l.Name, util.BodyPreview(body))
	}
	return nil
}

// labelIs reports whether the label body describes is l. GitHub answers colors in lower case.
func labelIs(body []byte, l Label) bool {
	var live struct {
		Name        string `json:"name"`
		Color       string `json:"color"`
		Description string `json:"description"`
	}
	return json.Unmarshal(body, &live) == nil && live.Name == l.Name && live.Description == l.Description &&
		strings.EqualFold(live.Color, l.Color)
}

func (g *GitHubDriver) createLabel(ctx context.Context, name string, payload map[string]string) error {
	createPath, err := g.repoPath("labels")
	if err != nil {
		return fmt.Errorf("create label %s: %w", name, err)
	}
	body, status, err := g.sendRequest(ctx, http.MethodPost, createPath, payload)
	if err != nil {
		return fmt.Errorf("failed creating label %s: %w", name, err)
	}
	if status != http.StatusCreated {
		return fmt.Errorf("unexpected status %d creating label %s: %s", status, name, util.BodyPreview(body))
	}
	return nil
}

func (g *GitHubDriver) PostStatusCheck(ctx context.Context, commitSHA string, check CheckRun) error {
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if commitSHA == "" {
		return errors.New("post status check: commitSHA cannot be empty")
	}

	state := "pending"
	switch check.Conclusion {
	case "success":
		state = "success"
	case "failure":
		state = "failure"
	}

	payload := map[string]string{
		"state":       state,
		"target_url":  check.DetailsURL,
		"description": check.Summary,
		"context":     check.Name,
	}

	path, err := g.repoPath("statuses/" + url.PathEscape(commitSHA))
	if err != nil {
		return fmt.Errorf("post status check for %s: %w", commitSHA, err)
	}
	body, status, err := g.sendRequest(ctx, http.MethodPost, path, payload)
	if err != nil {
		return fmt.Errorf("failed posting commit status check to %s: %w", commitSHA, err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("unexpected status %d posting commit status for %s: %s", status, commitSHA, util.BodyPreview(body))
	}
	return nil
}

func (g *GitHubDriver) CreatePullRequest(ctx context.Context, req PRRequest) (*PRResponse, error) {
	if err := g.guardText(ctx, req.Title, req.Body); err != nil {
		return nil, err
	}
	if err := g.Authenticate(ctx); err != nil {
		return nil, err
	}
	if req.Title == "" || req.Head == "" || req.Base == "" {
		return nil, errors.New("create pull request: title, head, and base are required")
	}

	payload := map[string]any{
		"title": req.Title,
		"body":  req.Body,
		"head":  req.Head,
		"base":  req.Base,
		"draft": req.Draft,
	}
	path, err := g.repoPath("pulls")
	if err != nil {
		return nil, fmt.Errorf("create pull request: %w", err)
	}
	respBody, status, err := g.sendRequest(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, fmt.Errorf("failed creating pull request: %w", err)
	}
	if status != http.StatusCreated {
		return nil, fmt.Errorf("unexpected status %d creating pull request: %s", status, util.BodyPreview(respBody))
	}

	var res PRResponse
	if err := json.Unmarshal(respBody, &res); err != nil {
		return nil, fmt.Errorf("failed parsing pull request response (raw: %q): %w", util.BodyPreview(respBody), err)
	}
	return &res, nil
}

// buildIssuePayload renders the full IssueSpec, including assignees and the milestone,
// which is resolved from its title to the numeric id the REST API requires.
func (g *GitHubDriver) buildIssuePayload(ctx context.Context, spec IssueSpec) (map[string]any, error) {
	payload := map[string]any{
		"title": spec.Title,
		"body":  spec.Body,
	}
	if len(spec.Labels) > 0 {
		payload["labels"] = spec.Labels
	}
	if len(spec.Assignees) > 0 {
		payload["assignees"] = spec.Assignees
	}
	if spec.Milestone != "" {
		number, err := g.resolveMilestone(ctx, spec.Milestone)
		if err != nil {
			return nil, err
		}
		payload["milestone"] = number
	}
	return payload, nil
}

type ghMilestoneRaw struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
}

// resolveMilestone maps a milestone title to its repository-scoped number. It reads every
// page of the listing. An exact title wins; otherwise the first title equal under Unicode
// case folding is used, the same key the milestone store merges titles by. A listing cut
// off at maxMilestonePages is an error, never "does not exist".
func (g *GitHubDriver) resolveMilestone(ctx context.Context, title string) (int, error) {
	base, err := g.repoPath("milestones")
	if err != nil {
		return 0, fmt.Errorf("resolve milestone %q: %w", title, err)
	}
	exact, folded := 0, 0
	err = g.walkPages(ctx, base, "state=all&", "milestones", maxMilestonePages, func(body []byte) (int, bool, error) {
		var raw []ghMilestoneRaw
		if err := json.Unmarshal(body, &raw); err != nil {
			return 0, false, fmt.Errorf("failed parsing milestones (raw: %q): %w", util.BodyPreview(body), err)
		}
		for i := 0; i < len(raw); i++ {
			if raw[i].Title == title {
				exact = raw[i].Number
				return len(raw), true, nil
			}
			if folded == 0 && strings.EqualFold(raw[i].Title, title) {
				folded = raw[i].Number
			}
		}
		return len(raw), false, nil
	})
	switch {
	case err != nil:
		return 0, fmt.Errorf("resolve milestone %q: %w", title, err)
	case exact > 0:
		return exact, nil
	case folded > 0:
		return folded, nil
	}
	return 0, fmt.Errorf("milestone %q does not exist in the target repository", title)
}

func (g *GitHubDriver) CreateIssue(ctx context.Context, spec IssueSpec) (*IssueResponse, error) {
	if err := g.guardText(ctx, spec.Title, spec.Body); err != nil {
		return nil, err
	}
	if err := g.Authenticate(ctx); err != nil {
		return nil, err
	}
	if spec.Title == "" {
		return nil, errors.New("create issue: title is required")
	}

	payload, err := g.buildIssuePayload(ctx, spec)
	if err != nil {
		return nil, err
	}
	path, err := g.repoPath("issues")
	if err != nil {
		return nil, fmt.Errorf("create issue: %w", err)
	}
	respBody, status, err := g.sendRequest(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, fmt.Errorf("failed creating issue: %w", err)
	}
	if status != http.StatusCreated {
		return nil, fmt.Errorf("unexpected status %d creating issue: %s", status, util.BodyPreview(respBody))
	}

	var res IssueResponse
	if err := json.Unmarshal(respBody, &res); err != nil {
		return nil, fmt.Errorf("failed parsing issue response (raw: %q): %w", util.BodyPreview(respBody), err)
	}
	return &res, nil
}

// ListIssues fetches every issue in the repository, following pagination up to the
// maxIssuePages scalar bound and discarding pull requests, which the issues endpoint also
// returns. A full final page is incomplete even if every item was a pull request.
func (g *GitHubDriver) ListIssues(ctx context.Context, state string) ([]IssueSpec, error) {
	if err := g.Authenticate(ctx); err != nil {
		return nil, err
	}
	if state == "" {
		state = "all"
	}
	base, err := g.repoPath("issues")
	if err != nil {
		return nil, fmt.Errorf("list issues: %w", err)
	}

	all := make([]IssueSpec, 0, issuesPerPage)
	query := "state=" + url.QueryEscape(state) + "&"
	err = g.walkPages(ctx, base, query, "issues", maxIssuePages, func(body []byte) (int, bool, error) {
		specs, rawCount, err := parseGitHubIssues(body)
		if err != nil {
			return 0, false, err
		}
		all = append(all, specs...)
		return rawCount, false, nil
	})
	if errors.Is(err, errPageCeiling) {
		return nil, &IssueListIncompleteError{Limit: MaxListedIssuesLimit}
	}
	if err != nil {
		return nil, err
	}
	return all, nil
}

type ghIssueRaw struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
	Labels  []struct {
		Name string `json:"name"`
	} `json:"labels"`
	Assignees []struct {
		Login string `json:"login"`
	} `json:"assignees"`
	// PullRequest is non-nil when the item is a pull request rather than an issue.
	PullRequest *struct {
		URL string `json:"url"`
	} `json:"pull_request"`
	// SubIssues is GitHub's sub-issue progress of the issue; nil when the forge sent none.
	SubIssues *SubIssueSummary `json:"sub_issues_summary"`
}

// parseGitHubIssues decodes one page of the issues endpoint. It returns the converted
// issue specs and the number of raw items on the page (pull requests included), which the
// caller needs to decide whether another page must be fetched.
func parseGitHubIssues(body []byte) ([]IssueSpec, int, error) {
	var raw []ghIssueRaw
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, 0, fmt.Errorf("failed parsing issues list (len %d, raw: %q): %w", len(body), util.BodyPreview(body), err)
	}
	if raw == nil {
		return nil, 0, errors.New("GitHub issue listing must be an array, not null")
	}
	if len(raw) > issuesPerPage {
		return nil, 0, &IssueListIncompleteError{Limit: issuesPerPage}
	}
	specs := make([]IssueSpec, 0, len(raw))
	for _, r := range raw {
		if r.Number <= 0 || strings.TrimSpace(r.Title) == "" {
			return nil, 0, errors.New("GitHub issue listing contains an invalid issue number or empty title")
		}
		if r.PullRequest != nil {
			continue
		}
		specs = append(specs, issueSpecFromRaw(r))
	}
	return specs, len(raw), nil
}

// issueSpecFromRaw converts one issue of the REST API into the spec every reader works
// on: its labels by name, its Depends-On references and its sub-issue progress.
func issueSpecFromRaw(r ghIssueRaw) IssueSpec {
	lbls := make([]string, 0, len(r.Labels))
	for _, l := range r.Labels {
		lbls = append(lbls, l.Name)
	}
	deps := ParseIssueDependencies(r.Body)
	depStrs := make([]string, 0, len(deps))
	for _, d := range deps {
		depStrs = append(depStrs, d.Raw)
	}
	var assignees []string
	for _, a := range r.Assignees {
		assignees = append(assignees, a.Login)
	}
	return IssueSpec{
		ID:        r.Number,
		Title:     r.Title,
		Body:      r.Body,
		State:     r.State,
		Labels:    lbls,
		Assignees: assignees,
		DependsOn: depStrs,
		SubIssues: r.SubIssues,
		URL:       r.HTMLURL,
	}
}

// GetIssue reads one issue by number. A pull request number is refused: the issues
// endpoint serves pull requests too, and no issue reader may mistake one for an issue.
func (g *GitHubDriver) GetIssue(ctx context.Context, number int) (IssueSpec, error) {
	if number <= 0 {
		return IssueSpec{}, fmt.Errorf("get issue: issue number must be positive, got %d", number)
	}
	base, err := g.repoPath("issues")
	if err != nil {
		return IssueSpec{}, fmt.Errorf("get issue #%d: %w", number, err)
	}
	body, status, err := g.sendRequest(ctx, http.MethodGet, fmt.Sprintf("%s/%d", base, number), nil)
	if err != nil {
		return IssueSpec{}, fmt.Errorf("failed reading issue #%d: %w", number, err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return IssueSpec{}, fmt.Errorf("issue #%d: %w (status %d)", number, ErrIssueGone, status)
	default:
		return IssueSpec{}, fmt.Errorf("unexpected status %d reading issue #%d: %s", status, number, util.BodyPreview(body))
	}
	var raw ghIssueRaw
	if err := json.Unmarshal(body, &raw); err != nil {
		return IssueSpec{}, fmt.Errorf("failed parsing issue #%d (raw: %q): %w", number, util.BodyPreview(body), err)
	}
	if raw.Number <= 0 {
		return IssueSpec{}, fmt.Errorf("reading issue #%d: the answer names no issue: %s", number, util.BodyPreview(body))
	}
	if raw.Number != number || raw.PullRequest != nil {
		return IssueSpec{}, fmt.Errorf("issue #%d reads back as #%d (pull request: %t): %w", number, raw.Number, raw.PullRequest != nil, ErrNotAnIssue)
	}
	return issueSpecFromRaw(raw), nil
}

// UpdateIssue modifies state and labels of an existing issue. The GitHub REST API replaces
// the whole label set with the labels argument, so callers must pass the complete desired
// set; use AddLabels / RemoveLabel for additive transitions that must preserve labels.
func (g *GitHubDriver) UpdateIssue(ctx context.Context, number int, labels []string, state string) error {
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if number <= 0 {
		return fmt.Errorf("update issue: issue number must be positive, got %d", number)
	}
	payload := make(map[string]any)
	if len(labels) > 0 {
		payload["labels"] = labels
	}
	if state != "" {
		payload["state"] = state
	}
	if len(payload) == 0 {
		return errors.New("update issue: nothing to update (no labels and no state)")
	}
	return g.patchIssue(ctx, number, payload)
}

// EditIssueBody replaces the body of an existing issue. Labels, state and every other
// field stay as they are: the PATCH carries the body alone.
func (g *GitHubDriver) EditIssueBody(ctx context.Context, number int, body string) error {
	if err := g.guardText(ctx, body); err != nil {
		return err
	}
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if number <= 0 {
		return fmt.Errorf("edit issue body: issue number must be positive, got %d", number)
	}
	return g.patchIssue(ctx, number, map[string]any{"body": body})
}

// patchIssue sends one PATCH of an existing issue: the single write path UpdateIssue and
// EditIssueBody share.
func (g *GitHubDriver) patchIssue(ctx context.Context, number int, payload map[string]any) error {
	base, err := g.repoPath("issues")
	if err != nil {
		return fmt.Errorf("update issue #%d: %w", number, err)
	}
	body, status, err := g.sendRequest(ctx, http.MethodPatch, fmt.Sprintf("%s/%d", base, number), payload)
	if err != nil {
		return fmt.Errorf("failed updating issue #%d: %w", number, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("unexpected status %d updating issue #%d: %s", status, number, util.BodyPreview(body))
	}
	return nil
}

// AddLabels adds labels to an issue without touching the labels it already carries.
func (g *GitHubDriver) AddLabels(ctx context.Context, number int, labels []string) error {
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if number <= 0 {
		return fmt.Errorf("add labels: issue number must be positive, got %d", number)
	}
	if len(labels) == 0 {
		return errors.New("add labels: label set cannot be empty")
	}
	base, err := g.repoPath("issues")
	if err != nil {
		return fmt.Errorf("add labels to issue #%d: %w", number, err)
	}
	path := fmt.Sprintf("%s/%d/labels", base, number)
	body, status, err := g.sendRequest(ctx, http.MethodPost, path, map[string]any{"labels": labels})
	if err != nil {
		return fmt.Errorf("failed adding labels to issue #%d: %w", number, err)
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("unexpected status %d adding labels to issue #%d: %s", status, number, util.BodyPreview(body))
	}
	return nil
}

// RemoveLabel removes a single label from an issue. A label that is not present is not an
// error: the desired end state is already reached.
func (g *GitHubDriver) RemoveLabel(ctx context.Context, number int, label string) error {
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if number <= 0 {
		return fmt.Errorf("remove label: issue number must be positive, got %d", number)
	}
	if label == "" {
		return errors.New("remove label: label name cannot be empty")
	}
	base, err := g.repoPath("issues")
	if err != nil {
		return fmt.Errorf("remove label from issue #%d: %w", number, err)
	}
	path := fmt.Sprintf("%s/%d/labels/%s", base, number, url.PathEscape(label))
	body, status, err := g.sendRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("failed removing label %s from issue #%d: %w", label, number, err)
	}
	if status != http.StatusOK && status != http.StatusNoContent && status != http.StatusNotFound {
		return fmt.Errorf("unexpected status %d removing label %s from issue #%d: %s",
			status, label, number, util.BodyPreview(body))
	}
	return nil
}

// Head pull request lookup pagination bounds (HISS-02).
const (
	// HeadPullRequestsPerPage bounds each page of the pull request head lookup used by
	// git-push admission (HISS-02).
	HeadPullRequestsPerPage = 20
	// HeadPullRequestsMaxPages bounds how many open pages a head lookup scans
	// before failing closed (HISS-02).
	HeadPullRequestsMaxPages = 5
	// MaxHeadPullRequests bounds the total pull requests examined across all pages of a
	// head lookup (HISS-02).
	MaxHeadPullRequests = HeadPullRequestsPerPage * HeadPullRequestsMaxPages
	// tokenLookupTimeout bounds ambient forge token lookup (HISS-02): resolving a GitHub
	// token may invoke `gh auth token` via util.ResolveAuthTokenContext, which can stall when a
	// host-level pacing wrapper waits for an API budget reset. Token resolution has its own
	// deadline so it cannot starve the subsequent HTTP request deadline.
	tokenLookupTimeout = 10 * time.Second
)

// headPullRequestPageTimeout bounds each individual page fetch during head pull request
// lookups across both GitHub and Forgejo drivers (HISS-02); package variable for tests.
var headPullRequestPageTimeout = defaultHTTPTimeout

// resolveGitHubToken resolves the ambient GitHub token for host; package variable for tests.
var resolveGitHubToken = resolveGitHubTokenForHost

// PullRequestHead state constants.
const (
	PullRequestStateOpen   = "OPEN"
	PullRequestStateMerged = "MERGED"
	PullRequestStateClosed = "CLOSED"
)

// PullRequestHead records the number, normalized state (OPEN, MERGED, CLOSED), and head
// branch name of a pull request returned by a head-branch query.
type PullRequestHead struct {
	Number     int
	State      string
	HeadBranch string
}

type ghPullHeadRepo struct {
	FullName string `json:"full_name"`
	Name     string `json:"name"`
	Owner    *struct {
		Login    string `json:"login"`
		Username string `json:"username"`
	} `json:"owner"`
}

type ghPullRaw struct {
	Number    int     `json:"number"`
	Title     string  `json:"title"`
	Body      string  `json:"body"`
	State     string  `json:"state"`
	Merged    bool    `json:"merged"`
	CreatedAt string  `json:"created_at"`
	MergedAt  *string `json:"merged_at"`
	Head      struct {
		Ref   string          `json:"ref"`
		Label string          `json:"label"`
		Repo  *ghPullHeadRepo `json:"repo"`
	} `json:"head"`
	Milestone *struct {
		Title string `json:"title"`
	} `json:"milestone"`
}

// ParseHeadPullRequests decodes one single-page pull request listing (GitHub or Forgejo)
// and keeps the pull requests whose head branch is branch.
func ParseHeadPullRequests(body []byte, branch string) ([]PullRequestHead, error) {
	heads, _, err := parseHeadPullRequestsPage(body, "", "", branch)
	return heads, err
}

// parseHeadPullRequestsPage decodes one pull request listing page, returning the pull
// requests matching owner/repo and branch along with the raw item count on the page.
func parseHeadPullRequestsPage(body []byte, owner, repo, branch string) ([]PullRequestHead, int, error) {
	var raw []ghPullRaw
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, 0, fmt.Errorf("failed parsing pull requests list (raw: %q): %w", util.BodyPreview(body), err)
	}
	if raw == nil {
		return nil, 0, errors.New("pull request listing must be an array, not null")
	}
	if len(raw) > HeadPullRequestsPerPage {
		return nil, 0, fmt.Errorf("pull request listing returned %d items, exceeding limit %d", len(raw), HeadPullRequestsPerPage)
	}
	heads := make([]PullRequestHead, 0, len(raw))
	for i := 0; i < len(raw) && i < HeadPullRequestsPerPage; i++ {
		item := raw[i]
		if item.Number <= 0 {
			return nil, 0, errors.New("pull request listing contains an invalid pull request number")
		}
		if !headMatchesTarget(item, owner, repo, branch) {
			continue
		}
		heads = append(heads, PullRequestHead{
			Number:     item.Number,
			State:      pullRequestHeadState(item),
			HeadBranch: item.Head.Ref,
		})
	}
	return heads, len(raw), nil
}

// headMatchesTarget reports whether item's head ref equals branch and its head repository
// metadata, when present in the forge response, matches owner/repo.
func headMatchesTarget(item ghPullRaw, owner, repo, branch string) bool {
	if item.Head.Ref != branch {
		return false
	}
	if owner == "" && repo == "" {
		return true
	}
	if labelOwner, _, hasColon := strings.Cut(strings.TrimSpace(item.Head.Label), ":"); hasColon && labelOwner != "" && owner != "" {
		if !strings.EqualFold(labelOwner, owner) {
			return false
		}
	}
	if item.Head.Repo == nil {
		return true
	}
	return headRepoMatches(item.Head.Repo, owner, repo)
}

// headRepoMatches checks a non-nil pull request head repository block against owner and repo.
func headRepoMatches(headRepo *ghPullHeadRepo, owner, repo string) bool {
	if full := strings.TrimSpace(headRepo.FullName); full != "" && owner != "" && repo != "" {
		if !strings.EqualFold(full, owner+"/"+repo) {
			return false
		}
	}
	if name := strings.TrimSpace(headRepo.Name); name != "" && repo != "" && !strings.EqualFold(name, repo) {
		return false
	}
	if repoOwner := headRepoOwner(headRepo); repoOwner != "" && owner != "" && !strings.EqualFold(repoOwner, owner) {
		return false
	}
	return true
}

// headRepoOwner extracts the owner login or username from a pull request head repository block.
func headRepoOwner(headRepo *ghPullHeadRepo) string {
	if headRepo == nil || headRepo.Owner == nil {
		return ""
	}
	if login := strings.TrimSpace(headRepo.Owner.Login); login != "" {
		return login
	}
	return strings.TrimSpace(headRepo.Owner.Username)
}

// collectHeadPullRequests exhausts bounded open pages before one newest-first closed page.
// Each page is filtered to the target head; any matching OPEN pull ends the lookup.
func collectHeadPullRequests(owner, repo, branch string, fetchPage func(state string, page int) ([]byte, error)) ([]PullRequestHead, error) {
	heads, err := collectOpenHeadPullRequests(owner, repo, branch, fetchPage)
	if err != nil || len(heads) > 0 {
		return heads, err
	}
	body, err := fetchPage("closed", 1)
	if err != nil {
		return nil, err
	}
	heads, _, err = parseHeadPullRequestsPage(body, owner, repo, branch)
	return heads, err
}

// collectOpenHeadPullRequests walks open pages up to HeadPullRequestsMaxPages, stopping
// at a matching OPEN pull or a short raw page and failing closed at a full-page ceiling.
func collectOpenHeadPullRequests(owner, repo, branch string, fetchPage func(state string, page int) ([]byte, error)) ([]PullRequestHead, error) {
	for page := 1; page <= HeadPullRequestsMaxPages; page++ {
		body, err := fetchPage("open", page)
		if err != nil {
			return nil, err
		}
		heads, rawCount, err := parseHeadPullRequestsPage(body, owner, repo, branch)
		if err != nil {
			return nil, err
		}
		for j := 0; j < len(heads) && j < HeadPullRequestsPerPage; j++ {
			if heads[j].State == PullRequestStateOpen {
				return heads, nil
			}
		}
		if rawCount < HeadPullRequestsPerPage {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("%w: open pull request head listing for %q exceeded %d pages of %d items",
		errPageCeiling, branch, HeadPullRequestsMaxPages, HeadPullRequestsPerPage)
}

// pullRequestHeadState normalizes the state of a pull request into OPEN, MERGED, or CLOSED.
func pullRequestHeadState(item ghPullRaw) string {
	if item.Merged || (item.MergedAt != nil && strings.TrimSpace(*item.MergedAt) != "") {
		return PullRequestStateMerged
	}
	if strings.EqualFold(strings.TrimSpace(item.State), "open") {
		return PullRequestStateOpen
	}
	return PullRequestStateClosed
}

// ListPullRequestsByHead queries bounded open pages for branch, then (only after open
// results end without a match) one newest-first closed page, filtering to the repository.
func (g *GitHubDriver) ListPullRequestsByHead(ctx context.Context, branch string) ([]PullRequestHead, error) {
	if ctx == nil {
		return nil, errors.New("list pull requests by head: context cannot be nil")
	}
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, errors.New("list pull requests by head: branch is required")
	}
	owner, repo, err := g.resolveRepository()
	if err != nil {
		return nil, fmt.Errorf("list pull requests by head %q: %w", branch, err)
	}
	return collectHeadPullRequests(owner, repo, branch, func(state string, page int) ([]byte, error) {
		pageCtx, cancel := context.WithTimeout(ctx, headPullRequestPageTimeout)
		defer cancel()
		path := fmt.Sprintf("/repos/%s/%s/pulls?state=%s&head=%s&sort=created&direction=desc&per_page=%d&page=%d",
			owner, repo, state, url.QueryEscape(owner+":"+branch), HeadPullRequestsPerPage, page)
		return g.fetchHeadPullsPage(pageCtx, branch, path)
	})
}

// fetchHeadPullsPage fetches and validates the bounded pull request page at path for branch.
func (g *GitHubDriver) fetchHeadPullsPage(ctx context.Context, branch, path string) ([]byte, error) {
	body, status, err := g.readRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed listing pull requests for head %q: %w", branch, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d listing pull requests for head %q: %s",
			status, branch, util.BodyPreview(body))
	}
	return body, nil
}

type httpClientContextKey struct{}

// WithHTTPClient returns a context that configures the HTTP client used by forge operations.
func WithHTTPClient(ctx context.Context, client *http.Client) context.Context {
	return context.WithValue(ctx, httpClientContextKey{}, client)
}

func httpClientFromContext(ctx context.Context) *http.Client {
	if ctx == nil {
		return nil
	}
	if client, ok := ctx.Value(httpClientContextKey{}).(*http.Client); ok {
		return client
	}
	return nil
}

type declaredHostKey struct{}

// WithDeclaredForgejoHost stores the repository's declared Forgejo host in ctx.
func WithDeclaredForgejoHost(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, declaredHostKey{}, normalizeForgeHost(host))
}

// DeclaredForgejoHostFromContext returns the declared Forgejo host stored in ctx, if any.
func DeclaredForgejoHostFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if host, ok := ctx.Value(declaredHostKey{}).(string); ok {
		return host
	}
	return ""
}

// IsTrustedForgejoHost reports whether host is the repository's declared Forgejo host. A
// Forgejo token belongs to one instance, so no host is trusted by name: an undeclared host,
// codeberg.org included, gets no token.
func IsTrustedForgejoHost(host, declaredHost string) bool {
	h := normalizeForgeHost(host)
	decl := normalizeForgeHost(declaredHost)
	return h != "" && decl != "" && h == decl
}

// IsTrustedGitHubHost reports whether host is github.com (or api.github.com) over HTTPS.
// The ambient GitHub token belongs to github.com, so a repository that declares
// repository.forge: github for another host or an http:// endpoint gets no token.
func IsTrustedGitHubHost(host string) bool {
	h := normalizeForgeHost(host)
	return h == "github.com" || h == "api.github.com"
}

// normalizeForgeHost strips an https:// scheme, port, and trailing dot from host for
// case-insensitive comparison. Any non-HTTPS scheme (such as http://) is rejected.
func normalizeForgeHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" {
			return ""
		}
		raw = u.Host
	}
	if strings.Contains(raw, "/") {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.TrimSuffix(strings.ToLower(host), ".")
	}
	return strings.TrimSuffix(raw, ".")
}

// resolveGitHubTokenForHost returns the ambient GitHub token only if host is a trusted
// GitHub host; any other host gets no token.
func resolveGitHubTokenForHost(ctx context.Context, host string) string {
	if !IsTrustedGitHubHost(host) {
		return ""
	}
	return util.ResolveAuthTokenContext(ctx, "")
}

// resolveForgejoTokenForHost returns FORGEJO_TOKEN or GITEA_TOKEN only if host is trusted;
// any other host gets no token.
func resolveForgejoTokenForHost(host, declaredHost string) string {
	if !IsTrustedForgejoHost(host, declaredHost) {
		return ""
	}
	return resolveForgejoToken()
}

// ReadPullRequestsByHead queries one open page for branch, then one newest-first closed
// page only when no matching OPEN pull was found, through the selected forge driver.
func ReadPullRequestsByHead(ctx context.Context, kind config.Forge, remote util.GitRemote, branch string, declaredHostOpt ...string) ([]PullRequestHead, error) {
	if ctx == nil {
		return nil, errors.New("read pull requests by head: context cannot be nil")
	}
	endpoint := "https://" + remote.Host
	if strings.HasPrefix(remote.Host, "http://") || strings.HasPrefix(remote.Host, "https://") {
		endpoint = remote.Host
	}
	switch kind {
	case config.ForgeGitHub:
		tokenCtx, cancelToken := context.WithTimeout(ctx, tokenLookupTimeout)
		token := resolveGitHubToken(tokenCtx, remote.Host)
		cancelToken()
		driver := NewGitHubDriver(token, endpoint)
		if client := httpClientFromContext(ctx); client != nil {
			driver.HTTPClient = client
		}
		driver.SetRepository(remote.Owner, remote.Repo)
		return driver.ListPullRequestsByHead(ctx, branch)
	case config.ForgeForgejo:
		declaredHost := DeclaredForgejoHostFromContext(ctx)
		if len(declaredHostOpt) > 0 && declaredHostOpt[0] != "" {
			declaredHost = declaredHostOpt[0]
		}
		token := resolveForgejoTokenForHost(remote.Host, declaredHost)
		driver := NewGiteaDriver(token, endpoint)
		if client := httpClientFromContext(ctx); client != nil {
			driver.HTTPClient = client
		}
		driver.SetRepository(remote.Owner, remote.Repo)
		return driver.ListPullRequestsByHead(ctx, branch)
	default:
		return nil, fmt.Errorf("unsupported forge %q for pull request head lookup on %s", kind, remote.Host)
	}
}

// resolveForgejoToken inspects environment variables for Forgejo and Gitea API tokens.
func resolveForgejoToken() string {
	if tok := strings.TrimSpace(os.Getenv("FORGEJO_TOKEN")); tok != "" {
		return tok
	}
	return strings.TrimSpace(os.Getenv("GITEA_TOKEN"))
}

func ghPullToMerged(r ghPullRaw) (MergedPullRequest, error) {
	mergedAt, err := time.Parse(time.RFC3339, *r.MergedAt)
	if err != nil {
		return MergedPullRequest{}, fmt.Errorf("parse merged_at: %w", err)
	}
	createdAt, err := time.Parse(time.RFC3339, r.CreatedAt)
	if err != nil {
		return MergedPullRequest{}, fmt.Errorf("parse created_at: %w", err)
	}
	milestone := ""
	if r.Milestone != nil {
		milestone = r.Milestone.Title
	}
	closingNums := ParseClosingIssueNumbers(r.Body)
	closingIssues := make([]ClosingIssue, 0, len(closingNums))
	for _, n := range closingNums {
		closingIssues = append(closingIssues, ClosingIssue{Number: n})
	}
	return MergedPullRequest{
		Number:        r.Number,
		HeadBranch:    r.Head.Ref,
		Title:         r.Title,
		Milestone:     milestone,
		CreatedAt:     createdAt,
		MergedAt:      mergedAt,
		ClosingIssues: closingIssues,
	}, nil
}

// parseGitHubMergedPulls keeps the merged pull requests of one listing page. A merged pull
// request with unparseable timestamps is reported as a warning, not dropped silently.
func parseGitHubMergedPulls(body []byte) ([]MergedPullRequest, int, []string, error) {
	var raw []ghPullRaw
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, 0, nil, fmt.Errorf("failed parsing pull requests list: %w", err)
	}
	if raw == nil {
		return nil, 0, nil, errors.New("GitHub pull request listing must be an array, not null")
	}
	prs := make([]MergedPullRequest, 0, len(raw))
	var warnings []string
	for _, r := range raw {
		if r.MergedAt == nil || *r.MergedAt == "" {
			continue
		}
		pr, err := ghPullToMerged(r)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("pull request #%d skipped: %v", r.Number, err))
			continue
		}
		prs = append(prs, pr)
	}
	return prs, len(raw), warnings, nil
}

// scanClosedPulls walks the closed pull request listing up to the page ceiling and keeps
// the merged pull requests of the milestone. truncated names a hit page ceiling.
func (g *GitHubDriver) scanClosedPulls(ctx context.Context, milestone string, list *MergedPullRequestList) ([]MergedPullRequest, error) {
	base, err := g.repoPath("pulls")
	if err != nil {
		return nil, fmt.Errorf("list merged pull requests: %w", err)
	}
	var matched []MergedPullRequest
	err = g.walkPages(ctx, base, "state=closed&sort=updated&direction=desc&", "pulls", maxIssuePages, func(body []byte) (int, bool, error) {
		prs, rawCount, warnings, parseErr := parseGitHubMergedPulls(body)
		if parseErr != nil {
			return 0, false, parseErr
		}
		list.Warnings = append(list.Warnings, warnings...)
		for _, pr := range prs {
			if milestone == "" || pr.Milestone == milestone {
				matched = append(matched, pr)
			}
		}
		return rawCount, false, nil
	})
	if errors.Is(err, errPageCeiling) {
		list.Truncated = fmt.Sprintf("scanned only the %d most recently updated closed pull requests; older merged pull requests were not examined", maxIssuePages*issuesPerPage)
		return matched, nil
	}
	return matched, err
}

// newestMerged sorts by merge time, newest first, and keeps limit; the cut is stated.
func newestMerged(matched []MergedPullRequest, limit int, list *MergedPullRequestList) []MergedPullRequest {
	sort.SliceStable(matched, func(i, j int) bool { return matched[i].MergedAt.After(matched[j].MergedAt) })
	if len(matched) <= limit {
		return matched
	}
	extra := fmt.Sprintf("%d matching merged pull requests beyond the limit of %d were left out", len(matched)-limit, limit)
	if list.Truncated != "" {
		extra = list.Truncated + "; " + extra
	}
	list.Truncated = extra
	return matched[:limit]
}

// ListMergedPullRequests fetches landed pull requests. The listing is sorted by update time,
// so it scans closed pull requests up to the page ceiling, filters by milestone before the
// limit, sorts by merge time and keeps the newest Limit. Truncation and per-issue fetch
// failures are reported in the result, never dropped.
func (g *GitHubDriver) ListMergedPullRequests(ctx context.Context, query MergedPullRequestQuery) (MergedPullRequestList, error) {
	var list MergedPullRequestList
	if err := g.Authenticate(ctx); err != nil {
		return list, err
	}
	limit := query.Limit
	if limit <= 0 || limit > MaxMergedPRsLimit {
		limit = MaxMergedPRsLimit
	}
	matched, err := g.scanClosedPulls(ctx, query.Milestone, &list)
	if err != nil {
		return list, err
	}
	list.PullRequests = newestMerged(matched, limit, &list)
	list.Warnings = append(list.Warnings, g.populateClosingIssues(ctx, list.PullRequests)...)
	return list, nil
}

type ghIssueDetailRaw struct {
	Number      int     `json:"number"`
	CreatedAt   string  `json:"created_at"`
	ClosedAt    *string `json:"closed_at"`
	PullRequest *struct {
		URL string `json:"url"`
	} `json:"pull_request"`
}

func parseIssueTimes(raw *ghIssueDetailRaw, number int) (time.Time, *time.Time, error) {
	if raw.PullRequest != nil {
		return time.Time{}, nil, fmt.Errorf("item #%d is a pull request", number)
	}
	created, err := time.Parse(time.RFC3339, raw.CreatedAt)
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("parse issue #%d created_at: %w", number, err)
	}
	var closed *time.Time
	if raw.ClosedAt != nil && *raw.ClosedAt != "" {
		if t, err := time.Parse(time.RFC3339, *raw.ClosedAt); err == nil {
			closed = &t
		}
	}
	return created, closed, nil
}

func (g *GitHubDriver) fetchIssueTimes(ctx context.Context, number int) (time.Time, *time.Time, error) {
	if number <= 0 {
		return time.Time{}, nil, fmt.Errorf("invalid issue number %d", number)
	}
	base, err := g.repoPath("issues")
	if err != nil {
		return time.Time{}, nil, err
	}
	body, status, err := g.sendRequest(ctx, http.MethodGet, fmt.Sprintf("%s/%d", base, number), nil)
	if err != nil {
		return time.Time{}, nil, err
	}
	if status != http.StatusOK {
		return time.Time{}, nil, fmt.Errorf("unexpected status %d fetching issue #%d", status, number)
	}
	var raw ghIssueDetailRaw
	if err := json.Unmarshal(body, &raw); err != nil {
		return time.Time{}, nil, err
	}
	return parseIssueTimes(&raw, number)
}

// maxClosingIssueFetches bounds the issue lookups of one listing (HISS-02).
const maxClosingIssueFetches = 200

type issueTimes struct {
	created time.Time
	closed  *time.Time
}

// issueResolver fetches each closing issue once and remembers failures.
type issueResolver struct {
	driver  *GitHubDriver
	cache   map[int]issueTimes
	failed  map[int]bool
	fetches int
}

// resolve returns the times of issue num, or a warning when they cannot be had.
func (r *issueResolver) resolve(ctx context.Context, num, prNum int) (issueTimes, string) {
	if cached, ok := r.cache[num]; ok {
		return cached, ""
	}
	if r.failed[num] {
		return issueTimes{}, ""
	}
	r.failed[num] = true
	if r.fetches >= maxClosingIssueFetches {
		return issueTimes{}, fmt.Sprintf("closing issue #%d not fetched: more than %d lookups needed", num, maxClosingIssueFetches)
	}
	r.fetches++
	created, closed, err := r.driver.fetchIssueTimes(ctx, num)
	if err != nil {
		return issueTimes{}, fmt.Sprintf("closing issue #%d of pull request #%d not fetched: %v", num, prNum, err)
	}
	delete(r.failed, num)
	r.cache[num] = issueTimes{created: created, closed: closed}
	return r.cache[num], ""
}

// populateClosingIssues fetches created_at (and closed_at) of every closing issue once. A
// failed or skipped lookup leaves CreatedAt zero and is returned as a warning.
func (g *GitHubDriver) populateClosingIssues(ctx context.Context, prs []MergedPullRequest) []string {
	resolver := &issueResolver{driver: g, cache: make(map[int]issueTimes), failed: make(map[int]bool)}
	var warnings []string
	for i := range prs {
		for j := range prs[i].ClosingIssues {
			times, warning := resolver.resolve(ctx, prs[i].ClosingIssues[j].Number, prs[i].Number)
			if warning != "" {
				warnings = append(warnings, warning)
			}
			prs[i].ClosingIssues[j].CreatedAt = times.created
			prs[i].ClosingIssues[j].ClosedAt = times.closed
		}
	}
	return warnings
}
