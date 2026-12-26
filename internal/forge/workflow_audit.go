// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// WorkflowAccess opens a GitHub reader lazily. The default uses the same login
// as the live Actions checks. Remote commands supply their own token policy.
type WorkflowAccess struct {
	Endpoint     string
	ResolveToken func(context.Context) (string, string)
	MissingToken string
}

// noForgeLogin is the reason of a reader that found no token at all. An audit of a committed ruleset takes a call at a reviewed commit that it could
// not read for that reason from the file, as it does offline (UnreadCalls). Every other reason of a reader stays a refusal.
const noForgeLogin = "no forge token: set GITHUB_TOKEN or GH_TOKEN, or sign in with gh"

// Open returns a driver or the reason the read was refused. A temporary login
// refusal is a skip for live Actions checks, but cannot supply required contexts.
func (a WorkflowAccess) Open(ctx context.Context) (driver *GitHubDriver, reason string, skipped bool) {
	resolve := a.ResolveToken
	if resolve == nil {
		resolve = func(ctx context.Context) (string, string) { return util.ResolveAuthTokenRefusal(ctx, "") }
	}
	token, refusal := resolve(ctx)
	switch {
	case refusal != "":
		return nil, "forge not read, skipped: gh refused the token read: " + refusal, true
	case token == "":
		if a.MissingToken == "" {
			a.MissingToken = noForgeLogin
		}
		return nil, a.MissingToken, false
	default:
		return NewGitHubDriver(token, a.Endpoint), "", false
	}
}

// Reader supplies the opener used by ruleset and trigger discovery.
func (a WorkflowAccess) Reader(ctx context.Context) (*GitHubDriver, string) {
	driver, reason, _ := a.Open(ctx)
	return driver, reason
}

// processReader opens the forge for a called workflow wherever no audit around the call says otherwise.
var processReader atomic.Pointer[func(context.Context) (*GitHubDriver, string)]

// UseWorkflowReader gives every later read of a called workflow in this process an opener. A program sets it once, before it runs a command, so no
// command can lack it. WithWorkflowAudit and WithOfflineWorkflowAudit still win where they are used. nil takes the opener away.
func UseWorkflowReader(open func(context.Context) (*GitHubDriver, string)) {
	if open == nil {
		processReader.Store(nil)
		return
	}
	processReader.Store(&open)
}

// WorkflowOfflineError says that the required checks of a repository cannot be told without a forge read that is not made: a job calls a workflow at a
// commit the engine holds no mirror of, and the audit is offline or, at a reviewed commit, has no token. A writer refuses. An audit of a committed
// ruleset takes the checks of that call from the ruleset and compares the rest (UnreadCalls).
type WorkflowOfflineError struct {
	Detail     string
	noToken    bool   // the audit meant to read and found no token: a call the ruleset names no check of stays refused
	unverified string // the call, when nobody reviewed its commit: the audit names it in a line of its own
}

// Error names the call and why it was not read.
func (e *WorkflowOfflineError) Error() string { return e.Detail }

// UnreadCalls lets an audit compare a committed ruleset offline, or without a forge token, although a job calls a workflow it does not read. The
// checks of such a call are those the ruleset requires under the calling job's name ("<caller> / ..."). They are the only part taken from the file:
// every other part is rendered as always and compared by ValidateRepositoryRuleset. One value serves one comparison.
type UnreadCalls struct {
	committed  []string     // status contexts the committed ruleset requires
	taken      []string     // those accepted without a comparison
	refusals   []string     // one per call not read
	unmatched  []string     // calling jobs under whose name the ruleset requires nothing
	unverified []string     // calls not read whose commit nobody reviewed
	outside    []string     // checks required under the name of a call not read in a workflow a merge queue leaves out
	unasked    []string     // one per such call
	audit      *UnreadCalls // on a probe, the value it reports to
}

// NewUnreadCalls reads the checks of the committed ruleset. A document that cannot be read requires none, and Validate then refuses it.
func NewUnreadCalls(ruleset []byte) *UnreadCalls {
	committed, err := RulesetStatusContexts(ruleset)
	if err != nil {
		return &UnreadCalls{}
	}
	return &UnreadCalls{committed: committed}
}

// WithUnreadCalls lets context discovery go on past a call it may not read offline. nil changes nothing.
func WithUnreadCalls(unread *UnreadCalls) ContextOption {
	return func(o *contextOptions) { o.unread = unread }
}

// take returns, for a call not read offline or for want of a token, the committed checks under each job that makes it; on a probe it returns none and
// reports them to the audit. Without a token, a call of a job the ruleset names no check of keeps its refusal, in a workflow a merge queue leaves out
// too. Any other error stays an error.
func (u *UnreadCalls) take(callers []string, refusal error) ([]string, error) {
	unreadable, ok := errors.AsType[*WorkflowOfflineError](refusal)
	if u == nil || !ok {
		return nil, refusal
	}
	var found, unmatched []string
	for i := 0; i < len(callers) && i < maxMatrixLegs; i++ {
		prefix := callers[i] + reusableContextSeparator
		under := slices.DeleteFunc(slices.Clone(u.committed), func(check string) bool { return !strings.HasPrefix(check, prefix) })
		if len(under) == 0 {
			unmatched = append(unmatched, callers[i])
		}
		found = appendNewContexts(found, under)
	}
	if unreadable.noToken && len(unmatched) > 0 {
		return nil, refusal
	}
	if u.audit != nil {
		u.audit.leaveOut(found, unreadable)
		return nil, nil
	}
	u.name(unreadable)
	u.refusals = appendNewContexts(u.refusals, []string{refusal.Error()})
	u.unmatched = appendNewContexts(u.unmatched, unmatched)
	u.taken = appendNewContexts(u.taken, found)
	return found, nil
}

// leaveOut names a call not read in a workflow a merge queue leaves out when nobody reviewed its commit, and records the checks the ruleset requires
// under its name, if there are any.
func (u *UnreadCalls) leaveOut(checks []string, call *WorkflowOfflineError) {
	u.name(call)
	if len(checks) == 0 {
		return
	}
	u.outside = appendNewContexts(u.outside, checks)
	u.unasked = appendNewContexts(u.unasked, []string{call.Error()})
}

// name records a call not read whose commit nobody reviewed.
func (u *UnreadCalls) name(call *WorkflowOfflineError) {
	if call.unverified != "" {
		u.unverified = appendNewContexts(u.unverified, []string{call.unverified})
	}
}

// NotVerified names the calls not read at a commit nobody reviewed, "" when there is none. It is a line of its own beside NotCompared: an offline
// audit passes such a call, and cannot tell its commit from one of a fork.
func (u *UnreadCalls) NotVerified() string {
	if u == nil || len(u.unverified) == 0 {
		return ""
	}
	return commitNotVerified + ": " + strings.Join(u.unverified, "; ")
}

// probe is for the walk over the workflows a merge queue leaves out, whose checks become findings. A call not read gives none there: the checks
// under its job's name can be those of another job of that name, or declared, and nobody can tell offline. NotCompared names them instead.
func (u *UnreadCalls) probe() *UnreadCalls {
	if u == nil {
		return nil
	}
	return &UnreadCalls{committed: u.committed, audit: u}
}

// order returns contexts in the order the ruleset lists them, followed by those it lacks. With a call not read the place of its checks in the list
// cannot be told, so the order of the file stands; the forge attaches no meaning to it. A check taken from the file is listed once, however many
// calls claim it. Any other repeated check stays repeated, and rendering refuses it as before.
func (u *UnreadCalls) order(contexts []string) []string {
	if u == nil || len(u.refusals) == 0 {
		return contexts
	}
	var once []string
	for i := 0; i < len(contexts) && i <= maxRulesetContexts; i++ {
		if !slices.Contains(u.taken, contexts[i]) || !slices.Contains(once, contexts[i]) {
			once = append(once, contexts[i])
		}
	}
	slices.SortStableFunc(once, func(a, b string) int { return cmp.Compare(u.position(a), u.position(b)) })
	return once
}

// position is the index of check in the committed ruleset, past its end for a check the file lacks.
func (u *UnreadCalls) position(check string) int {
	if i := slices.Index(u.committed, check); i >= 0 {
		return i
	}
	return len(u.committed)
}

// appendNewContexts appends to list the values it lacks. It stops one past the ruleset bound, so validateRulesetInputs still refuses an excess.
func appendNewContexts(list, values []string) []string {
	for i := 0; i < len(values) && len(list) <= maxRulesetContexts; i++ {
		if !slices.Contains(list, values[i]) {
			list = append(list, values[i])
		}
	}
	return list
}

// Validate is ValidateRepositoryRuleset for contexts discovered with WithUnreadCalls. A job whose call was not read must still have a check
// required under its name: a removed status rule would otherwise pass as one not compared.
func (u *UnreadCalls) Validate(data []byte, branch string, policy config.BranchProtectionPolicy, contexts []string) error {
	if err := ValidateRepositoryRuleset(data, branch, policy, contexts); err != nil {
		return err
	}
	if u != nil && len(u.unmatched) > 0 {
		return fmt.Errorf("%w: it requires no check under the name of %q, which calls a workflow not read offline", ErrRulesetDrift, u.unmatched)
	}
	return nil
}

// NotCompared names what the audit accepted without checking it: required checks Validate did not compare, and those a merge group may not report.
// It is "" when every call was read, and when no required check stands under the name of one that was not.
func (u *UnreadCalls) NotCompared() string {
	if u == nil {
		return ""
	}
	var gaps []string
	if len(u.refusals) > 0 {
		gaps = append(gaps, fmt.Sprintf("required checks not compared with the policy: %q (the rest of the file is compared); %s", u.taken, strings.Join(u.refusals, "; ")))
	}
	if len(u.outside) > 0 {
		gaps = append(gaps, fmt.Sprintf("not checked whether a merge group reports %q, which a workflow without that trigger may own; %s", u.outside, strings.Join(u.unasked, "; ")))
	}
	return strings.Join(gaps, "; ")
}

// workflowAuditKey scopes external lookups to one audit, including its merge queue and live checks.
type workflowAuditKey struct{}

type workflowAudit struct {
	mu          sync.Mutex
	offlineFlag string
	open        func(context.Context) (*GitHubDriver, string)
	results     map[string]calleeResult
}

type calleeResult struct {
	spec   *workflowSpec
	reason string
}

// WithWorkflowAudit shares verified callees across the checks of one audit. The opener
// supplies a driver or a refusal only when a known workflow differs from its engine pin.
// A nil opener keeps the audit offline.
func WithWorkflowAudit(ctx context.Context, open func(context.Context) (*GitHubDriver, string)) context.Context {
	if open == nil {
		return WithOfflineWorkflowAudit(ctx, "--offline")
	}
	return context.WithValue(ctx, workflowAuditKey{}, newWorkflowAudit(open))
}

// newWorkflowAudit reads through open and keeps each answer for the rest of the audit.
func newWorkflowAudit(open func(context.Context) (*GitHubDriver, string)) *workflowAudit {
	return &workflowAudit{open: open, results: make(map[string]calleeResult)}
}

// WithOfflineWorkflowAudit names the flag blocking foreign reads without opening a login.
func WithOfflineWorkflowAudit(ctx context.Context, flag string) context.Context {
	return context.WithValue(ctx, workflowAuditKey{}, &workflowAudit{offlineFlag: flag, results: make(map[string]calleeResult)})
}

// offlineWorkflowReason names the exact revision available without a forge read.
func offlineWorkflowReason(pin util.PinnedAction, reason string) string {
	entry, known := knownPinnedExternalWorkflows[pin.Action]
	if !known {
		return reason
	}
	return fmt.Sprintf("%s; only the engine pin %s (%s) can be checked offline", reason, entry.sha, entry.pinName)
}

// auditCalledWorkflows binds lookups to the discovery deadline, including committed workflows.
func auditCalledWorkflows(ctx context.Context, files []workflowFile) calledWorkflows {
	called := newCalledWorkflows(files)
	audit, ok := ctx.Value(workflowAuditKey{}).(*workflowAudit)
	if !ok {
		open := processReader.Load()
		if open == nil {
			return called
		}
		audit = newWorkflowAudit(*open)
	}
	called.offline = audit.open == nil
	called.resolve = func(pin util.PinnedAction) (*workflowSpec, string) { return audit.resolve(ctx, pin) }
	return called
}

// resolve verifies each workflow and commit once. Cache failures too, so different gates
// cannot reach different conclusions about the same call during one audit.
func (a *workflowAudit) resolve(ctx context.Context, pin util.PinnedAction) (*workflowSpec, string) {
	key := pin.Action + "@" + pin.SHA
	a.mu.Lock()
	defer a.mu.Unlock()
	if result, ok := a.results[key]; ok {
		return result.spec, result.reason
	}
	if len(a.results) >= maxExternalCallees {
		return nil, fmt.Sprintf("more than %d distinct external workflows", maxExternalCallees)
	}
	spec, reason := a.read(ctx, pin)
	a.results[key] = calleeResult{spec, reason}
	return spec, reason
}

// read checks ancestry before reading any workflow bytes at a non-engine commit.
func (a *workflowAudit) read(ctx context.Context, pin util.PinnedAction) (*workflowSpec, string) {
	if a.open == nil {
		return nil, offlineWorkflowReason(pin, "rerun without "+a.offlineFlag+" to verify this commit")
	}
	ctx, cancel := context.WithTimeout(ctx, reusableWorkflowTimeout)
	defer cancel()
	driver, reason := a.open(ctx)
	if driver == nil && reason == "" {
		return nil, "no reusable workflow reader configured"
	}
	if reason != "" {
		return nil, reason
	}
	owner, repo, _, err := externalCoordinates(pin)
	if err != nil {
		return nil, err.Error()
	}
	target := *driver
	target.SetRepository(owner, repo)
	if err := target.verifyWorkflowCommit(ctx, pin.SHA); err != nil {
		return nil, err.Error()
	}
	return fetchExternalCallee(ctx, pin, WorkflowTriggerOptions{Callees: &target})
}

// verifyWorkflowCommit uses the default branch as the base. GitHub also resolves commits
// from forks under the upstream repository path, so a successful contents read is insufficient.
func (g *GitHubDriver) verifyWorkflowCommit(ctx context.Context, sha string) error {
	metadata, err := g.getRepositoryMetadata(ctx)
	if err != nil {
		return fmt.Errorf("read the workflow repository: %w", err)
	}
	branch := metadata.DefaultBranch
	if !config.ValidBranchName(branch) {
		return fmt.Errorf("invalid default branch %q", branch)
	}
	path, err := g.repoPath("compare/" + url.PathEscape(branch) + "..." + sha + "?per_page=1")
	if err != nil {
		return err
	}
	body, status, err := g.sendRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("compare against %q: %w", branch, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("compare against %q: HTTP %d: %s", branch, status, util.BodyPreview(body))
	}
	var comparison struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &comparison); err != nil {
		return fmt.Errorf("parse comparison against %q: %w", branch, err)
	}
	if comparison.Status != "identical" && comparison.Status != "behind" {
		return fmt.Errorf("commit outside default branch %q (compare status %q); pin a commit from that branch", branch, comparison.Status)
	}
	return nil
}
