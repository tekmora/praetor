// Package readmegovernance owns the bounded, marker-delimited governance block that
// Praetor writes into an adopter's README. Adoption and audit share this package so the
// renderer cannot drift from the verifier.
package readmegovernance

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
	markdownassets "github.com/cordanaLLM/praetor/tools/markdownlint"
)

const (
	// Start and End delimit the only README region Praetor owns.
	Start = "<!-- praetor:readme-governance:start -->"
	End   = "<!-- praetor:readme-governance:end -->"
	// File is the repository-relative README that carries the managed block.
	File = "README.md"

	// The documentation command and the debt baseline lines are shared by
	// renderBlock and blockState, so the reader cannot drift from the renderer it reads back.
	documentationLine  = "Run `make docs-lint` to check the documentation."
	debtPendingLine    = "The project has no recorded baseline yet."
	debtRecordedLine   = "The baseline in `.standards-baseline.json` lists"
	debtRecordedSuffix = "; audit forbids growth."

	// rangeIgnoreStart and rangeIgnoreEnd are Prettier's Markdown range ignore. Without it
	// Prettier puts an empty line inside each marker, and audit reads the block as stale (#371).
	rangeIgnoreStart = "<!-- prettier-ignore-start -->"
	rangeIgnoreEnd   = "<!-- prettier-ignore-end -->"
)

var (
	// ErrMissing is returned when audit expects a managed block but none exists.
	ErrMissing = errors.New("managed README governance block is missing")
	// ErrStale is returned when the managed block or a legacy generated surface differs
	// from the current deterministic rendering.
	ErrStale = errors.New("managed README governance block is stale")
	// ErrInvalidState is returned for an impossible renderer input.
	ErrInvalidState = errors.New("README governance state is invalid")

	legacyBadge = regexp.MustCompile(`(?mi)^\[!\[HISS(?:-16)?[[:space:]]+(?:Compliant|Adopted)\]\(https://img\.shields\.io/badge/Standards-HISS(?:--16)?%20(?:Compliant|Adopted)(?:%20\([0-9]+%20baselined\))?-(?:brightgreen|yellow)\)\]\([^\r\n]+\)[[:space:]]*\r?\n?`)
	customBadge = regexp.MustCompile(`(?mi)^.*\[!\[[^\]]*HISS[^\]]*\]\(https://img\.shields\.io/badge/[^\r\n]*HISS[^\r\n]*\).*$`)
)

const legacyGovernanceCurrent = `

## Standards & Governance

This repository conforms to the High-Integrity Systems Standard (HISS)
and modernized NASA JPL Power-of-10 rules.

| Gate | Command | Description |
| :--- | :--- | :--- |
| **Verification** | ` + "`make verify-all`" + ` | Runs full audit, test suite, and context integrity check |
| **HISS Audit** | ` + "`praetorctl audit`" + ` | Enforces zero technical debt regression against baseline |
| **Context Sync** | ` + "`praetorctl compile-context`" + ` | Transpiles canonical ` + "`AGENTS.md`" + ` to all AI targets |
`

const legacyGovernanceHISS16 = `

## Standards & Governance

This repository conforms to High-Integrity Systems Standards (HISS-16)
and modernized NASA JPL Power-of-10 rules.

| Gate | Command | Description |
| :--- | :--- | :--- |
| **Verification** | ` + "`make verify-all`" + ` | Runs full audit, test suite, and context integrity check |
| **HISS Audit** | ` + "`standardsctl audit`" + ` | Enforces zero technical debt regression against baseline |
| **Context Sync** | ` + "`standardsctl compile-context`" + ` | Transpiles canonical ` + "`AGENTS.md`" + ` to all AI targets |
`

// State is the durable evidence adoption can truthfully render. A baseline is a debt
// anchor, not proof that the repository's full verification gate passed.
//
// The block never links a repository-relative path, because a documentation portal that
// includes the README resolves such a link against its own pages and a strict MkDocs build
// aborts on it (#506). Every link is absolute and names RepositoryOwner/RepositoryName, the
// repository the manifest declares (a fork's manifest names the fork):
//
//   - The HISS badge links AGENTS.md on the default branch only when RepositoryHost is a
//     forge whose file URL shape is known (agentsLinkFormats). A manifest identity does not
//     say which forge hosts it, so the host comes from the origin remote adoption reads, and
//     the block records it in the link: audit and RecordedState read it back (LinkedHost).
//     Any other host, or no host, renders the badge unlinked.
//   - The documentation contract's badge links the workflow runs on GitHub, where its
//     workflow runs, and requires the identity.
type State struct {
	BaselineKnown        bool
	LegacyDebtCount      int
	DocumentationEnabled bool
	RepositoryOwner      string
	RepositoryName       string
	// RepositoryHost is the lower-case host of the forge that serves RepositoryOwner/
	// RepositoryName, as the origin remote names it; empty when unknown.
	RepositoryHost string
	// RangeIgnore keeps a formatter out of the block. Adoption sets it where Prettier runs;
	// audit and `docs readme` read it back from content (RangeIgnored).
	RangeIgnore bool
}

// Reconcile moves or adds one current footer after the adopter's content. Only badges
// outside the old block can suppress the managed HISS badge.
func Reconcile(content string, state State) (string, bool, error) {
	if err := validateState(state); err != nil {
		return "", false, err
	}
	original := content
	content, crlf, err := util.NormalizeLineEndingsStrict(content)
	if err != nil {
		return "", false, fmt.Errorf("README line endings are inconsistent: %w", err)
	}
	first, last, err := util.FindMarkedBlock(content, Start, End)
	if err != nil {
		return "", false, fmt.Errorf("README governance markers: %w", err)
	}
	if first >= 0 {
		content = withoutManagedBlock(content, first, last)
	}
	cleaned := stripLegacyGenerated(content)
	out := insertManagedBlock(cleaned, renderBlock(state, customBadge.MatchString(cleaned)))
	// The footer must still be discoverable within the scan budget and outside code fences.
	start, _, err := util.FindMarkedBlock(out, Start, End)
	if err != nil {
		return "", false, fmt.Errorf("render README governance markers: %w", err)
	}
	if start < 0 {
		return "", false, fmt.Errorf("README governance markers inside an unclosed code fence: %w", ErrMissing)
	}
	out = util.RestoreLineEndings(out, crlf)
	return out, out != original, nil
}

// Verify accepts only the exact output Reconcile would produce for state.
func Verify(content string, state State) error {
	normalized, _, err := util.NormalizeLineEndingsStrict(content)
	if err != nil {
		return fmt.Errorf("README line endings are inconsistent: %w", err)
	}
	first, _, err := util.FindMarkedBlock(normalized, Start, End)
	if err != nil {
		return fmt.Errorf("README governance markers: %w", err)
	}
	if first < 0 {
		return ErrMissing
	}
	out, changed, err := Reconcile(content, state)
	if err != nil {
		return err
	}
	if changed || out != content {
		return ErrStale
	}
	return nil
}

// withoutManagedBlock removes a validated span from LF text. Drop one following blank
// separator at the top or between two separators, preserving all other lines verbatim.
func withoutManagedBlock(content string, first, last int) string {
	lines := strings.Split(content, "\n")
	tail := lines[last+1:]
	if len(tail) > 1 && tail[0] == "" && (first == 0 || lines[first-1] == "") {
		tail = tail[1:]
	}
	return strings.Join(append(lines[:first], tail...), "\n")
}

func stripLegacyGenerated(content string) string {
	content = legacyBadge.ReplaceAllString(content, "")
	for _, legacy := range []string{legacyGovernanceCurrent, legacyGovernanceHISS16} {
		content = strings.ReplaceAll(content, strings.Trim(legacy, "\n"), "")
	}
	return content
}

// Reference labels of the block's badge links. Markdown reference labels are document-wide,
// so the prefix keeps them apart from the adopter's own.
const (
	hissBadgeRef    = "praetor-hiss-badge"
	hissAgentsRef   = "praetor-hiss-agents"
	docsBadgeRef    = "praetor-docs-badge"
	docsWorkflowRef = "praetor-docs-runs"
	// hissBadgeImage is the HISS badge's image. renderHISSBadge links it as hissBadgeLink
	// when the forge that hosts the repository is known.
	hissBadgeImage = "![HISS Adopted][" + hissBadgeRef + "]"
	hissBadgeLink  = "[" + hissBadgeImage + "][" + hissAgentsRef + "]"
)

// renderBlock renders the managed block so every line passes markdownlint's MD013 at its
// default 80 columns, tables and strict mode included, for any repository identity: the
// badges are reference-style images whose URLs sit in link reference definitions, which MD013
// always exempts, and the prose is wrapped by hand. Plain paragraphs avoid conflicts
// with the README's list marker style under MD004.
func renderBlock(state State, customHISSBadge bool) string {
	body := renderBody(state, customHISSBadge)
	if state.RangeIgnore {
		body = append(append([]string{rangeIgnoreStart}, body...), rangeIgnoreEnd)
	}
	return strings.Join(append(append([]string{Start}, body...), End), "\n")
}

// renderBody pairs the project's badges with local checks and the recorded baseline.
func renderBody(state State, customHISSBadge bool) []string {
	var lines, definitions []string
	if !customHISSBadge {
		badge, links := renderHISSBadge(state)
		lines = append(lines, badge)
		definitions = append(definitions, links...)
	}
	if state.DocumentationEnabled {
		badge, links := renderDocumentationBadge(state)
		lines = append(lines, badge)
		definitions = append(definitions, links...)
	}
	if len(lines) > 0 {
		lines = append(lines, "")
	}
	lines = append(lines, "Praetor manages this repository's checks. Run `make verify-all` locally.")
	if state.DocumentationEnabled {
		lines = append(lines, documentationLine)
	}
	lines = append(lines, "")
	lines = append(lines, baselineParagraph(state)...)
	if len(definitions) > 0 {
		lines = append(append(lines, ""), definitions...)
	}
	return lines
}

// RangeIgnored reports whether content's managed block opens with the range ignore. Content
// without a readable block reports false.
func RangeIgnored(content string) bool {
	lines, managed, err := blockBody(content)
	return err == nil && managed && rangeIgnored(lines)
}

// rangeIgnored is RangeIgnored over the lines between the block's markers.
func rangeIgnored(lines []string) bool {
	return len(lines) > 0 && lines[0] == rangeIgnoreStart
}

func validateState(state State) error {
	if state.LegacyDebtCount < 0 {
		return fmt.Errorf("%w: negative legacy debt count", ErrInvalidState)
	}
	if !state.DocumentationEnabled {
		return nil
	}
	if err := util.ValidateGitHubRepositoryIdentity(state.RepositoryOwner, state.RepositoryName); err != nil {
		return fmt.Errorf("%w: documentation badge identity: %w", ErrInvalidState, err)
	}
	return nil
}

// agentsLinkFormats are the forges whose URL of a file on the default branch is known, by
// the host an origin remote names, each a format of owner and name. Every shape names the
// default branch HEAD, so the link needs no branch name and follows a renamed default
// branch: GitHub serves blob/HEAD and GitLab /-/blob/HEAD from the default branch, and
// Gitea and Forgejo resolve the branch HEAD to it (getRefName in their
// services/context/repo.go). A host name does not say which software a self-hosted instance
// runs, so only these public instances are known; any other host renders the badge unlinked.
var agentsLinkFormats = []struct{ host, format string }{
	{"github.com", "https://github.com/%s/%s/blob/HEAD/AGENTS.md"},
	{"gitlab.com", "https://gitlab.com/%s/%s/-/blob/HEAD/AGENTS.md"},
	{"codeberg.org", "https://codeberg.org/%s/%s/src/branch/HEAD/AGENTS.md"},
	{"gitea.com", "https://gitea.com/%s/%s/src/branch/HEAD/AGENTS.md"},
}

// agentsURL returns the URL of AGENTS.md on the default branch of owner/name at host, or ""
// when host is not in agentsLinkFormats or owner/name is not a pair
// util.ValidateGitHubRepositoryIdentity accepts, the check that keeps both safe in a URL path
// and a Markdown link.
func agentsURL(host, owner, name string) string {
	if util.ValidateGitHubRepositoryIdentity(owner, name) != nil {
		return ""
	}
	for index := 0; index < len(agentsLinkFormats); index++ {
		if agentsLinkFormats[index].host == host {
			return fmt.Sprintf(agentsLinkFormats[index].format, owner, name)
		}
	}
	return ""
}

// agentsDefinition is the reference definition of the HISS badge's AGENTS.md link.
func agentsDefinition(url string) string {
	return "[" + hissAgentsRef + "]: " + url
}

// renderHISSBadge returns the HISS badge line and its reference definitions: the image,
// linked to AGENTS.md on the repository's default branch when agentsURL knows the forge
// (State), else unlinked.
func renderHISSBadge(state State) (string, []string) {
	image := "[" + hissBadgeRef + "]: " + hissBadgeURL(state)
	link := agentsURL(state.RepositoryHost, state.RepositoryOwner, state.RepositoryName)
	if link == "" {
		return hissBadgeImage, []string{image}
	}
	return hissBadgeLink, []string{image, agentsDefinition(link)}
}

// LinkedHost returns the host whose AGENTS.md link for owner/name content's managed block
// carries, or "" when the block carries none, content has no readable block, or its link is
// not exactly one agentsURL renders for owner/name. The host is the one fact the block
// records that the manifest does not: adoption reads it from the origin remote, and audit
// reads it back here, so audit stays a function of the checkout's content. A link into
// another repository or onto an unknown host reads as none, and the block then verifies as
// stale.
func LinkedHost(content, owner, name string) string {
	lines, managed, err := blockBody(content)
	if err != nil || !managed {
		return ""
	}
	return linkedHost(lines, owner, name)
}

// linkedHost is LinkedHost over the lines between the block's markers.
func linkedHost(lines []string, owner, name string) string {
	for index := 0; index < len(agentsLinkFormats); index++ {
		host := agentsLinkFormats[index].host
		if link := agentsURL(host, owner, name); link != "" && slices.Contains(lines, agentsDefinition(link)) {
			return host
		}
	}
	return ""
}

// renderDocumentationBadge returns the documentation gate's badge line and the reference
// definitions of its image and of the workflow's runs page.
func renderDocumentationBadge(state State) (string, []string) {
	workflow := path.Base(markdownassets.WorkflowFile)
	workflowURL := fmt.Sprintf("https://github.com/%s/%s/actions/workflows/%s",
		state.RepositoryOwner, state.RepositoryName, workflow)
	badge := fmt.Sprintf("[![%s][%s]][%s]", markdownassets.StatusContext, docsBadgeRef, docsWorkflowRef)
	return badge, []string{
		"[" + docsBadgeRef + "]: " + workflowURL + "/badge.svg",
		"[" + docsWorkflowRef + "]: " + workflowURL,
	}
}

func hissBadgeURL(state State) string {
	switch {
	case !state.BaselineKnown:
		return "https://img.shields.io/badge/Standards-HISS%20Adopted%20(baseline%20pending)-yellow"
	case state.LegacyDebtCount > 0:
		return fmt.Sprintf("https://img.shields.io/badge/Standards-HISS%%20Adopted%%20(%d%%20baselined)-yellow", state.LegacyDebtCount)
	default:
		return "https://img.shields.io/badge/Standards-HISS%20Adopted-blue"
	}
}

// baselineParagraph is the debt baseline's paragraph, its count on a line of its own so any
// count fits in 80 columns.
func baselineParagraph(state State) []string {
	if !state.BaselineKnown {
		return []string{debtPendingLine}
	}
	count := fmt.Sprintf("%d recorded infractions", state.LegacyDebtCount)
	if state.LegacyDebtCount == 1 {
		count = "1 recorded infraction"
	}
	return []string{debtRecordedLine, count + debtRecordedSuffix}
}

// insertManagedBlock adds only the line breaks needed to separate the footer from LF text.
func insertManagedBlock(content, block string) string {
	separator := "\n\n"
	switch {
	case content == "" || strings.HasSuffix(content, "\n\n"):
		separator = ""
	case strings.HasSuffix(content, "\n"):
		separator = "\n"
	}
	return content + separator + block + "\n"
}

// StripBlock removes the managed block and its adjacent blank separator. Content
// without a valid managed block is returned unchanged.
func StripBlock(content string) string {
	normalized, crlf, err := util.NormalizeLineEndingsStrict(content)
	if err != nil {
		return content
	}
	first, last, err := util.FindMarkedBlock(normalized, Start, End)
	if err != nil || first < 0 {
		return content
	}
	out := withoutManagedBlock(normalized, first, last)
	if strings.HasSuffix(normalized, End+"\n") && strings.HasSuffix(out, "\n\n") {
		out = strings.TrimSuffix(out, "\n")
	}
	return util.RestoreLineEndings(out, crlf)
}
