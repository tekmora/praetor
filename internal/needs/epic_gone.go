// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package needs

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// An issue of an epic that was deleted on the forge is created again under a new number, and the lines an earlier publish wrote still name the
// old one. A line in the very form chainChildTask or childTaskLine writes, outside code blocks and raw HTML, gets the new number. Another line
// that this program reads as a reference stays as a person left it, and the publish ends with an error that names the number: a task item that
// begins with an issue (forge.ParseTaskItems), an issue behind Depends-On (forge.ParseIssueDependencies), and a line that begins as the backlink
// does. Other words of a person are not searched for numbers.

// errStaleReference is the error for a line that names an issue the forge no longer has. The publish goes on and returns it at its end.
var errStaleReference = errors.New("a reference is out of date")

// generatedTaskLine is the line childTaskLine writes for one child.
var generatedTaskLine = regexp.MustCompile(`^- \[[ x]\] #([1-9]\d*)[ \t\r]*$`)

// anyBacklink is a line that names the epic of a task, with whatever a person wrote behind the number. generatedBacklink takes the parts of a line
// of epicBacklink: the number, and the address of the issue up to its own number. writtenBacklink says whether it is one.
var (
	anyBacklink       = regexp.MustCompile(`^\*Part of Epic #(\d+)`)
	generatedBacklink = regexp.MustCompile(`^\*Part of Epic #(\d+)(?: \((https?://[^\s()]+/issues/)(\d+)\))?\*$`)
	dependencyTag     = regexp.MustCompile(`(?i)depends-on:`)
	numberSign        = regexp.MustCompile(`#\d`)
	generatedTag      = "Depends-On: "
)

// maxGoneLookups bounds the issues one body names beside those of the epic that are looked up on the forge.
const maxGoneLookups = 100

// issueGone reports whether the forge has no issue of that number for this token. A pull request and an issue that is reached under another
// number are not gone.
func issueGone(ctx context.Context, f forge.Forge, batch *forge.IssueBatch, number int) (bool, error) {
	if batch.Listed(number) {
		return false, nil
	}
	_, err := f.GetIssue(ctx, number)
	switch {
	case err == nil, errors.Is(err, forge.ErrNotAnIssue):
		return false, nil
	case errors.Is(err, forge.ErrIssueGone):
		return true, nil
	}
	return false, fmt.Errorf("look up the issue #%d that an earlier publish named: %w", number, err)
}

// goneIssues returns the issues in numbers that the forge no longer has.
func goneIssues(ctx context.Context, f forge.Forge, batch *forge.IssueBatch, numbers []int) (map[int]bool, error) {
	if len(numbers) > maxGoneLookups {
		return nil, fmt.Errorf("%w: its text names %d issues beside its own epic and the task before it, more than the %d a publish looks up",
			errStaleReference, len(numbers), maxGoneLookups)
	}
	gone := make(map[int]bool)
	for _, number := range numbers {
		is, err := issueGone(ctx, f, batch, number)
		if err != nil {
			return nil, err
		}
		if is {
			gone[number] = true
		}
	}
	return gone, nil
}

// goneLeft fails when numbers, the issues a body names, still hold one in gone.
func goneLeft(numbers []int, gone map[int]bool) error {
	var left []string
	for _, number := range numbers {
		if gone[number] {
			left = append(left, "#"+strconv.Itoa(number))
		}
	}
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("%w: its text names %s, which the forge no longer has: correct or remove the line", errStaleReference, strings.Join(left, ", "))
}

// issueNumber reads the digits of an issue number, 0 for anything else.
func issueNumber(digits string) int {
	number, err := strconv.ParseUint(digits, 10, 31)
	if err != nil {
		return 0
	}
	return int(number)
}

// bodyLines are the lines of an issue body.
type bodyLines []string

// at returns line i without the blanks at its end, and "" where there is none.
func (b bodyLines) at(i int) string {
	if i < 0 || i >= len(b) {
		return ""
	}
	return strings.TrimRight(b[i], " \t\r")
}

// set replaces line i and keeps its line ending.
func (b bodyLines) set(i int, text string) {
	if strings.HasSuffix(b[i], "\r") {
		text += "\r"
	}
	b[i] = text
}

// taskPlace is where a published task stands now: the repository, the address of its issues up to the number, the epic and the task before it,
// 0 for the first one.
type taskPlace struct {
	repo     string
	address  string
	parent   *forge.IssueUpsertResult
	previous int
}

// dependencyLine is how a task names the task before it, up to the number.
func (p taskPlace) dependencyLine() string { return generatedTag + p.repo + "#" }

// shortened returns line with #N in place of the full or the last name of the epic's repository before an issue number. The parsers of references
// take neither a name of more than two parts nor each last name, and what they do not take would be left without a word.
func (p taskPlace) shortened(line string) string {
	if !numberSign.MatchString(line) {
		return line // most lines: the pattern of the name is not built for them
	}
	own := regexp.MustCompile(`(?i)(^|[\s,:])(?:` + regexp.QuoteMeta(p.repo) + `|` + regexp.QuoteMeta(path.Base(p.repo)) + `)(#\d)`)
	return own.ReplaceAllString(line, "$1$2")
}

// addressName returns the name of the repository in the address of an issue up to its number, in small letters. GitHub creates an issue with the
// address of its API and lists it with the one of its pages, and the owner in both changes when a repository moves. The name is in all of them.
func addressName(address string) string {
	folder, _, _ := strings.Cut(strings.TrimSuffix(address, "/"), "?")
	folder = strings.TrimSuffix(strings.TrimSuffix(folder, "/issues"), "/-")
	return strings.ToLower(path.Base(folder))
}

// writtenBacklink returns the parts of generatedBacklink for a line that epicBacklink writes for them again, sign by sign, and nil for another.
func writtenBacklink(line string) []string {
	m := generatedBacklink.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	written := epicBacklink(&forge.IssueUpsertResult{IssueResponse: forge.IssueResponse{Number: issueNumber(m[1]), URL: m[2] + m[3]}})
	if written != line {
		return nil
	}
	return m
}

// epicOf returns the epic a line names, 0 for none, and whether the line is the one epicBacklink wrote. A line with the address of a repository
// of another name is not about it. Where the address of the own issues is not known, a line with one was not written by this program as far as
// it can tell.
func (p taskPlace) epicOf(line string) (int, bool) {
	m := anyBacklink.FindStringSubmatch(line)
	if m == nil {
		return 0, false
	}
	exact := writtenBacklink(line)
	if exact == nil {
		return issueNumber(m[1]), false
	}
	if exact[2] != "" && p.address != "" && addressName(exact[2]) != addressName(p.address) {
		return 0, false
	}
	return issueNumber(m[1]), exact[3] == "" || (p.address != "" && exact[3] == exact[1])
}

// previousOf returns the task before that a line names in the form chainChildTask writes, 0 for none. Letter case makes no difference in the name
// of the repository, as in epicKey.
func (p taskPlace) previousOf(line string) int {
	prefix := p.dependencyLine()
	if !strings.HasPrefix(line, generatedTag) || len(line) <= len(prefix) || !strings.EqualFold(line[:len(prefix)], prefix) {
		return 0
	}
	number := issueNumber(line[len(prefix):])
	if strconv.Itoa(number) != line[len(prefix):] {
		return 0
	}
	return number
}

// owns reports whether ref names an issue of the epic's repository.
func (p taskPlace) owns(ref forge.IssueRef) bool {
	name := strings.TrimPrefix(ref.Owner+"/"+ref.Repo, "/")
	return name == "" || strings.EqualFold(name, p.repo) || (ref.Owner == "" && strings.EqualFold(name, path.Base(p.repo)))
}

// dependenciesOf returns the issues of the epic's repository that a line names behind Depends-On, a list with commas included. It reads the
// whole list: goneIssues refuses a long one, and it can only count what it is given.
func (p taskPlace) dependenciesOf(line string) (numbers []int) {
	line = p.shortened(line)
	at := dependencyTag.FindStringIndex(line)
	if at == nil {
		return nil
	}
	for _, part := range strings.Split(line[at[1]:], ",") {
		for _, ref := range forge.ParseIssueDependencies("Depends-On:" + part) {
			if p.owns(ref) {
				numbers = append(numbers, ref.Number)
			}
		}
	}
	return numbers
}

// named returns the issues that body names as the epic or as a dependency, in any form the program reads, without the ones that are right.
func (p taskPlace) named(body string) []int {
	var numbers []int
	lines := bodyLines(strings.Split(body, "\n"))
	for _, i := range forge.PlainLines(body) {
		epic, _ := p.epicOf(lines.at(i))
		for _, number := range append(p.dependenciesOf(lines.at(i)), epic) {
			if number > 0 && number != p.parent.Number && number != p.previous && !slices.Contains(numbers, number) {
				numbers = append(numbers, number)
			}
		}
	}
	return numbers
}

// repaired returns body with the present numbers in place of the ones in gone, in the last end that chainChildTask wrote.
func (p taskPlace) repaired(body string, gone map[int]bool) string {
	lines, plain, end := bodyLines(strings.Split(body, "\n")), forge.PlainLines(body), -1
	for _, i := range plain {
		if writtenBacklink(lines.at(i)) != nil && lines.at(i-1) == "---" {
			end = i
		}
	}
	if end < 0 {
		return body
	}
	if epic, generated := p.epicOf(lines.at(end)); generated && gone[epic] {
		lines.set(end, epicBacklink(p.parent))
	}
	if gone[p.previousOf(lines.at(end-3))] && lines.at(end-2) == "" && p.previous != 0 && slices.Contains(plain, end-3) {
		lines.set(end-3, p.dependencyLine()+strconv.Itoa(p.previous))
	}
	return strings.Join(lines, "\n")
}

// repairReferences writes the present numbers into an existing task that names an issue that is gone, and fails with errStaleReference for a line
// it leaves alone.
func repairReferences(ctx context.Context, f forge.Forge, batch *forge.IssueBatch, spec forge.IssueSpec, child *forge.IssueUpsertResult,
	place taskPlace) error {
	current, found, err := batch.Existing(spec)
	if err != nil || !found {
		return err
	}
	gone, err := goneIssues(ctx, f, batch, place.named(current.Body))
	if err != nil || len(gone) == 0 {
		return err
	}
	fresh, err := f.GetIssue(ctx, child.Number)
	if err != nil {
		return err
	}
	body := place.repaired(fresh.Body, gone)
	if body != fresh.Body {
		if err := f.EditIssueBody(ctx, child.Number, body); err != nil {
			return err
		}
		child.Outcome = forge.IssueUpdated
	}
	return goneLeft(place.named(body), gone)
}

// childNumbers returns the issues of the epic's repository that the task items of body begin with, each once and in order.
func (p taskPlace) childNumbers(body string) []int {
	var numbers []int
	lines := strings.Split(body, "\n")
	for _, i := range forge.PlainLines(body) {
		items, _ := forge.ParseTaskItems(p.shortened(lines[i]))
		for _, item := range items {
			if p.owns(item.Ref) && !slices.Contains(numbers, item.Ref.Number) {
				numbers = append(numbers, item.Ref.Number)
			}
		}
	}
	return numbers
}

// goneChildren returns the issues that task items of body begin with, that are no child of links and that the forge no longer has.
func (p taskPlace) goneChildren(ctx context.Context, f forge.Forge, batch *forge.IssueBatch, body string, links []epicChildLink) (map[int]bool, error) {
	return goneIssues(ctx, f, batch, slices.DeleteFunc(p.childNumbers(body), func(number int) bool {
		return slices.ContainsFunc(links, func(link epicChildLink) bool { return link.number == number })
	}))
}

// replaceGoneLines gives the generated line of each issue in gone to the next child of links that the body does not name yet, and notes that
// child in named. Tasks are written in their order, so the first line that lost its issue is the one of the first task that is new. A line that
// namedChildren does not count, since it takes another line for the start of a code block, is left to the error: its child would be listed again.
func replaceGoneLines(body string, links []epicChildLink, named, gone map[int]bool) string {
	lines := bodyLines(strings.Split(body, "\n"))
	counted := make(map[int]bool)
	eachTaskReaderLine(lines, func(i int) { counted[i] = true })
	for _, i := range forge.PlainLines(body) {
		m := generatedTaskLine.FindStringSubmatch(lines[i])
		next := slices.IndexFunc(links, func(link epicChildLink) bool { return !named[link.number] })
		if m == nil || !counted[i] || !gone[issueNumber(m[1])] || next < 0 {
			continue
		}
		lines.set(i, childTaskLine(links[next], false))
		named[links[next].number] = true
	}
	return strings.Join(lines, "\n")
}
