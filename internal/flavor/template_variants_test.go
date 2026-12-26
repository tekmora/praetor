// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

// The duplicate scan knows an unedited scaffold after the repository changed only because every fact a body reads has a variant
// (flavor.TemplateItem.Variants). This guard reads each shipped body and holds its variants to what it reads.

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"text/template/parse"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/templates"
)

// maxTemplateNodes bounds the walk over one parsed body (HISS-02).
const maxTemplateNodes = 4096

// unlistedFacts are the templates.Context fields no variant list can hold, since their values are free text.
var unlistedFacts = []string{"Owner", "RepoName", "UIRoutes", "UIAPIPattern"}

// factsRead returns every templates.Context field body reads, dotted, with the literals it compares that field with.
func factsRead(body string) (map[string][]string, error) {
	trees := map[string]*parse.Tree{}
	tree := parse.New("body")
	tree.Mode = parse.SkipFuncCheck
	if _, err := tree.Parse(body, templates.FileLeftDelim, templates.FileRightDelim, trees); err != nil {
		return nil, fmt.Errorf("parse the body: %w", err)
	}
	var queue []parse.Node
	for _, name := range slices.Sorted(maps.Keys(trees)) {
		queue = append(queue, trees[name].Root)
	}
	read := map[string][]string{}
	for i := 0; i < len(queue); i++ {
		if i >= maxTemplateNodes {
			return nil, errors.New("the body has more nodes than the guard reads")
		}
		children, err := visitNode(queue[i], read)
		if err != nil {
			return nil, err
		}
		queue = append(queue, children...)
	}
	return read, nil
}

// visitNode records in read what node reads and returns its children. A node kind it does not know is an error: it could hide a field.
func visitNode(node parse.Node, read map[string][]string) ([]parse.Node, error) {
	if branch := branchOf(node); branch != nil {
		return branchChildren(branch), nil
	}
	switch n := node.(type) {
	case *parse.ListNode:
		return n.Nodes, nil
	case *parse.ActionNode:
		return []parse.Node{n.Pipe}, nil
	case *parse.PipeNode:
		return commandsOf(n), nil
	case *parse.CommandNode:
		noteComparison(read, n.Args)
		return n.Args, nil
	case *parse.TemplateNode:
		return commandsOf(n.Pipe), nil
	default:
		return nil, noteLeaf(node, read)
	}
}

// branchOf returns the branch of an if, range or with node, nil for any other node.
func branchOf(node parse.Node) *parse.BranchNode {
	switch n := node.(type) {
	case *parse.IfNode:
		return &n.BranchNode
	case *parse.RangeNode:
		return &n.BranchNode
	case *parse.WithNode:
		return &n.BranchNode
	}
	return nil
}

// branchChildren returns the condition and both arms of branch.
func branchChildren(branch *parse.BranchNode) []parse.Node {
	children := []parse.Node{branch.Pipe, branch.List}
	if branch.ElseList != nil {
		children = append(children, branch.ElseList)
	}
	return children
}

// commandsOf returns the commands of pipe, none for an absent one.
func commandsOf(pipe *parse.PipeNode) []parse.Node {
	if pipe == nil {
		return nil
	}
	nodes := make([]parse.Node, 0, len(pipe.Cmds))
	for _, command := range pipe.Cmds {
		nodes = append(nodes, command)
	}
	return nodes
}

// noteLeaf records the field a leaf reads, through the dot or through the root variable. A field of any other variable, a chain and every
// kind not listed here are errors.
func noteLeaf(node parse.Node, read map[string][]string) error {
	switch n := node.(type) {
	case *parse.FieldNode:
		noteFact(read, strings.Join(n.Ident, "."))
		return nil
	case *parse.VariableNode:
		if len(n.Ident) == 1 {
			return nil
		}
		if n.Ident[0] == "$" {
			noteFact(read, strings.Join(n.Ident[1:], "."))
			return nil
		}
	case *parse.TextNode, *parse.CommentNode, *parse.IdentifierNode, *parse.StringNode, *parse.NumberNode, *parse.BoolNode, *parse.DotNode:
		return nil
	}
	return fmt.Errorf("the guard cannot tell what %q reads", node)
}

// noteFact records that field is read, keeping the literals already compared with it.
func noteFact(read map[string][]string, field string) {
	if _, known := read[field]; !known {
		read[field] = nil
	}
}

// noteComparison records the string literals an eq or ne command compares a field with.
func noteComparison(read map[string][]string, args []parse.Node) {
	if len(args) == 0 || (args[0].String() != "eq" && args[0].String() != "ne") {
		return
	}
	var fields, literals []string
	for _, arg := range args[1:] {
		switch n := arg.(type) {
		case *parse.FieldNode:
			fields = append(fields, strings.Join(n.Ident, "."))
		case *parse.StringNode:
			literals = append(literals, n.Text)
		}
	}
	for _, field := range fields {
		read[field] = append(read[field], literals...)
	}
}

// factValue prints the value of the dotted field in facts, "" for a field templates.Context does not have.
func factValue(facts templates.Context, field string) string {
	value := reflect.ValueOf(facts)
	for _, name := range strings.Split(field, ".") {
		if value.Kind() != reflect.Struct {
			return ""
		}
		value = value.FieldByName(name)
	}
	if !value.IsValid() {
		return ""
	}
	return fmt.Sprint(value.Interface())
}

// factValues returns the distinct values of fields, taken together, across variants.
func factValues(variants []templates.Context, fields ...string) []string {
	var values []string
	for _, facts := range variants {
		parts := make([]string, 0, len(fields))
		for _, field := range fields {
			parts = append(parts, factValue(facts, field))
		}
		if value := strings.Join(parts, "|"); !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	return values
}

// factFindings names what values, the variants' values of field, miss of the branches on it.
func factFindings(field string, literals, values []string) []string {
	var findings []string
	if len(values) < 2 {
		findings = append(findings, field+": no variant varies it")
	}
	for _, literal := range literals {
		if !slices.Contains(values, literal) {
			findings = append(findings, fmt.Sprintf("%s: no variant holds %q", field, literal))
		}
	}
	if len(literals) > 0 && !slices.ContainsFunc(values, func(value string) bool { return !slices.Contains(literals, value) }) {
		findings = append(findings, field+": no variant takes the else branch")
	}
	return findings
}

// unvariedFacts names what body reads that variants do not cover: a fact with one value only, a literal no variant holds, an else branch no
// variant takes, and combinations of the facts no variant holds.
func unvariedFacts(body string, variants []templates.Context) ([]string, error) {
	read, err := factsRead(body)
	if err != nil {
		return nil, err
	}
	var findings, fields []string
	combinations := 1
	for _, field := range slices.Sorted(maps.Keys(read)) {
		if slices.Contains(unlistedFacts, field) {
			continue
		}
		values := factValues(variants, field)
		findings = append(findings, factFindings(field, read[field], values)...)
		fields = append(fields, field)
		combinations *= max(len(values), 1)
	}
	if held := len(factValues(variants, fields...)); len(fields) > 1 && held < combinations {
		findings = append(findings, fmt.Sprintf("%s: %d of %d combinations", strings.Join(fields, "+"), held, combinations))
	}
	return findings, nil
}

// assertVariantsCover holds the body of each template of flv to its variants, and marks in varied the bodies that list some.
func assertVariantsCover(t *testing.T, root *os.Root, flv flavor.Flavor, varied map[string]bool) {
	t.Helper()
	for _, item := range flv.RequiredTemplates() {
		if item.Source == "" || item.Producer != "" {
			continue
		}
		body, err := root.ReadFile(path.Join("templates", item.Source))
		if err != nil {
			t.Fatal(err)
		}
		findings, err := unvariedFacts(string(body), item.Variants)
		if err != nil || len(findings) > 0 {
			t.Errorf("%s: %s (%s): %v %q", flv.Name(), item.Path, item.Source, err, findings)
		}
		if len(item.Variants) > 0 {
			varied[item.Source] = true
		}
	}
}

// TestTemplateVariantsCoverEveryFact: every shipped body of a registered flavor lists variants for each fact it reads.
func TestTemplateVariantsCoverEveryFact(t *testing.T) {
	root := openFixtureRoot(t, "../..")
	varied := map[string]bool{}
	for _, flv := range flavor.List() {
		assertVariantsCover(t, root, flv, varied)
	}
	want := []string{"flutter/analysis_options.yaml.tmpl", "go/security-go.yml.tmpl", "node/ci-node.yml.tmpl", "rust/rustfmt.toml.tmpl"}
	if got := slices.Sorted(maps.Keys(varied)); !slices.Equal(got, want) {
		t.Errorf("bodies with variants %v, want %v", got, want)
	}
}

// TestTemplateVariantGuard_Negative: a planted body that branches on a fact its variants do not cover is reported.
func TestTemplateVariantGuard_Negative(t *testing.T) {
	lints := []templates.Context{{DartLints: "lints"}, {DartLints: "flutter_lints"}}
	oneAtATime := []templates.Context{{Node: templates.NodeContext{Lint: true}}, {Node: templates.NodeContext{Build: true}}}
	for _, tc := range []struct {
		name, body, want string
		variants         []templates.Context
	}{
		{"no variants", `<% if .HasGPU %>g<% end %>`, "HasGPU: no variant varies it", nil},
		{"inside a definition", `<% define "x" %><% if .HasGPU %>g<% end %><% end %><% template "x" . %>`, "HasGPU: no variant varies it", nil},
		{"through the root variable", `<% range .UIRoutes %><% $.Runtime %><% end %>`, "Runtime: no variant varies it", nil},
		{"field the context lacks", `<% .Deno %>`, "Deno: no variant varies it", lints},
		{"new literal", `<% if eq .DartLints "very_good" %>v<% end %>`, `DartLints: no variant holds "very_good"`, lints},
		{"no else branch taken", `<% if eq .DartLints "lints" %>a<% else if eq .DartLints "flutter_lints" %>b<% else %>c<% end %>`,
			"DartLints: no variant takes the else branch", lints},
		{"one fact at a time", `<% if .Node.Lint %>l<% end %><% if .Node.Build %>b<% end %>`, "Node.Build+Node.Lint: 2 of 4 combinations", oneAtATime},
	} {
		findings, err := unvariedFacts(tc.body, tc.variants)
		if err != nil || !slices.Contains(findings, tc.want) {
			t.Errorf("%s: findings %q (%v), want %q", tc.name, findings, err, tc.want)
		}
	}
	for _, body := range []string{`<% $n := .Node %><% $n.Lint %>`, `<% (index .UIRoutes 0).Lint %>`, `<% if %>`} {
		if findings, err := unvariedFacts(body, lints); err == nil {
			t.Errorf("%s: read as %q, want an error", body, findings)
		}
	}
}

// TestTemplateVariantGuard_Boundary: free-text facts need no variant, and every combination listed leaves nothing to report.
func TestTemplateVariantGuard_Boundary(t *testing.T) {
	free := `<% .Owner %>/<% .RepoName %><% range .UIRoutes %><% . %><% end %><% printf "%q" .UIAPIPattern %>`
	if findings, err := unvariedFacts(free, nil); err != nil || len(findings) != 0 {
		t.Errorf("free text facts: %q (%v)", findings, err)
	}
	var all []templates.Context
	for flags := range 4 {
		all = append(all, templates.Context{Node: templates.NodeContext{Lint: flags&1 != 0, Build: flags&2 != 0}})
	}
	if findings, err := unvariedFacts(`<% if .Node.Lint %>l<% end %><% if .Node.Build %>b<% end %>`, all); err != nil || len(findings) != 0 {
		t.Errorf("every combination listed: %q (%v)", findings, err)
	}
}
