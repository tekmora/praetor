// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
	"regexp"
	"strings"
)

// graphToken.end skips a balanced value or selection in constant time.
type graphToken struct {
	text string
	end  int
}
type graphDocument []graphToken

var (
	graphLexeme = regexp.MustCompile(`^(?:[\s,\x{FEFF}]+|#[^\r\n]*|"""(?:\\"""|(?s:.))*?"""|"(?:\\.|[^"\\\r\n])*"|\$?[_a-zA-Z][_a-zA-Z0-9]*|-?[0-9][0-9.eE+-]*|\.\.\.|[!$():=@\[\]{}|&])`)
	graphKey    = regexp.MustCompile(`^(\w+)(?:\[(\w+)\])?(\[\])?$`)
)

// tokenizeGraph keeps comments, strings and block strings out of the name grammar.
func tokenizeGraph(source string) (graphDocument, bool) {
	var doc graphDocument
	var stack []int
	for n := 0; source != "" && n < maxForgeTextWords*4; n++ {
		token := graphLexeme.FindString(source)
		if token == "" {
			return nil, false
		}
		source = source[len(token):]
		if token[0] == '#' || strings.Trim(token, " \r\n\t,\ufeff") == "" {
			continue
		}
		i := len(doc)
		if i >= maxForgeTextWords {
			return nil, false
		}
		doc = append(doc, graphToken{token, i + 1})
		var ok bool
		stack, ok = doc.balance(i, stack)
		if !ok {
			return nil, false
		}
	}
	return doc, source == "" && len(stack) == 0 && len(doc) > 0
}

// balance pairs matching delimiters and bounds the explicit stack.
func (d graphDocument) balance(i int, stack []int) ([]int, bool) {
	token := d[i].text
	if strings.Contains("([{", token) {
		return append(stack, i), len(stack) < shellNestingLimit
	}
	if !strings.Contains(")]}", token) {
		return stack, true
	}
	if len(stack) == 0 {
		return nil, false
	}
	start := stack[len(stack)-1]
	if strings.Index("([{", d[start].text) != strings.Index(")]}", token) {
		return nil, false
	}
	d[start].end = i + 1
	return stack[:len(stack)-1], true
}

// graphqlWrites reads the selected operation, following neither node IDs nor fragments remotely.
func graphqlWrites(r ghAPIRequest, body any) []forgeWrite {
	values, ok := graphValues(r, body)
	if !ok {
		return opaqueWrites("unresolved GraphQL fields or --input")
	}
	query, known := values["query"].(string)
	if !known {
		return opaqueWrites("unresolved GraphQL query or --input")
	}
	doc, ok := tokenizeGraph(query)
	if !ok {
		return opaqueWrites("unreadable GraphQL query")
	}
	selected, named := values["operationName"].(string)
	if !named && values["operationName"] != nil {
		return opaqueWrites("unresolved GraphQL operationName")
	}
	if !r.input {
		delete(values, "query")
		delete(values, "operationName")
		return doc.operations(selected, values)
	}
	vars, valid := values["variables"].(map[string]any)
	if !valid && values["variables"] != nil {
		return opaqueWrites("unresolved GraphQL variables")
	}
	return doc.operations(selected, vars)
}

// graphValues mirrors gh's nested field syntax. With --input only the JSON envelope supplies variables.
func graphValues(r ghAPIRequest, body any) (map[string]any, bool) {
	if r.input {
		obj, ok := body.(map[string]any)
		return obj, ok
	}
	values := make(map[string]any)
	for i := 0; i < len(r.fields) && i < maxForgeTextWords; i++ {
		if !setGraphValue(values, r.fields[i]) {
			return nil, false
		}
	}
	return values, true
}

// setGraphValue accepts a scalar, an array or one named input object member.
func setGraphValue(values map[string]any, f ghAPIField) bool {
	m := graphKey.FindStringSubmatch(f.key)
	if m == nil {
		return false
	}
	key := m[1]
	if m[2] != "" {
		if _, ok := values[key]; !ok {
			values[key] = make(map[string]any)
		}
		var ok bool
		values, ok = values[key].(map[string]any)
		if !ok {
			return false
		}
		key = m[2]
	}
	var value any = f.value
	if f.indirect() {
		value = nil
	}
	if m[3] != "" {
		list, array := values[key].([]any)
		if !array && values[key] != nil {
			return false
		}
		values[key] = append(list, value)
		return true
	}
	if _, exists := values[key]; exists {
		return false
	}
	values[key] = value
	return true
}

// operations skips query selections and variable declarations as complete groups.
func (d graphDocument) operations(selected string, vars map[string]any) []forgeWrite {
	var writes []forgeWrite
	for i := 0; i < len(d) && i < maxForgeTextWords; {
		op := d[i].text
		name := ""
		if i+1 < len(d) {
			name = d[i+1].text
		}
		i = d.selectionStart(i)
		if i == len(d) {
			return opaqueWrites("incomplete GraphQL operation")
		}
		if op == "mutation" && (selected == "" || selected == name) {
			batch := d.mutations(i, vars)
			if len(writes)+len(batch) > maxForgeTextSegments {
				return opaqueWrites("GraphQL mutation bound")
			}
			writes = append(writes, batch...)
		}
		i = d[i].end
	}
	return writes
}

// selectionStart skips operation parameters, including default input objects.
func (d graphDocument) selectionStart(i int) int {
	for i < len(d) && d[i].text != "{" {
		i = d[i].end
	}
	return i
}

// mutations reads only root mutation calls. Returned fields and aliases are data.
func (d graphDocument) mutations(start int, vars map[string]any) []forgeWrite {
	var writes []forgeWrite
	for i := start + 1; i < d[start].end-1 && i < maxForgeTextWords; {
		if d[i].text == "..." {
			return opaqueWrites("GraphQL mutation fragment")
		}
		if d[i+1].text == ":" {
			i += 2
		}
		if i+1 >= len(d) || d[i+1].text != "(" {
			return opaqueWrites("unknown GraphQL mutation form")
		}
		writes = append(writes, graphWrite(d[i].text, d.mutationInput(i+1, vars)))
		i = d.afterSelection(d[i+1].end, d[start].end-1)
	}
	return writes
}

// afterSelection consumes directives and the result selection, never inspecting returned fields.
func (d graphDocument) afterSelection(i, end int) int {
	for i < end && i < maxForgeTextWords {
		token := d[i]
		i = token.end
		if token.text == "{" {
			break
		}
	}
	return i
}

// mutationInput finds the input argument by name and resolves a literal object or variable.
func (d graphDocument) mutationInput(start int, vars map[string]any) map[string]any {
	for i := start + 1; i+2 < d[start].end-1 && i < maxForgeTextWords; i = d[i+2].end {
		if d[i].text != "input" || d[i+1].text != ":" {
			continue
		}
		if d[i+2].text == "{" {
			return d.members(i+2, vars)
		}
		if input, ok := d.value(i+2, vars).(map[string]any); ok {
			return input
		}
		return nil
	}
	return nil
}

// members resolves immediate input fields. Unknown operands retain their key and a nil value.
func (d graphDocument) members(start int, vars map[string]any) map[string]any {
	result := make(map[string]any)
	for i := start + 1; i+2 < d[start].end-1 && i < maxForgeTextWords; {
		if d[i+1].text != ":" {
			return nil
		}
		key := d[i].text
		value := i + 2
		result[key] = d.value(value, vars)
		i = d[value].end
	}
	return result
}

// value handles GraphQL literals without interpreting shell syntax.
func (d graphDocument) value(i int, vars map[string]any) any {
	token := d[i].text
	if strings.HasPrefix(token, `"""`) {
		return graphBlock(token[3 : len(token)-3])
	}
	if token == "[" {
		var list []any
		for j := i + 1; j < d[i].end-1 && j < maxForgeTextWords; j = d[j].end {
			list = append(list, graphScalar(d[j].text, vars))
		}
		return list
	}
	return graphScalar(token, vars)
}

// graphScalar decodes quoted values exactly once.
func graphScalar(token string, vars map[string]any) any {
	if key, ok := strings.CutPrefix(token, "$"); ok {
		return vars[key]
	}
	var text string
	if strings.HasPrefix(token, "\"") && json.Unmarshal([]byte(token), &text) == nil {
		return text
	}
	return nil
}

// graphBlock implements GraphQL BlockStringValue indentation and blank-line trimming.
func graphBlock(raw string) string {
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n", `\"""`, `"""`).Replace(raw)
	lines := strings.Split(text, "\n")
	indent := len(raw)
	first, last := len(lines), 0
	for i := 0; i < len(lines) && i <= len(raw); i++ {
		content := strings.TrimLeft(lines[i], " \t")
		if content == "" {
			continue
		}
		first, last = min(first, i), i+1
		if i > 0 {
			indent = min(indent, len(lines[i])-len(content))
		}
	}
	if first >= last {
		return ""
	}
	for i := max(1, first); i < last && i <= len(raw); i++ {
		lines[i] = lines[i][min(indent, len(lines[i])):]
	}
	return strings.Join(lines[first:last], "\n")
}

// graphWrite applies the mutation's input schema, never an issue title or a result field.
func graphWrite(name string, input map[string]any) forgeWrite {
	w := forgeWrite{kind: "GraphQL mutation", target: ghPRTitleCall{nodeTarget: true}}
	switch name {
	case "clearLabelsFromLabelable", "removeLabelsFromLabelable", "deleteLabel", "addComment", "updateIssueComment":
		return w
	case "createLabel", "updateLabel":
		w.labelName(input["name"])
		return w
	case "createPullRequest", "updatePullRequest":
		if title, found := input["title"]; found || input == nil {
			w.titleValue(title)
		}
	case "createIssue", "updateIssue", "addLabelsToLabelable":
	default:
		w.opaque = "unknown mutation"
		w.target.titleOpaque = "unknown GraphQL mutation"
		return w
	}
	w.graphLabels(input)
	return w
}

// graphLabels keeps empty replacements inert and unresolved node IDs opaque.
func (w *forgeWrite) graphLabels(input map[string]any) {
	if input == nil {
		w.opaque = "unresolved input"
	}
	if ids, present := input["labelIds"]; present {
		if list, ok := ids.([]any); !ok || len(list) > 0 {
			w.opaque = "labelIds require node lookup"
		}
	}
	if labels, present := input["labels"]; present {
		w.labelArray(labels)
	}
}
