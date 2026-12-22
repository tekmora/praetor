// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	labelEndpoint = regexp.MustCompile(`(?i)^/?repos/([^/]+/[^/]+)/(labels|(?:issues|pulls)(?:/[^/]+(?:/labels)?)?)/?$`)
	labelMutation = regexp.MustCompile(`\b(?:addLabelsToLabelable|createLabel)\b`)
)

// apiLabelWrite checks the method and path selected by the shared gh api scanner.
func apiLabelWrite(request ghAPIRequest) labelWrite {
	if !request.writes() || request.method == "DELETE" {
		return labelWrite{}
	}
	path, _, _ := strings.Cut(request.endpoint, "?")
	if strings.TrimPrefix(path, "/") == "graphql" {
		return graphqlLabelWrite(request)
	}
	match := labelEndpoint.FindStringSubmatch(path)
	if match == nil {
		return labelWrite{}
	}
	resource := strings.ToLower(match[2])
	w := labelWrite{target: ghPRTitleCall{repo: match[1], repoRaw: match[1]}}
	definition := resource == "labels"
	w.opaque = request.input && (definition || strings.HasSuffix(resource, "/labels"))
	for i := 0; i < len(request.fields) && i < maxForgeTextWords; i++ {
		f := request.fields[i]
		if f.labelField(definition) {
			w.addAPIField(f)
		}
	}
	return w
}

// graphqlLabelWrite treats node IDs as opaque without fetching data from the forge.
func graphqlLabelWrite(request ghAPIRequest) labelWrite {
	query, _, err := request.literalField("query")
	adds := prTitleMutation.MatchString(query) && labelMutation.MatchString(query)
	return labelWrite{target: ghPRTitleCall{nodeTarget: true}, opaque: err != nil || adds}
}

// labelField separates label definitions from issue payloads.
func (f ghAPIField) labelField(definition bool) bool {
	if definition {
		return f.key == "name"
	}
	return f.key == "labels[]" || f.key == "labels" || f.key == "labels[][name]"
}

// addAPIField treats file references, placeholders and shell expansions as opaque.
func (w *labelWrite) addAPIField(f ghAPIField) {
	if f.indirect() || strings.ContainsAny(f.value, "$`") {
		w.opaque = true
		return
	}
	if f.key == "labels" {
		w.addJSONLabels(json.RawMessage(f.value))
		return
	}
	w.names = append(w.names, f.value)
}

// addJSONLabels accepts a label array or a comma-separated scalar, without following references.
func (w *labelWrite) addJSONLabels(raw json.RawMessage) {
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "[") {
		var names []string
		if json.Unmarshal(raw, &names) != nil || len(names) > maxForgeTextWords {
			w.opaque = true
			return
		}
		w.names = append(w.names, names...)
	} else {
		w.addList(text)
	}
}

// ForgeWriteToolPattern matches explicit write names. The first capture identifies
// issue and pull request tools, where "name" is not a label definition.
// Keep the common subset of JavaScript, Rust regex and Go regexp.
const ForgeWriteToolPattern = `(?:((?:create|update|edit|write)_(?:issue|pull_request)|(?:issue|pull_request)_write)|` +
	`labels?_(?:write|create|pr|issue)|(?:issue|pull_request)_(?:add|set)_labels?|` +
	`(?:add|set|replace|update|create|write)_(?:(?:issue|pr|pull_request)_)?labels?(?:_(?:to|on|for)_(?:issue|pr|pull_request))?)`

// forgeWriteMatcher also routes method-based label tools. Their short names need
// an unambiguous separator so the last word of get_label cannot select a row.
func forgeWriteMatcher(prefix, methodPrefix string) string {
	return `(?:` + methodPrefix + `labels?|` + prefix + ForgeWriteToolPattern + `)$`
}

var forgeWriteName = regexp.MustCompile(forgeWriteMatcher(`(?:^|[_.:/-])`, `(?:^|__|[.:/]|^mcp_[^_]+_)`))

// forgeToolInput decodes only native forge operands, never text embedded in bodies.
type forgeToolInput struct {
	Title    json.RawMessage `json:"title"`
	Method   string          `json:"method"`
	Action   string          `json:"action"`
	Owner    string          `json:"owner"`
	Repo     string          `json:"repo"`
	FullName string          `json:"repository_full_name"`
	Name     string          `json:"name"`
	Label    string          `json:"label"`
	Labels   json.RawMessage `json:"labels"`
}

// forgeWriteInput classifies structured operands for both pre-tool guards.
func forgeWriteInput(c Canonical) (forgeToolInput, string, bool) {
	tool := strings.ToLower(c.Tool)
	match := forgeWriteName.FindStringSubmatch(tool)
	if match == nil {
		return forgeToolInput{}, "", false
	}
	var input forgeToolInput
	if json.Unmarshal(c.ToolInput, &input) != nil || input.nonAdding() {
		return forgeToolInput{}, "", false
	}
	return input, match[1], true
}

// toolLabelWrite recognises label definitions and issue writes carrying label arguments.
func toolLabelWrite(c Canonical) labelWrite {
	input, issue, ok := forgeWriteInput(c)
	if !ok {
		return labelWrite{}
	}
	w := labelWrite{target: input.target()}
	if issue == "" && input.Name != "" {
		w.names = append(w.names, input.Name)
	}
	if input.Label != "" {
		w.names = append(w.names, input.Label)
	}
	w.addToolLabels(input.Labels)
	return w
}

// addToolLabels keeps an absent field and an empty replacement list inert.
func (w *labelWrite) addToolLabels(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var value string
	if json.Unmarshal(raw, &value) == nil {
		w.addList(value)
	} else if strings.HasPrefix(string(raw), "[") {
		w.addJSONLabels(raw)
	} else {
		w.opaque = true
	}
}

// target uses only explicit MCP coordinates. The tool can target a different checkout.
func (in forgeToolInput) target() ghPRTitleCall {
	if in.FullName != "" {
		return ghPRTitleCall{repo: in.FullName, repoRaw: in.FullName}
	}
	if in.Owner == "" || in.Repo == "" {
		return ghPRTitleCall{nodeTarget: true}
	}
	repo := in.Owner + "/" + in.Repo
	return ghPRTitleCall{repo: repo, repoRaw: repo}
}

// nonAdding exempts read and deletion methods of multi-purpose tools.
func (in forgeToolInput) nonAdding() bool {
	for _, op := range [...]string{in.Method, in.Action} {
		switch strings.ToLower(op) {
		case "get", "read", "list", "delete", "remove", "remove_labels", "remove_label":
			return true
		}
	}
	return false
}
