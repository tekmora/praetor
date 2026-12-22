// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	prTitleEndpoint    = regexp.MustCompile(`(?i)^/?repos/([^/]+/[^/]+)/(pulls(?:/[0-9]+)?|issues/[0-9]+)/?$`)
	prTitleMutation    = regexp.MustCompile(`\bmutation\b`)
	prTitlePlaceholder = regexp.MustCompile(`\{(?:owner|repo|branch)\}`)
	prTitleInput       = regexp.MustCompile(`\btitle\s*:\s*("(?:[^"\\]|\\.)*"|\$[_A-Za-z][_A-Za-z0-9]*)`)
)

// apiPRTitleCall takes the repository from the REST path, never the caller's checkout.
func apiPRTitleCall(args []string) (ghPRTitleCall, error) {
	request := scanGHAPIArgs(args)
	if !request.writes() {
		return ghPRTitleCall{}, nil
	}
	path, _, _ := strings.Cut(request.endpoint, "?")
	if path == "graphql" {
		return graphqlPRTitleCall(request)
	}
	match := prTitleEndpoint.FindStringSubmatch(path)
	if match == nil {
		return ghPRTitleCall{}, nil
	}
	if request.input {
		return ghPRTitleCall{}, fmt.Errorf("cannot inspect gh api input")
	}
	title, found, err := request.literalField("title")
	if err != nil || !found {
		return ghPRTitleCall{}, err
	}
	if strings.EqualFold(match[2], "pulls") {
		return ghPRTitleCall{}, fmt.Errorf("gh api title write requires a numbered endpoint")
	}
	return ghPRTitleCall{repo: match[1], repoRaw: match[1], title: title, explicit: true}, nil
}

// literalField refuses ambiguous or indirect values without opening files or reading stdin.
func (request ghAPIRequest) literalField(key string) (string, bool, error) {
	var value string
	found := false
	for i := 0; i < len(request.fields) && i < maxForgeTextWords; i++ {
		field := request.fields[i]
		if field.key != key {
			continue
		}
		if found || field.indirect() {
			return "", false, fmt.Errorf("gh api needs one literal %s field", key)
		}
		value, found = field.value, true
	}
	return value, found, nil
}

// graphqlPRTitleCall accepts one literal title input or a named variable supplied by a field.
func graphqlPRTitleCall(request ghAPIRequest) (ghPRTitleCall, error) {
	query, _, err := request.literalField("query")
	if err != nil {
		return ghPRTitleCall{}, err
	}
	if !prTitleMutation.MatchString(query) || !strings.Contains(query, "title") {
		return ghPRTitleCall{}, nil
	}
	inputs := prTitleInput.FindAllStringSubmatch(query, 2)
	if len(inputs) != 1 || strings.Contains(query, `"""`) {
		return ghPRTitleCall{}, fmt.Errorf("cannot resolve GraphQL mutation title")
	}
	title, err := graphqlTitleValue(request, inputs[0][1])
	if err != nil {
		return ghPRTitleCall{}, err
	}
	return ghPRTitleCall{nodeTarget: true, explicit: true, title: title}, nil
}

// graphqlTitleValue decodes a quoted string exactly once and never evaluates GraphQL.
func graphqlTitleValue(request ghAPIRequest, input string) (string, error) {
	if key, variable := strings.CutPrefix(input, "$"); variable {
		value, found, err := request.literalField(key)
		if err != nil || !found {
			return "", fmt.Errorf("unresolved GraphQL title variable")
		}
		return value, nil
	}
	var title string
	if err := json.Unmarshal([]byte(input), &title); err != nil {
		return "", fmt.Errorf("invalid GraphQL title string: %w", err)
	}
	return title, nil
}

// indirect reports gh typed fields whose value is resolved from a file or repository.
func (f ghAPIField) indirect() bool {
	return f.typed && (strings.HasPrefix(f.value, "@") || prTitlePlaceholder.MatchString(f.value))
}
