// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

var (
	prTitlePlaceholder = regexp.MustCompile(`\{(?:owner|repo|branch)\}`)
	apiRepoPath        = regexp.MustCompile(`(?i)^repos/([^/]+/[^/]+)/(.+)$`)
	apiResource        = regexp.MustCompile(`^(?:issues|pulls)(?:/[0-9]+(?:/labels)?)?$`)
	apiComments        = regexp.MustCompile(`^(?:issues|pulls)/(?:[0-9]+/)?(?:comments|reviews)(?:/[0-9]+(?:/replies)?)?$`)
)

// apiEndpoint compares paths independently of host spelling, leading slashes and queries.
func apiEndpoint(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	route := strings.ToLower(strings.Trim(u.Path, "/"))
	route = strings.TrimPrefix(route, "api/v3/")
	return strings.TrimPrefix(route, "api/")
}

// apiForgeWrites keeps the JSON body separate from field flags sent as query parameters.
func apiForgeWrites(ctx context.Context, dir string, r ghAPIRequest, indirect string) []forgeWrite {
	if !r.writes() || r.method == "DELETE" {
		return nil
	}
	path := apiEndpoint(r.endpoint)
	var body any
	if r.input && indirect == "" {
		body = readAPIInput(ctx, dir, r.inputPath)
	}
	if path == "graphql" {
		return graphqlWrites(r, body)
	}
	m := apiRepoPath.FindStringSubmatch(path)
	if m == nil {
		return opaqueWrites("unrecognised gh api write route")
	}
	if apiComments.MatchString(m[2]) {
		return nil
	}
	w := forgeWrite{kind: "gh api REST", target: ghPRTitleCall{repo: m[1], repoRaw: m[1]}}
	w.restFields(r, m[2], body)
	return []forgeWrite{w}
}

// restFields restricts each opaque payload to the fields the endpoint can write.
func (w *forgeWrite) restFields(r ghAPIRequest, resource string, body any) {
	definition := resource == "labels" || strings.HasPrefix(resource, "labels/")
	if !definition && !apiResource.MatchString(resource) {
		w.opaque = "unknown REST route"
		w.target.titleOpaque = "unknown gh api REST route"
		return
	}
	title := !definition && resource != "issues" && !strings.HasSuffix(resource, "/labels")
	if r.input {
		w.restInput(body, definition, title)
		return
	}
	w.restFlags(r, definition, title)
}

// restFlags separates title fields from label operands on the selected route.
func (w *forgeWrite) restFlags(r ghAPIRequest, definition, title bool) {
	for i := 0; i < len(r.fields) && i < maxForgeTextWords; i++ {
		f := r.fields[i]
		switch {
		case strings.ContainsAny(f.key, "$`"):
			w.opaque = "dynamic API field"
			if title {
				w.target.titleOpaque = "dynamic gh api field"
			}
		case title && f.key == "title":
			w.restTitle(f)
		case f.labelField(definition):
			w.addAPIField(f)
		case strings.HasPrefix(f.key, "labels["):
			w.opaque = "unknown label field"
		}
	}
}

// restTitle keeps repeated or file-backed title fields opaque.
func (w *forgeWrite) restTitle(f ghAPIField) {
	if w.target.explicit || f.indirect() {
		w.target.titleOpaque = "ambiguous or indirect gh api title"
	}
	w.target.explicit, w.target.title = true, f.value
}

// restInput reads JSON label arrays, definition names and explicit pull request titles.
func (w *forgeWrite) restInput(body any, definition, title bool) {
	obj, ok := body.(map[string]any)
	if !ok {
		if list, array := body.([]any); array && !definition {
			w.labelArray(list)
			return
		}
		w.opaque = "unresolved --input"
		if title {
			w.target.titleOpaque = "unresolved gh api --input"
		}
		return
	}
	if definition {
		if name, found := obj["name"]; found {
			w.labelName(name)
		}
		return
	}
	if value, found := obj["title"]; title && found {
		w.titleValue(value)
	}
	if labels, found := obj["labels"]; found {
		w.labelArray(labels)
	}
}

// titleValue requires a literal string, including the empty string.
func (w *forgeWrite) titleValue(value any) {
	w.target.title, w.target.explicit = value.(string)
	if !w.target.explicit {
		w.target.titleOpaque = "unresolved " + w.kind + " title"
	}
}

// labelName accepts literal strings and REST label objects.
func (w *forgeWrite) labelName(value any) {
	if obj, ok := value.(map[string]any); ok {
		value = obj["name"]
	}
	if name, ok := value.(string); ok {
		w.names = append(w.names, name)
	} else {
		w.opaque = "unresolved label name"
	}
}

// labelArray distinguishes empty replacements from indirect additions.
func (w *forgeWrite) labelArray(value any) {
	labels, ok := value.([]any)
	if !ok || len(labels) > maxForgeTextWords {
		w.opaque = "unresolved label list"
		return
	}
	for i := 0; i < len(labels) && i < maxForgeTextWords; i++ {
		w.labelName(labels[i])
	}
}

// readAPIInput accepts one strict JSON document from a bounded, confined regular file.
func readAPIInput(ctx context.Context, dir, name string) any {
	if name == "" || isStdinTarget(name) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, forgeTextReadTimeout)
	defer cancel()
	if !filepath.IsAbs(name) {
		name = filepath.Join(dir, name)
	}
	root := os.TempDir()
	if !util.WithinRoot(root, name) {
		repo, err := repositoryRoot(ctx, dir)
		if err != nil || repo == "" {
			return nil
		}
		root = repo
	}
	return confinedJSON(ctx, root, name)
}

// confinedJSON enforces file type, byte, nesting and token limits before inspecting a payload.
func confinedJSON(ctx context.Context, root, name string) any {
	rel, err := filepath.Rel(root, name)
	if err != nil || !filepath.IsLocal(rel) || ctx.Err() != nil {
		return nil
	}
	data, err := util.ReadConfinedLimited(root, rel, maxForgeTextFileBytes)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	var body any
	opts := strictjson.Options{MaxBytes: maxForgeTextFileBytes, MaxDepth: shellNestingLimit, MaxTokens: maxForgeTextWords, Names: strictjson.ExactNames}
	if strictjson.Decode(data, &body, opts) != nil {
		return nil
	}
	return body
}

// indirect reports typed fields resolved at execution time.
func (f ghAPIField) indirect() bool {
	return f.dynamic || f.typed && (strings.HasPrefix(f.value, "@") || prTitlePlaceholder.MatchString(f.value))
}
