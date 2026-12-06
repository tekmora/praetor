// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

type refAPIWrite struct {
	endpoint, method, ref, host, query             string
	fields, input, methodExpansion, queryExpansion bool
	opaque                                         string
}

// parseRefAPIWrite returns the parsed gh api call if it writes a Git ref, or nil otherwise.
func parseRefAPIWrite(ctx context.Context, step pushJudgement, words []hiss.ShellCodeWord) *refAPIWrite {
	if step.name != "gh" || len(words) == 0 || words[0].Value != "api" {
		return nil
	}
	args := uploadValues(words)
	call := refAPIWrite{host: step.apiHost}
	for i := 1; i < len(args) && i < admissionMaxWords; i++ {
		flag, value, end := refAPIOption(args, i)
		call.record(flag, value, words[i].Expansion || words[end].Expansion)
		i = end
	}
	if call.graphQLRefWrite(ctx, step.workDir) {
		return &call
	}
	_, _, ok := splitRefAPIPath(call.endpoint)
	if ok && call.writesRef() {
		return &call
	}
	return nil
}

// refAPIOption returns the API flag, its value, and the last consumed argument index. Positional values have an empty flag.
func refAPIOption(args []string, i int) (flag, value string, end int) {
	flag, value, inline := strings.Cut(args[i], "=")
	if !strings.HasPrefix(flag, "-") {
		return "", args[i], i
	}
	if !strings.HasPrefix(flag, "--") && len(args[i]) > 2 {
		return args[i][:2], strings.TrimPrefix(args[i][2:], "="), i
	}
	switch flag {
	case "-X", "--method", "-f", "-F", "--field", "--raw-field", "--input", "--hostname",
		"-H", "--header", "-q", "--jq", "-t", "--template", "-p", "--preview", "--cache":
		if !inline && i+1 < len(args) {
			return flag, args[i+1], i + 1
		}
	}
	return flag, value, i
}

// record stores the request fields used to identify a ref write and locate its destination.
func (call *refAPIWrite) record(flag, value string, expansion bool) {
	switch flag {
	case "-X", "--method":
		call.method, call.methodExpansion = strings.ToUpper(value), expansion
	case "-f", "-F", "--field", "--raw-field":
		call.fields = true
		if ref, ok := strings.CutPrefix(value, "ref="); ok {
			call.ref = ref
		}
		if query, ok := strings.CutPrefix(value, "query="); ok {
			call.query, call.queryExpansion = query, expansion
		}
	case "--input":
		call.fields = true
		call.input = true
	case "--hostname":
		if value != "" {
			call.host = value
		}
	case "":
		if call.endpoint == "" {
			call.endpoint = value
		}
	}
}

var graphQLRefMutation = regexp.MustCompile(`\b(createRef|updateRef|updateRefs|deleteRef)\b`)
var graphQLMutation = regexp.MustCompile(`\bmutation\b`)

// graphQLRefWrite recognizes ref mutations whose schema locates repository or ref by a node ID.
func (call *refAPIWrite) graphQLRefWrite(ctx context.Context, dir string) bool {
	endpoint, err := url.Parse(call.endpoint)
	if err != nil || strings.TrimPrefix(endpoint.Path, "/") != "graphql" {
		return false
	}
	if call.input || call.queryExpansion {
		call.opaque = "GraphQL request body is not literal"
		return true
	}
	query, err := graphQLQuery(ctx, dir, call.query)
	if err != nil {
		call.opaque = "cannot read the GraphQL query file"
		return true
	}
	if graphQLMutation.MatchString(query) && graphQLRefMutation.MatchString(query) {
		call.opaque = "GraphQL ref mutation requires a literal owner, repository and branch; node IDs cannot be resolved by this check"
		return true
	}
	return false
}

// graphQLQuery reads inline query text or a bounded literal query file.
func graphQLQuery(ctx context.Context, dir, query string) (string, error) {
	name, file := strings.CutPrefix(query, "@")
	if !file {
		return query, nil
	}
	if name == "-" {
		return "", fmt.Errorf("GraphQL query uses stdin")
	}
	_, path, err := uploadScriptPath(dir, name)
	if err != nil {
		return "", err
	}
	data, err := readPushManifest(ctx, path, contextopt.ReadSnapshot)
	return string(data), err
}

// writesRef reports whether the request uses a write method, an expanded method, or input with no explicit method.
func (call *refAPIWrite) writesRef() bool {
	if call.methodExpansion {
		call.opaque = "HTTP method is not literal"
		return true
	}
	switch call.method {
	case "POST", "PATCH", "PUT", "DELETE":
		return true
	case "":
		return call.fields
	default:
		return false
	}
}

// splitRefAPIPath returns the repository and optional ref from a Git refs API path, with false for unsupported paths.
func splitRefAPIPath(endpoint string) (repo, ref string, ok bool) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", "", false
	}
	prefix, suffix, found := strings.Cut(strings.TrimPrefix(parsed.Path, "/"), "/git/refs")
	if !found || (suffix != "" && !strings.HasPrefix(suffix, "/")) {
		return "", "", false
	}
	repo, ok = strings.CutPrefix(prefix, "repos/")
	return repo, strings.TrimPrefix(suffix, "/"), ok
}

// targets resolves the branch destinations of a Git upload or forge API write for the pull request check.
func (step *pushJudgement) targets(ctx context.Context, dir string) ([]PushTarget, string, bool, error) {
	if step.api != nil {
		return step.api.targets(dir)
	}
	return resolvePushTargets(ctx, dir, step.args)
}

// targets returns the literal github.com branch destination or an error if it cannot be resolved.
// Tag writes return the skip flag.
func (call *refAPIWrite) targets(dir string) ([]PushTarget, string, bool, error) {
	host := call.getHost()
	if host == "" {
		return nil, "", false, fmt.Errorf("gh api ref write: set --hostname or GH_HOST; gh's configured default host is unknown")
	}
	if host != "github.com" {
		return nil, "", false, fmt.Errorf("gh api ref write: unsupported GitHub host %q", host)
	}
	if call.opaque != "" {
		return nil, "", false, fmt.Errorf("gh api ref write: %s", call.opaque)
	}
	identity, ref, _ := splitRefAPIPath(call.endpoint)
	owner, repo, _ := strings.Cut(identity, "/")
	if err := util.ValidateGitHubRepositoryIdentity(owner, repo); err != nil {
		return nil, "", false, fmt.Errorf("gh api ref write requires a literal owner and repository: %w", err)
	}
	if ref == "" {
		ref = strings.TrimPrefix(call.ref, "refs/")
	}
	if strings.HasPrefix(ref, "tags/") {
		return nil, "", true, nil
	}
	branch, ok := strings.CutPrefix(ref, "heads/")
	if !ok || !config.ValidBranchName(branch) {
		return nil, "", false, fmt.Errorf("gh api ref write requires a literal branch ref")
	}
	return []PushTarget{{
		RepoDir: dir, Remote: util.GitRemote{Host: host, Owner: owner, Repo: repo},
		Forge: config.ForgeGitHub, Branch: branch,
	}}, "", false, nil
}

// getHost returns the authority of an absolute endpoint or the invocation's explicit host.
func (call *refAPIWrite) getHost() string {
	parsed, err := url.Parse(call.endpoint)
	if err == nil && parsed.Host != "" {
		if strings.EqualFold(parsed.Host, "api.github.com") {
			return "github.com"
		}
		return strings.ToLower(parsed.Host)
	}
	return strings.ToLower(call.host)
}
