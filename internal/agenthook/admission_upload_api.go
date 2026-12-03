// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

type refAPIWrite struct {
	endpoint, method, ref, host string
	fields                      bool
}

// parseRefAPIWrite returns the parsed gh api call if it writes a Git ref, or nil otherwise.
func parseRefAPIWrite(name string, args []string) *refAPIWrite {
	if name != "gh" || len(args) == 0 || args[0] != "api" {
		return nil
	}
	var call refAPIWrite
	for i := 1; i < len(args) && i < admissionMaxWords; i++ {
		flag, value, end := refAPIOption(args, i)
		i = end
		call.record(flag, value)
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
func (call *refAPIWrite) record(flag, value string) {
	switch flag {
	case "-X", "--method":
		call.method = strings.ToUpper(value)
	case "-f", "-F", "--field", "--raw-field":
		call.fields = true
		if ref, ok := strings.CutPrefix(value, "ref="); ok {
			call.ref = ref
		}
	case "--input":
		call.fields = true
	case "--hostname":
		call.host = value
	case "":
		if call.endpoint == "" {
			call.endpoint = value
		}
	}
}

// writesRef reports whether the request uses a write method or supplies input with no explicit method.
func (call *refAPIWrite) writesRef() bool {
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
	host := call.getHost()
	if host != "github.com" {
		return nil, "", false, fmt.Errorf("gh api ref write: unsupported GitHub host %q", host)
	}
	return []PushTarget{{
		RepoDir: dir, Remote: util.GitRemote{Host: host, Owner: owner, Repo: repo},
		Forge: config.ForgeGitHub, Branch: branch,
	}}, "", false, nil
}

// getHost returns the endpoint host in preference to the hostname flag, defaulting to github.com.
func (call *refAPIWrite) getHost() string {
	parsed, err := url.Parse(call.endpoint)
	if err == nil && parsed.Host != "" {
		return parsed.Host
	}
	if call.host != "" {
		return call.host
	}
	return "github.com"
}
