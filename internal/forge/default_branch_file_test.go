// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fileServer answers a request with a login with status and body and one without with anonymous and "[]", after it
// checked the one path the read may ask for. It returns its address and an opener with a login there.
func fileServer(t *testing.T, status, anonymous int, body string) (string, func(context.Context) (*GitHubDriver, string)) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.RequestURI(); got != "/repos/acme/presets/contents/dir/default.json" {
			t.Errorf("asked for %q", got)
		}
		code, reply := status, body
		if r.Header.Get("Authorization") == "" {
			code, reply = anonymous, "[]"
		}
		w.WriteHeader(code)
		if _, err := w.Write([]byte(reply)); err != nil {
			t.Errorf("reply: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, func(context.Context) (*GitHubDriver, string) { return NewGitHubDriver("fixture", server.URL), "" }
}

// checkFileRead checks that a read gave want, or failed with an error that names each part of refused.
func checkFileRead(t *testing.T, name, data, want string, err error, refused []string) {
	t.Helper()
	if data != want || (err == nil) != (refused == nil) {
		t.Errorf("%s: %q, %v; want %q", name, data, err, want)
	}
	for _, part := range refused {
		if err != nil && !strings.Contains(err.Error(), part) {
			t.Errorf("%s: the refusal lacks %q: %v", name, part, err)
		}
	}
}

// TestDefaultBranchFile reads a public file without naming a branch, without a login where there is none or the one
// there is does not get it, and says why each time it was not read.
func TestDefaultBranchFile(t *testing.T) {
	const ok, missing = http.StatusOK, http.StatusNotFound
	login := func(status, anonymous int, body string) context.Context {
		address, open := fileServer(t, status, anonymous, body)
		return WithPublicEndpoint(WithWorkflowAudit(t.Context(), open), address)
	}
	noLogin := func(anonymous int, reason string) context.Context {
		address, _ := fileServer(t, ok, anonymous, "{}")
		open := func(context.Context) (*GitHubDriver, string) { return nil, reason }
		return WithPublicEndpoint(WithWorkflowAudit(t.Context(), open), address)
	}
	for _, tc := range []struct {
		name, data string
		ctx        context.Context
		refused    []string
	}{
		{"read with the login", "{}", login(ok, missing, "{}"), nil},
		{"no token", "[]", noLogin(ok, "no forge token"), nil},
		{"no driver and no reason", "[]", noLogin(ok, ""), nil},
		{"login refused", "[]", login(http.StatusUnauthorized, ok, "bad credentials"), nil},
		{"absent", "", login(missing, missing, ""), []string{"not visible", "without a login"}},
		{"forge failure", "", login(http.StatusServiceUnavailable, http.StatusForbidden, "busy"), []string{"HTTP 503", "HTTP 403"}},
		{"no token and limited", "", noLogin(http.StatusForbidden, "no forge token"), []string{"no forge token", "HTTP 403"}},
		{"too large", "", login(ok, missing, strings.Repeat("x", maxReusableWorkflowBytes+1)), []string{"exceeds"}},
		{"offline", "", WithOfflineWorkflowAudit(t.Context(), "--offline"), []string{"without --offline"}},
		{"no opener", "", t.Context(), []string{"no forge reader"}},
	} {
		data, err := DefaultBranchFile(tc.ctx, "acme", "presets", "dir/default.json")
		checkFileRead(t, tc.name, string(data), tc.data, err, tc.refused)
		if errors.Is(err, ErrForgeOffline) != (tc.name == "offline") {
			t.Errorf("%s: offline %t: %v", tc.name, errors.Is(err, ErrForgeOffline), err)
		}
	}
	address, open := fileServer(t, ok, missing, "{}")
	UseWorkflowReader(open)
	t.Cleanup(func() { UseWorkflowReader(nil) })
	if data, err := DefaultBranchFile(t.Context(), "acme", "presets", "dir/default.json"); string(data) != "{}" || err != nil {
		t.Errorf("the reader of the process: %q, %v", data, err)
	}
	ctx := WithPublicEndpoint(t.Context(), address)
	for _, bad := range [][3]string{{"", "presets", "default.json"}, {"acme", "..", "default.json"}, {"acme", "presets", "../default.json"}} {
		if data, err := DefaultBranchFile(ctx, bad[0], bad[1], bad[2]); data != nil || err == nil {
			t.Errorf("%q was asked for: %q", bad, data)
		}
	}
}
