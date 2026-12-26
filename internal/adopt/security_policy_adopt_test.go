// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// TestAdoptSecurityPolicy_GitHub_Default verifies that adoption of a GitHub repository
// without a declared security.contact renders GitHub's private vulnerability reporting instructions.
func TestAdoptSecurityPolicy_GitHub_Default(t *testing.T) {
	repo := newTestRepo(t, "gh-widget")
	writeOriginRemote(t, repo, "https://github.com/acme/gh-widget.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "Use GitHub's private vulnerability reporting") ||
		!strings.Contains(content, "(https://github.com/acme/") || !strings.Contains(content, "/security/advisories/new)") {
		t.Fatalf("expected GitHub reporting instructions with the report-form link, got:\n%s", content)
	}
}

// TestAdoptSecurityPolicy_GitLab_Default verifies that adoption of a GitLab repository
// without a declared security.contact renders GitLab's confidential issue instructions.
func TestAdoptSecurityPolicy_GitLab_Default(t *testing.T) {
	repo := newTestRepo(t, "gl-widget")
	writeOriginRemote(t, repo, "https://gitlab.com/acme/gl-widget.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: gitlab\n")
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "Open a confidential issue in this repository") ||
		!strings.Contains(content, "/-/issues/new?issue[confidential]=true)") {
		t.Fatalf("expected GitLab confidential issue instructions with the form link, got:\n%s", content)
	}
}

// TestAdoptSecurityPolicy_Forgejo_NoContact_Refused proves that adopting a Forgejo repository
// with no supported private channel and no security.contact skips writing the policy and names the remedy.
func TestAdoptSecurityPolicy_Forgejo_NoContact_Refused(t *testing.T) {
	repo := newTestRepo(t, "fj-widget")
	writeOriginRemote(t, repo, "https://codeberg.org/acme/fj-widget.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: forgejo\n")
	report, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false))
	if err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(repo, securityFile)) {
		t.Fatal("no security policy may be written on Forgejo without a security contact")
	}
	if !reportNames(report, securityFile, "has no supported private vulnerability reporting channel") {
		t.Fatalf("expected report to name missing channel/contact: %+v", report.ActionDetails)
	}
	if !reportNames(report, securityFile, "repository.forge") ||
		!reportNames(report, securityFile, "security.contact") ||
		!reportNames(report, securityFile, "decline security-policy") {
		t.Fatalf("expected report to name repository.forge, security.contact, and decline security-policy: %+v", report.ActionDetails)
	}
}

// TestAdoptSecurityPolicy_Forgejo_WithContact proves that declaring security.contact
// enables successful adoption and renders the configured contact instructions.
func TestAdoptSecurityPolicy_Forgejo_WithContact(t *testing.T) {
	repo := newTestRepo(t, "fj-widget-contact")
	writeOriginRemote(t, repo, "https://codeberg.org/acme/fj-widget-contact.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: forgejo\nsecurity:\n  contact: \"security@example.com\"\n")
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "Report vulnerabilities to the security contact: security@example.com") {
		t.Fatalf("expected security contact instructions, got:\n%s", content)
	}
}

// TestAdoptSecurityPolicy_ConfiguredContact_OverridesDefault proves that declaring security.contact
// on GitHub renders the contact instruction rather than GitHub private vulnerability reporting.
func TestAdoptSecurityPolicy_ConfiguredContact_OverridesDefault(t *testing.T) {
	repo := newTestRepo(t, "gh-widget-contact")
	writeOriginRemote(t, repo, "https://github.com/acme/gh-widget-contact.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nsecurity:\n  contact: \"https://example.com/security\"\n")
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "Report vulnerabilities to the security contact: https://example.com/security") {
		t.Fatalf("expected overridden security contact instructions, got:\n%s", content)
	}
}

// TestAdoptSecurityPolicy_UndeclaredNonGitHubHost_Skip verifies that a repository
// on a non-github host without declared repository.forge skips scaffolding SECURITY.md
// and names repository.forge, security.contact, and decline security-policy.
func TestAdoptSecurityPolicy_UndeclaredNonGitHubHost_Skip(t *testing.T) {
	repo := newTestRepo(t, "nongh-undeclared")
	writeOriginRemote(t, repo, "https://gitlab.example.org/acme/nongh-undeclared.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	report, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false))
	if err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(repo, securityFile)) {
		t.Fatal("no security policy may be written on undeclared forge without security.contact")
	}
	if !reportNames(report, securityFile, "repository.forge") ||
		!reportNames(report, securityFile, "security.contact") ||
		!reportNames(report, securityFile, "decline security-policy") {
		t.Fatalf("expected skip reason naming repository.forge, security.contact, and decline security-policy: %+v", report.ActionDetails)
	}
}

// TestAdoptSecurityPolicy_NoOriginRemote_Skip verifies that a repository without an
// origin remote and without declared repository.forge skips scaffolding SECURITY.md.
func TestAdoptSecurityPolicy_NoOriginRemote_Skip(t *testing.T) {
	repo := newTestRepo(t, "no-origin-skip")
	mustWrite(t, filepath.Join(repo, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	report, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false))
	if err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(repo, securityFile)) {
		t.Fatal("no security policy may be written without an origin remote or declared forge")
	}
	if !reportNames(report, securityFile, "repository.forge") ||
		!reportNames(report, securityFile, "security.contact") ||
		!reportNames(report, securityFile, "decline security-policy") {
		t.Fatalf("expected skip reason naming repository.forge, security.contact, and decline security-policy: %+v", report.ActionDetails)
	}
}

// TestAdoptSecurityPolicy_DeclaredGitHub verifies that declaring repository.forge: github
// scaffolds GitHub private vulnerability reporting even without an origin remote.
func TestAdoptSecurityPolicy_DeclaredGitHub(t *testing.T) {
	repo := newTestRepo(t, "declared-github")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: github\n")
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "Use GitHub's private vulnerability reporting") ||
		!strings.Contains(content, "(https://github.com/acme/") || !strings.Contains(content, "/security/advisories/new)") {
		t.Fatalf("expected GitHub reporting instructions with the report-form link, got:\n%s", content)
	}
}

// TestAdoptSecurityPolicy_DeclaredGitLab verifies that declaring repository.forge: gitlab
// scaffolds GitLab confidential issues policy.
func TestAdoptSecurityPolicy_DeclaredGitLab(t *testing.T) {
	repo := newTestRepo(t, "declared-gitlab")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: gitlab\n")
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "Open a confidential issue in this repository") ||
		!strings.Contains(content, "/-/issues/new?issue[confidential]=true)") {
		t.Fatalf("expected GitLab confidential issue instructions with the form link, got:\n%s", content)
	}
}

// TestAdoptSecurityPolicy_ContactOnAnyForge verifies that declaring security.contact
// scaffolds the contact policy across declared and undeclared forges.
func TestAdoptSecurityPolicy_ContactOnAnyForge(t *testing.T) {
	forges := []struct {
		name, forge, host string
	}{
		{"github", "github", "https://github.com/acme/repo.git"},
		{"gitlab", "gitlab", "https://gitlab.com/acme/repo.git"},
		{"forgejo", "forgejo", "https://codeberg.org/acme/repo.git"},
		{"undeclared", "", "https://git.corp.example.com/acme/repo.git"},
	}
	for _, tc := range forges {
		t.Run(tc.name, func(t *testing.T) {
			repo := newTestRepo(t, "contact-"+tc.name)
			writeOriginRemote(t, repo, tc.host)
			mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
			manifest := "version: 1\nsecurity:\n  contact: \"security@corp.example.com\"\n"
			if tc.forge != "" {
				manifest = "version: 1\nrepository:\n  forge: " + tc.forge + "\nsecurity:\n  contact: \"security@corp.example.com\"\n"
			}
			mustWrite(t, filepath.Join(repo, manifestFile), manifest)
			if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
				t.Fatal(err)
			}
			content := mustRead(t, filepath.Join(repo, securityFile))
			if !strings.Contains(content, "Report vulnerabilities to the security contact: security@corp.example.com") {
				t.Fatalf("expected security contact instructions, got:\n%s", content)
			}
		})
	}
}

// TestAdoptSecurityPolicy_ExistingFileKeptOnUndeclaredForge verifies that an existing
// SECURITY.md is preserved and verified present when the forge is undeclared.
func TestAdoptSecurityPolicy_ExistingFileKeptOnUndeclaredForge(t *testing.T) {
	repo := newTestRepo(t, "existing-undeclared")
	writeOriginRemote(t, repo, "https://git.internal.example/acme/existing-undeclared.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	customPolicy := "# Security Policy\nCustom reporting instructions.\n"
	mustWrite(t, filepath.Join(repo, securityFile), customPolicy)
	report, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false))
	if err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if content != customPolicy {
		t.Fatalf("expected existing custom security policy to be preserved, got:\n%s", content)
	}
	if !reportNames(report, securityFile, "Existing security policy verified present") {
		t.Fatalf("expected report to record existing policy preserved: %+v", report.ActionDetails)
	}
}

// TestAdoptSecurityPolicy_InvalidDeclaredForge_Error verifies that an invalid declared
// forge returns an error naming repository.forge.
func TestAdoptSecurityPolicy_InvalidDeclaredForge_Error(t *testing.T) {
	repo := newTestRepo(t, "invalid-forge")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: invalidforge\n")
	_, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false))
	if err == nil || !strings.Contains(err.Error(), "repository.forge") {
		t.Fatalf("expected error naming repository.forge, got: %v", err)
	}
}

// TestAdoptSecurityPolicy_ExistingFileCancelled_Error verifies that a cancelled context
// during policy observation on an undeclared forge returns an error rather than skipping.
func TestAdoptSecurityPolicy_ExistingFileCancelled_Error(t *testing.T) {
	repo := newTestRepo(t, "cancelled-undeclared")
	writeOriginRemote(t, repo, "https://git.internal.example/acme/cancelled-undeclared.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, securityFile), "# Security Policy\n")
	s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := reconcileSecurityPolicy(ctx, s)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled error, got: %v", err)
	}
}

// TestAdoptSecurityPolicy_DeclaredChannel_Wins proves security.channel picks the template over
// the forge default: contact on GitHub renders the contact, private-reporting with a contact
// renders the report-form link.
func TestAdoptSecurityPolicy_DeclaredChannel_Wins(t *testing.T) {
	cases := []struct{ name, security, want, absent string }{
		{"contact on github", "security:\n  channel: contact\n  contact: \"security@example.com\"\n",
			"Report vulnerabilities to the security contact: security@example.com", "/security/advisories/new"},
		{"private-reporting with contact", "security:\n  channel: private-reporting\n  contact: \"security@example.com\"\n",
			"(https://github.com/acme/gh-channel/security/advisories/new)", "security@example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newTestRepo(t, "gh-channel")
			writeOriginRemote(t, repo, "https://github.com/acme/gh-channel.git")
			mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
			mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\n"+tc.security)
			if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
				t.Fatal(err)
			}
			content := mustRead(t, filepath.Join(repo, securityFile))
			if !strings.Contains(content, tc.want) || strings.Contains(content, tc.absent) {
				t.Fatalf("want %q and no %q, got:\n%s", tc.want, tc.absent, content)
			}
		})
	}
}

// TestAdoptSecurityPolicy_ManifestRepository checks that a fork checkout links the
// report form the audit expects, even when origin names a different owner and repository.
func TestAdoptSecurityPolicy_ManifestRepository(t *testing.T) {
	repo := newTestRepo(t, "widget-fork")
	writeOriginRemote(t, repo, "https://github.com/contributor/widget-fork.git")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), `version: 1
repository:
  owner: acme
  name: widget
  forge: github
security:
  channel: private-reporting
`)
	if _, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false)); err != nil {
		t.Fatal(err)
	}
	content := mustRead(t, filepath.Join(repo, securityFile))
	if !strings.Contains(content, "(https://github.com/acme/widget/security/advisories/new)") ||
		strings.Contains(content, "contributor/widget-fork") {
		t.Fatalf("expected only the manifest repository's report form, got:\n%s", content)
	}
}

// TestSecurityPolicyRepositoryBoundaries keeps incomplete identities together and
// refuses to insert an invalid manifest path into the report link.
func TestSecurityPolicyRepositoryBoundaries(t *testing.T) {
	s := &adoptSession{
		identity: repoIdentity{host: "github.com", path: "acme/widget"},
		declared: &config.Manifest{Repository: config.RepositoryMetadata{Owner: "other"}},
	}
	content, reason := s.securityPolicyContent(config.SecurityChannelPrivateReporting, nil)
	if reason != "" || !strings.Contains(content, "(https://github.com/acme/widget/security/advisories/new)") {
		t.Fatalf("partial manifest should keep the origin path, got %q, %q", content, reason)
	}
	s.declared.Repository.Name = ".."
	content, reason = s.securityPolicyContent(config.SecurityChannelPrivateReporting, nil)
	if content != "" || !strings.Contains(reason, "invalid GitHub repository name") {
		t.Fatalf("invalid repository should prevent scaffolding, got %q, %q", content, reason)
	}
}

// TestAdoptSecurityPolicy_DeclaredPrivateReporting_NoOrigin_Skip proves a forge-native channel
// whose report-form link needs the origin remote records a skip naming the remedy instead of
// writing a policy the audit refuses.
func TestAdoptSecurityPolicy_DeclaredPrivateReporting_NoOrigin_Skip(t *testing.T) {
	repo := newTestRepo(t, "no-origin-channel")
	mustWrite(t, filepath.Join(repo, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
	mustWrite(t, filepath.Join(repo, "go.mod"), "module example.com/widget\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  forge: github\nsecurity:\n  channel: private-reporting\n")
	report, err := Adopt(t.Context(), sourceAdoptOptions(t, repo, false))
	if err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(repo, securityFile)) {
		t.Fatal("no policy may be written without the repository's report-form link")
	}
	if !reportNames(report, securityFile, "no origin remote names its host and path") {
		t.Fatalf("expected skip reason naming the origin remote: %+v", report.ActionDetails)
	}
}
