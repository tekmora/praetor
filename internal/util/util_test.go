package util

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestFileAndDirExists(t *testing.T) {
	tmp := t.TempDir()
	filePath := filepath.Join(tmp, "sample.txt")
	dirPath := filepath.Join(tmp, "subdir")

	if err := os.WriteFile(filePath, []byte("hello"), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}

	// Positive
	if !FileExists(filePath) {
		t.Errorf("expected FileExists(%s) == true", filePath)
	}
	if !DirExists(dirPath) {
		t.Errorf("expected DirExists(%s) == true", dirPath)
	}

	// Negative
	if FileExists(dirPath) {
		t.Errorf("expected FileExists(dirPath) == false")
	}
	if DirExists(filePath) {
		t.Errorf("expected DirExists(filePath) == false")
	}

	// Boundary (non-existent)
	nonExistent := filepath.Join(tmp, "does_not_exist")
	if FileExists(nonExistent) {
		t.Errorf("expected FileExists(nonExistent) == false")
	}
	if DirExists(nonExistent) {
		t.Errorf("expected DirExists(nonExistent) == false")
	}

	// PathExists
	if !PathExists(filePath) {
		t.Errorf("expected PathExists(filePath) == true")
	}
	if !PathExists(dirPath) {
		t.Errorf("expected PathExists(dirPath) == true")
	}
	if PathExists(nonExistent) {
		t.Errorf("expected PathExists(nonExistent) == false")
	}
}

func TestCleanGitURLAndExtract(t *testing.T) {
	tests := []struct {
		url       string
		wantClean string
		wantOwner string
		wantRepo  string
	}{
		{
			url:       "git@github.com:cordanaLLM/praetor.git",
			wantClean: "git@github.com:cordanaLLM/praetor",
			wantOwner: "cordanaLLM",
			wantRepo:  "praetor",
		},
		{
			url:       "https://github.com/acme/app.git/",
			wantClean: "https://github.com/acme/app",
			wantOwner: "acme",
			wantRepo:  "app",
		},
		{
			url:       "app",
			wantClean: "app",
			wantOwner: "",
			wantRepo:  "app",
		},
		{
			url:       "",
			wantClean: "",
			wantOwner: "",
			wantRepo:  "",
		},
	}

	for _, tt := range tests {
		gotClean := CleanGitURL(tt.url)
		if gotClean != tt.wantClean {
			t.Errorf("CleanGitURL(%q) = %q, want %q", tt.url, gotClean, tt.wantClean)
		}
		gotOwner, gotRepo := ExtractOwnerAndRepo(tt.url)
		if gotOwner != tt.wantOwner || gotRepo != tt.wantRepo {
			t.Errorf("ExtractOwnerAndRepo(%q) = (%q, %q), want (%q, %q)", tt.url, gotOwner, gotRepo, tt.wantOwner, tt.wantRepo)
		}
	}
}

func TestParseGitRemote_Positive_NetworkForms(t *testing.T) {
	tests := []struct {
		raw  string
		want GitRemote
	}{
		{"https://github.com/acme/widgets.git", GitRemote{Host: "github.com", Path: "acme/widgets", Owner: "acme", Repo: "widgets"}},
		{"git@github.com:acme/widgets.git", GitRemote{Host: "github.com", Path: "acme/widgets", Owner: "acme", Repo: "widgets"}},
		{"ssh://git@github.com:22/acme/widgets", GitRemote{Host: "github.com", Path: "acme/widgets", Owner: "acme", Repo: "widgets"}},
		{"git+ssh://GitHub.COM./acme/widgets", GitRemote{Host: "github.com", Path: "acme/widgets", Owner: "acme", Repo: "widgets"}},
		{"https://x-access-token:secret@github.com/acme/widgets", GitRemote{Host: "github.com", Path: "acme/widgets", Owner: "acme", Repo: "widgets"}},
		{"git://ghe.example.com/acme/widgets", GitRemote{Host: "ghe.example.com", Path: "acme/widgets", Owner: "acme", Repo: "widgets"}},
		{"https://gitlab.com/group/sub/widgets", GitRemote{Host: "gitlab.com", Path: "group/sub/widgets", Owner: "sub", Repo: "widgets"}},
	}
	for _, tt := range tests {
		got, err := ParseGitRemote(tt.raw)
		if err != nil {
			t.Errorf("ParseGitRemote(%q): %v", tt.raw, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseGitRemote(%q) = %+v, want %+v", tt.raw, got, tt.want)
		}
		// ExtractOwnerAndRepo delegates, so both views of a network remote agree.
		if owner, repo := ExtractOwnerAndRepo(tt.raw); owner != got.Owner || repo != got.Repo {
			t.Errorf("ExtractOwnerAndRepo(%q) = (%q, %q), ParseGitRemote says (%q, %q)", tt.raw, owner, repo, got.Owner, got.Repo)
		}
	}
}

func TestParseGitRemote_Negative_NotANetworkRemote(t *testing.T) {
	for _, raw := range []string{
		"/srv/git/acme/widgets",
		"../acme/widgets",
		"acme/widgets",
		"file:///srv/git/acme/widgets",
		"ext::ssh -o ProxyCommand=x github.com/acme/widgets",
		"C:/repos/acme/widgets",
		`C:\repos\acme\widgets`,
		"https://github.com",
		"https://github.com/widgets",
		"git@github.com:widgets",
		"https://github.com/acme\n/widgets",
		"https://github.com/acme/wid\x00gets",
		"[::1]:acme/widgets",
	} {
		got, err := ParseGitRemote(raw)
		if !errors.Is(err, ErrGitRemoteNotNetwork) {
			t.Errorf("ParseGitRemote(%q) = %+v, %v; want ErrGitRemoteNotNetwork", raw, got, err)
		}
	}
}

func TestParseGitRemote_Boundary(t *testing.T) {
	// Surrounding whitespace, a trailing slash and ".git" are all cleaned first.
	got, err := ParseGitRemote("  git@github.com:acme/widgets.git/\n")
	if err != nil || got.Path != "acme/widgets" || got.Host != "github.com" {
		t.Fatalf("ParseGitRemote with surrounding noise = %+v, %v", got, err)
	}
	// Empty input is rejected, not reported as an empty identity.
	if _, err := ParseGitRemote(""); !errors.Is(err, ErrGitRemoteNotNetwork) {
		t.Fatalf("empty remote: %v", err)
	}
	// A rejected URL never repeats its user info, and the excerpt stays bounded.
	_, err = ParseGitRemote("file://user:ghp_secret@host/" + strings.Repeat("a", 4*maxRemoteExcerptBytes))
	if err == nil || strings.Contains(err.Error(), "ghp_secret") {
		t.Fatalf("rejection leaked user info: %v", err)
	}
	if len(err.Error()) > 3*maxRemoteExcerptBytes {
		t.Fatalf("rejection excerpt is unbounded (%d bytes)", len(err.Error()))
	}
	// Two-letter scp hosts are hosts, one-letter ones are drive letters.
	if got, err := ParseGitRemote("gh:acme/widgets"); err != nil || got.Host != "gh" {
		t.Fatalf("two-letter scp host = %+v, %v", got, err)
	}
	// Local paths still resolve through ExtractOwnerAndRepo's fallback.
	if owner, repo := ExtractOwnerAndRepo("/srv/git/acme/widgets"); owner != "acme" || repo != "widgets" {
		t.Fatalf("local path fallback = (%q, %q)", owner, repo)
	}
}

// TestParseGitRemote_Negative_ParseErrorsRedactUserInfo covers remotes that reach the URL
// parser and fail there. net/url quotes the whole raw URL in its error, token included,
// so ParseGitRemote must not pass that error on.
func TestParseGitRemote_Negative_ParseErrorsRedactUserInfo(t *testing.T) {
	const secret = "ghp_SECRET"
	for _, raw := range []string{
		"https://x-access-token:" + secret + "@github.com:badport/acme/widgets",
		"https://x-access-token:" + secret + "@github.com/acme/wid%zzgets",
		"https://x-access-token:" + secret + "@[::1/acme/widgets",
		"ssh://git:" + secret + "@github.com:22:22/acme/widgets",
		// A slash inside the password moves the parser's host boundary; the excerpt
		// still drops everything up to the last @.
		"https://x-access-token:" + secret + "/x@github.com:badport/acme/widgets",
		// scp-like form with a password: git reads host "user", so this is no network
		// remote, and the password stays out of the error.
		"user:" + secret + "@github.com:acme/widgets",
	} {
		_, err := ParseGitRemote(raw)
		if !errors.Is(err, ErrGitRemoteNotNetwork) {
			t.Errorf("ParseGitRemote(%q) = %v; want ErrGitRemoteNotNetwork", raw, err)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("ParseGitRemote(%q) leaked user info: %v", raw, err)
		}
	}
}

func TestParseGitRemoteURL_Positive_RendersWithoutUserInfo(t *testing.T) {
	tests := []struct{ raw, want string }{
		// The path is kept as written, ".git" included, and the port survives.
		{"https://x-access-token:secret@example.invalid:8443/org/repo.git", "https://example.invalid:8443/org/repo.git"},
		{"git@example.invalid:org/repo.git", "ssh://example.invalid/org/repo.git"},
		{"git@example.invalid:/org/repo", "ssh://example.invalid/org/repo"},
		{"ssh://user:pw@example.invalid/org/repo?q=1#frag", "ssh://example.invalid/org/repo"},
		{"git://example.invalid/org/repo", "git://example.invalid/org/repo"},
		{"git+ssh://example.invalid/org/repo", "git+ssh://example.invalid/org/repo"},
		// A single path segment is still a network remote; ParseGitRemote is the one
		// that needs <owner>/<repo>.
		{"https://example.invalid/repo", "https://example.invalid/repo"},
	}
	for _, tt := range tests {
		got, err := ParseGitRemoteURL(tt.raw)
		if err != nil {
			t.Errorf("ParseGitRemoteURL(%q): %v", tt.raw, err)
			continue
		}
		if got.String() != tt.want {
			t.Errorf("ParseGitRemoteURL(%q) = %q, want %q", tt.raw, got.String(), tt.want)
		}
	}
}

func TestParseGitRemoteURL_Negative_NotANetworkRemote(t *testing.T) {
	for _, raw := range []string{
		"/srv/git/org/repo",
		"file:///srv/git/org/repo",
		"C:/repos/org/repo",
		"ext::ssh-helper/org/repo",
		"host:org/repo@evil",
		"https://example.invalid",
		"https://example.invalid/",
		"mailto:someone@example.invalid",
		"ftp://example.invalid/org/repo",
	} {
		if got, err := ParseGitRemoteURL(raw); !errors.Is(err, ErrGitRemoteNotNetwork) {
			t.Errorf("ParseGitRemoteURL(%q) = %v, %v; want ErrGitRemoteNotNetwork", raw, got, err)
		}
	}
}

func TestParseGitRemoteURL_Boundary(t *testing.T) {
	// A two-letter scp host is a host, a one-letter one is a Windows drive.
	if got, err := ParseGitRemoteURL("gh:org/repo"); err != nil || got.Host != "gh" {
		t.Fatalf("two-letter scp host = %v, %v", got, err)
	}
	if _, err := ParseGitRemoteURL("c:org/repo"); !errors.Is(err, ErrGitRemoteNotNetwork) {
		t.Fatalf("one-letter scp host accepted: %v", err)
	}
	// Surrounding whitespace is trimmed; the host keeps its case for the caller to fold.
	got, err := ParseGitRemoteURL("  https://Example.Invalid/org/repo \n")
	if err != nil || got.String() != "https://Example.Invalid/org/repo" {
		t.Fatalf("trimmed remote = %v, %v", got, err)
	}
	// The error excerpt is bounded.
	_, err = ParseGitRemoteURL("ftp://example.invalid/" + strings.Repeat("a", 4*maxRemoteExcerptBytes))
	if err == nil || len(err.Error()) > 3*maxRemoteExcerptBytes {
		t.Fatalf("rejection excerpt is unbounded: %v", err)
	}
}

func TestRunCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cmdName := "echo"
	args := []string{"hello-world"}
	expected := "hello-world"
	if os.PathSeparator == '\\' {
		cmdName = "cmd"
		args = []string{"/c", "echo", "hello-world"}
	}

	out, err := RunCommand(ctx, ".", cmdName, args...)
	if err != nil {
		t.Fatalf("RunCommand failed: %v", err)
	}
	if out != expected {
		t.Errorf("got %q, want %q", out, expected)
	}
}

func TestRunGit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	out, err := RunGit(ctx, ".", "version")
	if err != nil {
		t.Fatalf("RunGit failed: %v", err)
	}
	if !strings.HasPrefix(out, "git version") {
		t.Errorf("expected git version string, got %q", out)
	}
}

// newHermeticGitRepo initialises an isolated git repository in a temp dir with the given
// origin URL. It never reads or writes the developer's global git configuration.
func newHermeticGitRepo(t *testing.T, originURL string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available: %v", err)
	}
	dir := t.TempDir()
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+filepath.Join(dir, "nonexistent-gitconfig"),
		"GIT_CONFIG_SYSTEM="+filepath.Join(dir, "nonexistent-gitconfig"),
		"GIT_CONFIG_NOSYSTEM=1",
	)
	for _, args := range [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", originURL},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Skipf("git %v failed in sandbox: %v (%s)", args, err, string(out))
		}
	}
	return dir
}

func TestResolveRepoIdentity_Positive_ReadsOriginRemote(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	repoDir := newHermeticGitRepo(t, "git@github.com:acme/widget.git")
	owner, repo, err := ResolveRepoIdentity(ctx, repoDir)
	if err != nil {
		t.Fatalf("ResolveRepoIdentity failed: %v", err)
	}
	if owner != "acme" || repo != "widget" {
		t.Errorf("got %s/%s, want acme/widget", owner, repo)
	}

	// The remote must win over the directory layout, which here is <tmp>/<random>.
	httpsRepo := newHermeticGitRepo(t, "https://github.com/acme/app.git")
	owner, repo, err = ResolveRepoIdentity(ctx, httpsRepo)
	if err != nil {
		t.Fatalf("ResolveRepoIdentity (https remote) failed: %v", err)
	}
	if owner != "acme" || repo != "app" {
		t.Errorf("got %s/%s, want acme/app", owner, repo)
	}
}

func TestResolveRepoIdentity_Negative_NeverGuessesOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// A repository-shaped path with no remote falls back to the directory layout, and
	// the derived owner is the real parent directory, never a hard-coded default.
	tmp := t.TempDir()
	nested := filepath.Join(tmp, "acme-org", "widget-lib")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	owner, repo, err := ResolveRepoIdentity(ctx, nested)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if owner != "acme-org" || repo != "widget-lib" {
		t.Errorf("got %s/%s, want acme-org/widget-lib", owner, repo)
	}

	// A path whose parent is the conventional scratch directory name carries no owner
	// information, so the identity must be refused rather than fabricated.
	devNested := filepath.Join(tmp, "dev", "widget-lib")
	if err := os.MkdirAll(devNested, 0o755); err != nil {
		t.Fatal(err)
	}
	if o, r, err := ResolveRepoIdentity(ctx, devNested); !errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Errorf("expected ErrRepoIdentityUnresolved for %q, got (%q, %q, %v)", devNested, o, r, err)
	}
}

func TestResolveRemoteIdentity_Positive_ReadsOriginRemote(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	owner, repo, err := ResolveRemoteIdentity(ctx, newHermeticGitRepo(t, "https://github.com/acme/widget.git"))
	if err != nil || owner != "acme" || repo != "widget" {
		t.Fatalf("got %q/%q (err %v), want acme/widget", owner, repo, err)
	}
}

// The checkout layout that ResolveRepoIdentity falls back to is not a remote identity.
func TestResolveRemoteIdentity_Negative_IgnoresCheckoutLayout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	nested := filepath.Join(t.TempDir(), "acme-org", "widget-lib")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if o, r, err := ResolveRepoIdentity(ctx, nested); err != nil || o != "acme-org" || r != "widget-lib" {
		t.Fatalf("layout fallback changed: %q/%q %v", o, r, err)
	}
	if o, r, err := ResolveRemoteIdentity(ctx, nested); !errors.Is(err, ErrRepoIdentityUnresolved) || o != "" || r != "" {
		t.Fatalf("remote identity read the checkout layout: %q/%q %v", o, r, err)
	}
}

// Boundary: a remote that names a repository but no owner is still unresolved.
func TestResolveRemoteIdentity_Boundary_RemoteWithoutOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	o, r, err := ResolveRemoteIdentity(ctx, newHermeticGitRepo(t, "git@github.com:widget.git"))
	if !errors.Is(err, ErrRepoIdentityUnresolved) || o != "" || r != "" {
		t.Fatalf("owner-less remote resolved to %q/%q (err %v)", o, r, err)
	}
}

// Positive: ReadOriginRemote keeps the host, so a caller comparing forges sees which one
// the origin names, and ResolveRemoteIdentity reports the same owner and repository.
func TestReadOriginRemote_Positive_HostAndPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	remote, err := ReadOriginRemote(ctx, newHermeticGitRepo(t, "git@GitLab.com:acme/widget.git"))
	want := GitRemote{Host: "gitlab.com", Path: "acme/widget", Owner: "acme", Repo: "widget"}
	if err != nil || remote != want {
		t.Fatalf("got %+v (err %v), want %+v", remote, err, want)
	}
}

func TestReadGitRemote_Positive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	if _, err := RunGit(ctx, repo, "remote", "add", "upstream", "git@codeberg.org:fork/widget.git"); err != nil {
		t.Fatal(err)
	}
	got, err := ReadGitRemote(ctx, repo, "upstream")
	want := GitRemote{Host: "codeberg.org", Path: "fork/widget", Owner: "fork", Repo: "widget"}
	if err != nil || got != want {
		t.Fatalf("ReadGitRemote upstream = %+v (err %v), want %+v", got, err, want)
	}
}

func TestReadGitRemote_Negative(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	if _, err := ReadGitRemote(ctx, repo, "nonexistent"); !errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Fatalf("missing named remote: %v, want ErrRepoIdentityUnresolved", err)
	}
	if _, err := ReadGitRemote(ctx, repo, "/local/path/repo.git"); !errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Fatalf("local path remote: %v, want ErrRepoIdentityUnresolved", err)
	}
}

func TestReadGitRemote_Boundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	got, err := ReadGitRemote(ctx, repo, "  ")
	if err != nil || got.Host != "github.com" || got.Owner != "acme" || got.Repo != "widget" {
		t.Fatalf("blank remote name did not fall back to origin: %+v, %v", got, err)
	}
	direct, err := ReadGitRemote(ctx, repo, "https://codeberg.org/acme/direct.git")
	if err != nil || direct.Host != "codeberg.org" || direct.Repo != "direct" {
		t.Fatalf("direct URL remote = %+v, %v", direct, err)
	}
}

func TestReadGitPushRemote_Positive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	if _, err := RunGit(ctx, repo, "config", "remote.origin.pushurl", "git@codeberg.org:fork/widget.git"); err != nil {
		t.Fatal(err)
	}
	got, err := ReadGitPushRemote(ctx, repo, "origin")
	want := GitRemote{Host: "codeberg.org", Path: "fork/widget", Owner: "fork", Repo: "widget"}
	if err != nil || got != want {
		t.Fatalf("ReadGitPushRemote origin = %+v (err %v), want %+v", got, err, want)
	}
	if _, err := RunGit(ctx, repo, "remote", "add", "upstream", "https://github.com/acme/widget.git"); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, repo, "config", "url.git@codeberg.org:fork/.pushInsteadOf", "https://github.com/acme/"); err != nil {
		t.Fatal(err)
	}
	rewritten, err := ReadGitPushRemote(ctx, repo, "upstream")
	if err != nil || rewritten != want {
		t.Fatalf("ReadGitPushRemote pushInsteadOf = %+v (err %v), want %+v", rewritten, err, want)
	}
}

func TestReadGitPushRemote_Negative(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	if _, err := ReadGitPushRemote(ctx, repo, "nonexistent"); !errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Fatalf("missing named push remote: %v, want ErrRepoIdentityUnresolved", err)
	}
	if _, err := ReadGitPushRemote(ctx, repo, "/local/path/repo.git"); !errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Fatalf("local path push remote: %v, want ErrRepoIdentityUnresolved", err)
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := ReadGitPushRemote(cancelled, repo, "origin"); err == nil || errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Fatalf("cancelled ReadGitPushRemote = %v, want non-unresolved read error", err)
	}
}

func TestReadGitPushRemote_Boundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	got, err := ReadGitPushRemote(ctx, repo, "  ")
	if err != nil || got.Host != "github.com" || got.Owner != "acme" || got.Repo != "widget" {
		t.Fatalf("blank push remote name did not fall back to origin: %+v, %v", got, err)
	}
	direct, err := ReadGitPushRemote(ctx, repo, "https://codeberg.org/acme/direct.git")
	if err != nil || direct.Host != "codeberg.org" || direct.Repo != "direct" {
		t.Fatalf("direct URL push remote = %+v, %v", direct, err)
	}
}

// Negative: a local-path or file:// origin says where a copy sits, not which forge
// repository it is. ReadOriginRemote and ResolveRemoteIdentity refuse it as unresolved and
// name the non-network cause, while ResolveRepoIdentity keeps reading its last two segments
// for the callers that accept a guess.
func TestReadOriginRemote_Negative_LocalRemoteIsNotIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, origin := range []string{"/srv/git/acme/widget.git", "file:///srv/git/acme/widget.git"} {
		repo := newHermeticGitRepo(t, origin)
		if remote, err := ReadOriginRemote(ctx, repo); !errors.Is(err, ErrRepoIdentityUnresolved) ||
			!errors.Is(err, ErrGitRemoteNotNetwork) || remote != (GitRemote{}) {
			t.Fatalf("%s: got %+v (err %v), want an unresolved non-network remote", origin, remote, err)
		}
		if o, r, err := ResolveRemoteIdentity(ctx, repo); !errors.Is(err, ErrRepoIdentityUnresolved) || o != "" || r != "" {
			t.Fatalf("%s: remote identity recorded a path-derived owner %q/%q (err %v)", origin, o, r, err)
		}
		if o, r, err := ResolveRepoIdentity(ctx, repo); err != nil || o != "acme" || r != "widget" {
			t.Fatalf("%s: ResolveRepoIdentity remote reading changed: %q/%q %v", origin, o, r, err)
		}
	}
}

// Boundary: a network remote with one path segment names a host and a repository but no
// owner. It is unresolved rather than read with the host as the owner.
func TestReadOriginRemote_Boundary_HostIsNeverTheOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	o, r, err := ResolveRemoteIdentity(ctx, newHermeticGitRepo(t, "https://github.com/widget.git"))
	if !errors.Is(err, ErrRepoIdentityUnresolved) || o != "" || r != "" {
		t.Fatalf("host-only remote resolved to %q/%q (err %v), want unresolved", o, r, err)
	}
}

// Boundary: only git's "not set" answer is an unresolved identity. A read git never
// answered, a cancelled context or a git that cannot start in a missing directory, is an
// error callers must not record as "no identity", while ResolveRepoIdentity keeps its layout
// fallback for every remote error.
func TestResolveRemoteIdentity_Boundary_UnansweredReadIsNotUnresolved(t *testing.T) {
	repo := newHermeticGitRepo(t, "https://github.com/acme/widget.git")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if o, r, err := ResolveRemoteIdentity(cancelled, repo); err == nil || errors.Is(err, ErrRepoIdentityUnresolved) || o != "" || r != "" {
		t.Fatalf("cancelled read = %q/%q (err %v), want a read error that is not ErrRepoIdentityUnresolved", o, r, err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	missing := filepath.Join(t.TempDir(), "acme-org", "gone")
	if o, r, err := ResolveRemoteIdentity(ctx, missing); err == nil || errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Fatalf("read in a missing directory = %q/%q (err %v), want a read error", o, r, err)
	}
	if o, r, err := ResolveRepoIdentity(ctx, missing); err != nil || o != "acme-org" || r != "gone" {
		t.Fatalf("ResolveRepoIdentity layout fallback changed: %q/%q %v", o, r, err)
	}
}

func TestResolveRepoIdentity_Boundary_RootAndRelativeDot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Boundary: the filesystem root has no owner segment.
	if o, r, err := ResolveRepoIdentity(ctx, string(filepath.Separator)); !errors.Is(err, ErrRepoIdentityUnresolved) {
		t.Errorf("expected ErrRepoIdentityUnresolved for the filesystem root, got (%q, %q, %v)", o, r, err)
	}

	// Boundary: a relative "." must be resolved to an absolute path before deriving the
	// repo name, so the repo name can never be literally ".".
	repoDir := newHermeticGitRepo(t, "https://example.invalid/x")
	sub := filepath.Join(repoDir, "acme", "gadget")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	prev, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if chErr := os.Chdir(prev); chErr != nil {
			t.Logf("restore working directory: %v", chErr)
		}
	})
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	owner, repo, err := ResolveRepoIdentity(ctx, ".")
	if err != nil {
		t.Fatalf("unexpected error for relative dot: %v", err)
	}
	if repo == "." || repo == "" {
		t.Errorf("repo must be a real directory name, got %q", repo)
	}
	if owner == "" {
		t.Errorf("owner must not be empty, got %q/%q", owner, repo)
	}
}

func TestRunCommand_Negative(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Missing binary.
	if _, err := RunCommand(ctx, ".", "praetor-no-such-binary-xyz"); err == nil {
		t.Error("expected error for a non-existent binary, got nil")
	}

	// Non-zero exit status.
	if _, err := RunCommand(ctx, t.TempDir(), "git", "rev-parse", "--verify", "refs/heads/praetor-no-such-branch"); err == nil {
		t.Error("expected error for a failing git invocation, got nil")
	}

	// Already cancelled context.
	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := RunCommand(cancelled, ".", "git", "version"); err == nil {
		t.Error("expected error for a cancelled context, got nil")
	}
}

func TestRunCommand_Boundary_NilContextAndDeadline(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell semantics required")
	}

	// Boundary: a nil context is accepted and bounded by DefaultCommandTimeout.
	out, err := RunCommand(nil, ".", "echo", "nil-ctx") //nolint:staticcheck // exercising the nil-context contract
	if err != nil {
		t.Fatalf("RunCommand with nil context failed: %v", err)
	}
	if out != "nil-ctx" {
		t.Errorf("got %q, want %q", out, "nil-ctx")
	}

	// Boundary: an expired deadline must abort the subprocess rather than wait for it.
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := RunCommand(short, ".", "sleep", "30"); err == nil {
		t.Error("expected a deadline error running sleep 30, got nil")
	}
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Errorf("deadline was not honoured: elapsed %v", elapsed)
	}
}

// A warning printed by a successful run is not data: callers parse RunCommand's text as
// paths, JSON and tokens (BUG-847).
func TestRunCommand_Positive_ReturnsStandardOutputOnly(t *testing.T) {
	ctx, binary := bytesHelper(t, "warn")
	out, err := RunCommand(ctx, "", binary, "-test.run=^TestCommandBytesHelper$")
	if err != nil {
		t.Fatal(err)
	}
	if out != "value" {
		t.Fatalf("standard error leaked into the output: %q", out)
	}
}

// A failure keeps its exit status and carries its standard error in the error text, and the
// returned text is the standard output produced before the failure.
func TestRunCommand_Negative_FailureCarriesStandardError(t *testing.T) {
	ctx, binary := bytesHelper(t, "failure")
	out, err := RunCommand(ctx, "", binary, "-test.run=^TestCommandBytesHelper$")
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 8 {
		t.Fatalf("exit status lost: %v", err)
	}
	if out != "partial" || !strings.Contains(err.Error(), "failure evidence") {
		t.Fatalf("failure evidence lost: %q, %v", out, err)
	}
}

// TestRunCommand_Boundary_DiagnosticAndOutputCaps: a loud failure keeps its last words within the bound, and output is held at its cap.
func TestRunCommand_Boundary_DiagnosticAndOutputCaps(t *testing.T) {
	ctx, binary := bytesHelper(t, "loudfailure")
	_, err := RunCommand(ctx, "", binary, "-test.run=^TestCommandBytesHelper$")
	if err == nil {
		t.Fatal("failing command reported success")
	}
	if message := err.Error(); !strings.HasSuffix(message, "the reason") || !strings.Contains(message, outputCut) ||
		len(message) > maxCommandDiagnosticBytes+256 {
		t.Fatalf("diagnostic not bounded: %d bytes", len(message))
	}
	ctx, binary = bytesHelper(t, "atcap")
	out, err := RunCommand(ctx, "", binary, "-test.run=^TestCommandBytesHelper$")
	if err != nil || len(out) != MaxCommandOutputBytes {
		t.Fatalf("output at the cap rejected: %d bytes, %v", len(out), err)
	}
	ctx, binary = bytesHelper(t, "overcap")
	out, err = RunCommand(ctx, "", binary, "-test.run=^TestCommandBytesHelper$")
	if err == nil || !strings.Contains(err.Error(), "exceeds") || len(out) > MaxCommandOutputBytes {
		t.Fatalf("output past the cap accepted: %d bytes, %v", len(out), err)
	}
}

// A descendant that holds the output pipe must neither keep the call waiting for
// CommandWaitDelay nor outlive the deadline (BUG-889).
func TestRunCommand_Boundary_KillsDescendantsOnDeadline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group cleanup is Unix-only (command_bytes_unix.go); Windows keeps " +
			"direct-child cancellation bounded by CommandWaitDelay")
	}
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := RunCommand(ctx, root, "sh", "-c", "(sleep 0.3; touch leaked) & wait")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline not reported: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= CommandWaitDelay {
		t.Fatalf("waited %v for a descendant holding the output pipe", elapsed)
	}
	time.Sleep(600 * time.Millisecond)
	if _, statErr := os.Stat(filepath.Join(root, "leaked")); !os.IsNotExist(statErr) {
		t.Fatalf("a descendant survived the deadline: %v", statErr)
	}
}

func TestEnsureDeadline_3D(t *testing.T) {
	// Positive: a context without a deadline receives the fallback.
	ctx, cancel := ensureDeadline(context.Background(), 42*time.Second)
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok {
		t.Fatal("expected a deadline on a background context")
	}
	if remaining := time.Until(dl); remaining <= 0 || remaining > 42*time.Second {
		t.Errorf("unexpected remaining budget %v", remaining)
	}

	// Negative/preservation: an existing deadline is never widened.
	parent, cancelParent := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelParent()
	child, cancelChild := ensureDeadline(parent, time.Hour)
	defer cancelChild()
	childDL, ok := child.Deadline()
	if !ok {
		t.Fatal("expected the parent deadline to be preserved")
	}
	if time.Until(childDL) > time.Second {
		t.Errorf("fallback overrode a tighter parent deadline: %v", time.Until(childDL))
	}

	// Boundary: a nil context is promoted to a deadline-bearing background context.
	nilCtx, cancelNil := ensureDeadline(nil, time.Second) //nolint:staticcheck // exercising the nil-context contract
	defer cancelNil()
	if _, ok := nilCtx.Deadline(); !ok {
		t.Error("expected a deadline for a nil context")
	}
}

func TestResolveAuthToken_Precedence(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}

	stubDir := t.TempDir()
	stub := filepath.Join(stubDir, "gh")
	script := "#!/bin/sh\necho gh-cli-token\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatalf("write gh stub: %v", err)
	}
	t.Setenv("PATH", stubDir)

	// Positive: the explicit token wins over everything else.
	t.Setenv("GITHUB_TOKEN", "env-github")
	t.Setenv("GH_TOKEN", "env-gh")
	if got := ResolveAuthToken("explicit"); got != "explicit" {
		t.Errorf("explicit token: got %q, want %q", got, "explicit")
	}

	// GITHUB_TOKEN outranks GH_TOKEN.
	if got := ResolveAuthToken(""); got != "env-github" {
		t.Errorf("GITHUB_TOKEN precedence: got %q, want %q", got, "env-github")
	}

	// GH_TOKEN is used when GITHUB_TOKEN is unset.
	t.Setenv("GITHUB_TOKEN", "")
	if got := ResolveAuthToken(""); got != "env-gh" {
		t.Errorf("GH_TOKEN fallback: got %q, want %q", got, "env-gh")
	}

	// The gh CLI session is the last resort.
	t.Setenv("GH_TOKEN", "")
	if got := ResolveAuthToken(""); got != "gh-cli-token" {
		t.Errorf("gh CLI fallback: got %q, want %q", got, "gh-cli-token")
	}
}

// gh prints update notices on standard error; they must never become part of the token.
func TestResolveAuthTokenContext_Positive_IgnoresStandardError(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	stubDir := t.TempDir()
	script := "#!/bin/sh\necho 'A new release of gh is available' >&2\necho gh-cli-token\n"
	if err := os.WriteFile(filepath.Join(stubDir, "gh"), []byte(script), 0o700); err != nil {
		t.Fatalf("write gh stub: %v", err)
	}
	t.Setenv("PATH", stubDir)
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	if got := ResolveAuthTokenContext(context.Background(), ""); got != "gh-cli-token" {
		t.Errorf("token polluted by standard error: %q", got)
	}
}

func TestResolveAuthToken_Negative_NoSourceAvailable(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	t.Setenv("PATH", t.TempDir()) // empty PATH: no gh binary at all
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")

	if got := ResolveAuthToken(""); got != "" {
		t.Errorf("expected the empty string when no token source exists, got %q", got)
	}
}

func TestResolveAuthTokenContext_Boundary_CancelledContext(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	stubDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubDir, "gh"), []byte("#!/bin/sh\necho should-not-be-used\n"), 0o700); err != nil {
		t.Fatalf("write gh stub: %v", err)
	}
	t.Setenv("PATH", stubDir)
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := ResolveAuthTokenContext(ctx, ""); got != "" {
		t.Errorf("expected the empty string for a cancelled context, got %q", got)
	}

	// Boundary: an explicit token short-circuits before any subprocess is started.
	if got := ResolveAuthTokenContext(ctx, "explicit"); got != "explicit" {
		t.Errorf("explicit token must bypass the gh lookup, got %q", got)
	}
}

// ============================================================================
// WriteFileNoFollow / ReadFileNoFollow (3D)
// ============================================================================

func TestWriteFileNoFollow_Positive_CreatesAndReplaces(t *testing.T) {
	assertWriteFileNoFollowCreatesAndReplaces(t)
}

// assertWriteFileNoFollowCreatesAndReplaces writes, replaces and reads back one file, and checks it
// keeps the mode a fresh 0644 file gets under the process umask (TestWriteFileNoFollow_RestrictiveUmask
// runs it under umask 077).
func assertWriteFileNoFollowCreatesAndReplaces(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.json")

	if err := WriteFileNoFollow(path, []byte("first"), 0o644); err != nil {
		t.Fatalf("WriteFileNoFollow failed: %v", err)
	}
	if err := WriteFileNoFollow(path, []byte("second"), 0o644); err != nil {
		t.Fatalf("WriteFileNoFollow replace failed: %v", err)
	}

	data, err := ReadFileNoFollow(path)
	if err != nil {
		t.Fatalf("ReadFileNoFollow failed: %v", err)
	}
	if string(data) != "second" {
		t.Errorf("unexpected content %q", string(data))
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if want := umaskedMode(t, dir, 0o644); ModeIsProtection() && info.Mode().Perm() != want {
		t.Errorf("unexpected mode %v, want %v", info.Mode().Perm(), want)
	}
}

// umaskedMode returns the permission a fresh file created with perm gets in dir under the process
// umask, so a mode check holds on any host umask (issue 2131: the remote build executors run umask 077).
func umaskedMode(t *testing.T, dir string, perm os.FileMode) os.FileMode {
	t.Helper()
	reference := filepath.Join(dir, "umask-reference")
	file, err := os.OpenFile(reference, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(reference)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestWriteFileNoFollow_Negative_RefusesSymlinkAndBadPerm(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("do not touch"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlinks unsupported on this platform: %v", err)
	}

	err := WriteFileNoFollow(link, []byte("payload"), 0o644)
	if !errors.Is(err, ErrSymlinkDestination) {
		t.Fatalf("expected ErrSymlinkDestination, got %v", err)
	}
	data, readErr := os.ReadFile(victim)
	if readErr != nil {
		t.Fatalf("read victim: %v", readErr)
	}
	if string(data) != "do not touch" {
		t.Errorf("the write followed the symlink: %q", string(data))
	}

	if _, err := ReadFileNoFollow(link); !errors.Is(err, ErrSymlinkDestination) {
		t.Errorf("expected ReadFileNoFollow to refuse a symlink, got %v", err)
	}
	if err := WriteFileNoFollow(filepath.Join(dir, "ok.txt"), []byte("x"), 0o666); !errors.Is(err, ErrInsecurePerm) {
		t.Errorf("expected world-writable perm to be refused, got %v", err)
	}
}

func TestWriteFileNoFollow_Boundary_DirectoryAndMissingFile(t *testing.T) {
	dir := t.TempDir()

	if err := WriteFileNoFollow(dir, []byte("x"), 0o644); !errors.Is(err, ErrSymlinkDestination) {
		t.Errorf("expected a directory destination to be refused, got %v", err)
	}
	if _, err := ReadFileNoFollow(filepath.Join(dir, "absent.txt")); err == nil {
		t.Errorf("expected reading an absent file to fail")
	}
	if err := WriteFileNoFollow(filepath.Join(dir, "fresh.txt"), nil, 0o600); err != nil {
		t.Errorf("expected an empty write to a fresh path to succeed, got %v", err)
	}
	if err := WriteFileNoFollow(filepath.Join(dir, "missing", "ledger.json"), []byte("x"), 0o600); err == nil {
		t.Errorf("expected a write below a missing directory to fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed write must not create its directory, stat err = %v", err)
	}
}

// TestWriteFileNoFollow_Negative_HardLinkedVictimUntouched pins the replace-by-rename
// half of BUG-827: the old in-place truncate wrote through a hard link planted at the
// ledger path onto whatever file it shared an inode with.
func TestWriteFileNoFollow_Negative_HardLinkedVictimUntouched(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("do not touch"), 0o600); err != nil {
		t.Fatalf("seed victim: %v", err)
	}
	ledger := filepath.Join(dir, "milestones.json")
	if err := os.Link(victim, ledger); err != nil {
		t.Skipf("hard links unsupported on this filesystem: %v", err)
	}
	if err := WriteFileNoFollow(ledger, []byte("ledger"), 0o600); err != nil {
		t.Fatalf("WriteFileNoFollow: %v", err)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "do not touch" { // #nosec G304 -- test-local path from t.TempDir
		t.Errorf("victim = (%q, %v), want it untouched", data, err)
	}
	if data, err := ReadFileNoFollow(ledger); err != nil || string(data) != "ledger" {
		t.Errorf("ledger = (%q, %v), want the new contents", data, err)
	}
}

// TestWriteFileNoFollow_Boundary_ReplaceNeverWidensExisting keeps WriteFileSecure's
// ceiling across the switch to rename: a replacement keeps only the bits the old file had
// that perm also grants, and no staged temp file survives.
func TestWriteFileNoFollow_Boundary_ReplaceNeverWidensExisting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not available on Windows")
	}
	dir := t.TempDir()
	ledger := filepath.Join(dir, "BACKLOG.md")
	if err := os.WriteFile(ledger, []byte("old"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := os.Chmod(ledger, 0o640); err != nil {
		t.Fatalf("chmod seed: %v", err)
	}
	if err := WriteFileNoFollow(ledger, []byte("new"), 0o604); err != nil {
		t.Fatalf("WriteFileNoFollow: %v", err)
	}
	info, err := os.Lstat(ledger)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %#o, want 0600 (0640 & 0604)", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("expected only %s in %s, got %v", filepath.Base(ledger), dir, entries)
	}
}

// writeProtectedFixture seeds a ledger with the given mode and restores a removable mode
// before t.TempDir's cleanup, which a read-only file would otherwise fail on Windows.
func writeProtectedFixture(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	ledger := filepath.Join(dir, "BACKLOG.md")
	if err := os.WriteFile(ledger, []byte("keep"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := os.Chmod(ledger, mode); err != nil {
		t.Fatalf("chmod seed: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(ledger, 0o600); err != nil {
			t.Errorf("restore mode: %v", err)
		}
	})
	return ledger
}

// TestWriteFileNoFollow_Negative_WriteProtectedLedgerRefused keeps the write protection
// the in-place writer honored: a rename needs only a writable directory, so without the
// owner-write check a read-only ledger was replaced silently.
func TestWriteFileNoFollow_Negative_WriteProtectedLedgerRefused(t *testing.T) {
	dir := t.TempDir()
	ledger := writeProtectedFixture(t, dir, 0o400)
	if err := WriteFileNoFollow(ledger, []byte("clobber"), 0o600); !errors.Is(err, os.ErrPermission) {
		t.Errorf("WriteFileNoFollow on a read-only ledger = %v, want os.ErrPermission", err)
	}
	if err := WriteFileConfined(dir, filepath.Base(ledger), []byte("clobber"), 0o600); !errors.Is(err, os.ErrPermission) {
		t.Errorf("WriteFileConfined on a read-only ledger = %v, want os.ErrPermission", err)
	}
	if data, err := os.ReadFile(ledger); err != nil || string(data) != "keep" { // #nosec G304 -- test-local path from t.TempDir
		t.Errorf("ledger = (%q, %v), want it untouched", data, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("expected only the ledger in %s, got (%v, %v)", dir, entries, err)
	}
}

// TestWriteFileNoFollow_Boundary_OwnerWriteBitAlonePermitsReplace pins the edge of the
// write-protection check: the owner-write bit is the whole test, so a file carrying only
// that bit is still replaced.
func TestWriteFileNoFollow_Boundary_OwnerWriteBitAlonePermitsReplace(t *testing.T) {
	dir := t.TempDir()
	ledger := writeProtectedFixture(t, dir, 0o200)
	if err := WriteFileNoFollow(ledger, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFileNoFollow on an owner-writable ledger: %v", err)
	}
	if err := os.Chmod(ledger, 0o600); err != nil {
		t.Fatalf("chmod for read-back: %v", err)
	}
	if data, err := ReadFileNoFollow(ledger); err != nil || string(data) != "new" {
		t.Errorf("ledger = (%q, %v), want the replaced contents", data, err)
	}
}

func TestWriteFileConfined_Positive(t *testing.T) {
	root, _ := confinedFixture(t)
	rel := filepath.Join("alias", "milestones.json")
	if err := WriteFileConfined(root, rel, []byte("first"), 0o600); err != nil {
		t.Fatalf("WriteFileConfined through an in-root link: %v", err)
	}
	if err := WriteFileConfined(root, rel, []byte("second"), 0o600); err != nil {
		t.Fatalf("WriteFileConfined replacing the ledger: %v", err)
	}
	if data, err := ReadFileNoFollow(filepath.Join(root, "inner", "milestones.json")); err != nil || string(data) != "second" {
		t.Errorf("ledger = (%q, %v), want the replaced contents at the link target", data, err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "inner"))
	if err != nil || len(entries) != 1 {
		t.Errorf("expected only the ledger in inner, got (%v, %v)", entries, err)
	}
}

func TestWriteFileConfined_Negative(t *testing.T) {
	root, outside := confinedFixture(t)
	victim := filepath.Join(root, "inner", "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatalf("seed victim: %v", err)
	}
	if err := os.Symlink("victim.txt", filepath.Join(root, "inner", "ledger.json")); err != nil {
		t.Fatalf("symlink ledger: %v", err)
	}
	cases := []struct {
		rel  string
		perm os.FileMode
		want error
	}{
		{filepath.Join("inner", "ledger.json"), 0o600, ErrSymlinkDestination},
		{filepath.Join("out", "planted.json"), 0o600, ErrPathEscapesRoot},
		{filepath.Join("..", "sibling.json"), 0o600, ErrPathEscapesRoot},
		{filepath.Join(outside, "abs.json"), 0o600, ErrAbsoluteRelPath},
		{"ok.json", 0o666, ErrInsecurePerm},
	}
	for _, tc := range cases {
		if err := WriteFileConfined(root, tc.rel, []byte("clobber"), tc.perm); !errors.Is(err, tc.want) {
			t.Errorf("WriteFileConfined(%q, %#o) = %v, want %v", tc.rel, tc.perm, err, tc.want)
		}
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "keep" { // #nosec G304 -- test-local path from t.TempDir
		t.Errorf("victim = (%q, %v), want it untouched", data, err)
	}
	assertEmptyDir(t, outside)
	if err := WriteFileConfined(root, filepath.Join("missing", "ledger.json"), []byte("x"), 0o600); err == nil {
		t.Errorf("expected a write below a missing directory to fail")
	}
}

// TestWriteFileConfined_Boundary_SwapAfterCheck pins BUG-826's window: a ledger directory
// swapped for an escaping link after ConfinePath's check. The pinned write refuses it; the
// old composition (ConfinePath, then WriteFileNoFollow on the checked path) follows the
// link and lands outside the root, which is why the ledger writers moved to
// WriteFileConfined.
func TestWriteFileConfined_Boundary_SwapAfterCheck(t *testing.T) {
	root, outside := confinedFixture(t)
	if err := WriteFileConfined(root, ".", []byte("x"), 0o600); !errors.Is(err, ErrRootItself) || errors.Is(err, ErrSymlinkDestination) {
		t.Errorf(`WriteFileConfined(root, ".") = %v, want ErrRootItself only`, err)
	}
	if err := os.Symlink(filepath.Join(root, "inner"), filepath.Join(root, "absolute")); err != nil {
		t.Fatalf("symlink absolute: %v", err)
	}
	if err := WriteFileConfined(root, filepath.Join("absolute", "ledger.json"), []byte("x"), 0o600); err == nil {
		t.Errorf("expected an in-root link with an absolute target to be refused by the pinned open")
	}

	absRoot, inside, err := confineBelow(root, filepath.Join("inner", "milestones.json"))
	if err != nil {
		t.Fatalf("confineBelow: %v", err)
	}
	swapForLink(t, filepath.Join(root, "inner"), outside)
	if err := writeConfined(absRoot, inside, []byte("ledger"), 0o600); !errors.Is(err, ErrPathEscapesRoot) {
		t.Errorf("directory swapped for an escaping link = %v, want ErrPathEscapesRoot like the check reports", err)
	}
	assertEmptyDir(t, outside)

	if err := WriteFileNoFollow(filepath.Join(absRoot, inside), []byte("ledger"), 0o600); err != nil {
		t.Fatalf("WriteFileNoFollow on the checked path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "milestones.json")); err != nil {
		t.Errorf("expected the root-less write to follow the swapped link (documented contract), stat err = %v", err)
	}
}

func TestWriteFileConfinedExclusive_Positive(t *testing.T) {
	root, _ := confinedFixture(t)
	rel := filepath.Join("alias", "exclusive.json")
	if err := WriteFileConfinedExclusive(root, rel, []byte("first"), 0o600); err != nil {
		t.Fatalf("WriteFileConfinedExclusive through an in-root link: %v", err)
	}
	if data, err := ReadFileNoFollow(filepath.Join(root, "inner", "exclusive.json")); err != nil || string(data) != "first" {
		t.Errorf("exclusive file = (%q, %v), want 'first' at the link target", data, err)
	}
	// A second exclusive write to the existing path fails with os.ErrExist and does not overwrite.
	if err := WriteFileConfinedExclusive(root, rel, []byte("second"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("WriteFileConfinedExclusive over existing file = %v, want os.ErrExist", err)
	}
	if data, err := ReadFileNoFollow(filepath.Join(root, "inner", "exclusive.json")); err != nil || string(data) != "first" {
		t.Errorf("exclusive file after collision = (%q, %v), want unchanged 'first'", data, err)
	}
}

func TestWriteFileConfinedExclusive_Negative(t *testing.T) {
	root, outside := confinedFixture(t)
	victim := filepath.Join(root, "inner", "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatalf("seed victim: %v", err)
	}
	if err := os.Symlink("victim.txt", filepath.Join(root, "inner", "symlink.json")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := os.Symlink("non-existent-target", filepath.Join(root, "inner", "dangling.json")); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	cases := []struct {
		rel  string
		perm os.FileMode
		want error
	}{
		{filepath.Join("inner", "symlink.json"), 0o600, os.ErrExist},
		// The confinement check cannot resolve a dangling link, so it refuses before any create.
		{filepath.Join("inner", "dangling.json"), 0o600, os.ErrNotExist},
		{filepath.Join("inner", "victim.txt"), 0o600, os.ErrExist},
		{filepath.Join("out", "planted.json"), 0o600, ErrPathEscapesRoot},
		{filepath.Join("..", "sibling.json"), 0o600, ErrPathEscapesRoot},
		{filepath.Join(outside, "abs.json"), 0o600, ErrAbsoluteRelPath},
		{"ok.json", 0o666, ErrInsecurePerm},
	}
	for _, tc := range cases {
		if err := WriteFileConfinedExclusive(root, tc.rel, []byte("clobber"), tc.perm); !errors.Is(err, tc.want) {
			t.Errorf("WriteFileConfinedExclusive(%q, %#o) = %v, want %v", tc.rel, tc.perm, err, tc.want)
		}
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "keep" { // #nosec G304 -- test-local path from t.TempDir
		t.Errorf("victim = (%q, %v), want it untouched", data, err)
	}
	assertEmptyDir(t, outside)
	if err := WriteFileConfinedExclusive(root, filepath.Join("missing", "ledger.json"), []byte("x"), 0o600); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected a write below a missing directory to fail with os.ErrNotExist, got %v", err)
	}
}

// TestWriteFileConfinedExclusive_Boundary_SwapAfterCheck pins BUG-826's window for exclusive
// writes: an output directory swapped for an escaping link after ConfinePath's check. The
// post-check writer WriteFileConfinedExclusive runs refuses it; the root-less composition
// (the checked path handed to WriteFileExclusive) follows the link out of the root.
func TestWriteFileConfinedExclusive_Boundary_SwapAfterCheck(t *testing.T) {
	root, outside := confinedFixture(t)
	if err := WriteFileConfinedExclusive(root, ".", []byte("x"), 0o600); !errors.Is(err, ErrRootItself) {
		t.Errorf(`WriteFileConfinedExclusive(root, ".") = %v, want ErrRootItself only`, err)
	}
	if err := os.Symlink(filepath.Join(root, "inner"), filepath.Join(root, "absolute")); err != nil {
		t.Fatalf("symlink absolute: %v", err)
	}
	if err := WriteFileConfinedExclusive(root, filepath.Join("absolute", "exclusive.json"), []byte("x"), 0o600); err == nil {
		t.Errorf("expected an in-root link with an absolute target to be refused by the pinned open")
	}

	absRoot, inside, err := confineBelow(root, filepath.Join("inner", "exclusive.json"))
	if err != nil {
		t.Fatalf("confineBelow: %v", err)
	}
	swapForLink(t, filepath.Join(root, "inner"), outside)
	if err := writeConfinedExclusive(absRoot, inside, []byte("data"), 0o600); !errors.Is(err, ErrPathEscapesRoot) {
		t.Errorf("directory swapped for an escaping link = %v, want ErrPathEscapesRoot like the check reports", err)
	}
	assertEmptyDir(t, outside)

	if err := WriteFileExclusive(filepath.Join(absRoot, inside), []byte("leak"), 0o600); err != nil {
		t.Fatalf("WriteFileExclusive on the checked path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "exclusive.json")); err != nil {
		t.Errorf("expected the root-less exclusive write to follow the swapped link, stat err = %v", err)
	}
}

// keyringRefusalLine is the line the fleet's gh guard wrapper prints when it refuses a call
// while the login keyring memo reads locked (tools/planning/gh_guard.py in the operator repo).
const keyringRefusalLine = "gh_guard: keyring locked: keyring memo reads locked since 2026-12-10 04:44:25 " +
	"(probe after gh failure); the login keyring must be unlocked by the operator; no gh call ran"

// writeGHStub writes a POSIX shell gh into a fresh PATH directory and clears the token variables.
func writeGHStub(t *testing.T, script string) {
	t.Helper()
	stubDir := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- the gh stub must be executable.
	if err := os.WriteFile(filepath.Join(stubDir, "gh"), []byte(script), 0o700); err != nil {
		t.Fatalf("write gh stub: %v", err)
	}
	t.Setenv("PATH", stubDir)
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
}

// TestResolveAuthTokenRefusal_LookupThatNeverAnswered: a gh that is not installed is no login; one that cannot start and one that gives no answer in
// time are failed lookups.
func TestResolveAuthTokenRefusal_LookupThatNeverAnswered(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	const failed = "gh could not be run or did not answer: "
	t.Run("not installed", func(t *testing.T) {
		writeGHStub(t, "")
		if err := os.Remove(filepath.Join(os.Getenv("PATH"), "gh")); err != nil {
			t.Fatal(err)
		}
		if token, refusal := ResolveAuthTokenRefusal(t.Context(), ""); token != "" || refusal != "" {
			t.Fatalf("token %q refusal %q, want neither", token, refusal)
		}
	})
	t.Run("cannot start", func(t *testing.T) {
		writeGHStub(t, "#!/no/such/interpreter\n")
		if token, refusal := ResolveAuthTokenRefusal(t.Context(), ""); token != "" || !strings.HasPrefix(refusal, failed) {
			t.Fatalf("token %q refusal %q, want a failed lookup", token, refusal)
		}
	})
	t.Run("two errors stay one line", func(t *testing.T) {
		joined := errors.Join(context.DeadlineExceeded, errors.New("wait: gone"))
		if got := lookupRefusal(joined, nil); got != failed+"context deadline exceeded; wait: gone" {
			t.Fatalf("refusal %q", got)
		}
	})
	t.Run("no answer in time", func(t *testing.T) {
		writeGHStub(t, "#!/bin/sh\nwhile :; do :; done\n")
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if token, refusal := ResolveAuthTokenRefusal(ctx, ""); token != "" || !strings.HasSuffix(refusal, "; "+context.DeadlineExceeded.Error()) {
			t.Fatalf("token %q refusal %q, want a failed lookup that names the deadline", token, refusal)
		}
	})
}

// TestResolveAuthTokenRefusal_NoLoginWhileTheOutputIsOpen: gh says it has no login and exits 1, and a process it started
// keeps the output open. A deadline that passes meanwhile makes it a failed lookup. Without one gh has answered.
func TestResolveAuthTokenRefusal_NoLoginWhileTheOutputIsOpen(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	stub := func(seconds string) {
		writeGHStub(t, "#!/bin/sh\n/bin/sleep "+seconds+" &\necho '"+ghNoLogin+" found for github.com' >&2\nexit 1\n")
	}
	t.Run("past the deadline", func(t *testing.T) {
		stub("1")
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		// A slow host may end the shell itself at the deadline: the parts around it differ then, the deadline is named all the same.
		if token, refusal := ResolveAuthTokenRefusal(ctx, ""); token != "" || !strings.Contains(refusal, "; "+context.DeadlineExceeded.Error()) {
			t.Fatalf("token %q refusal %q, want a failed lookup that names the deadline", token, refusal)
		}
	})
	t.Run("with time left", func(t *testing.T) {
		stub("10")
		if token, refusal := ResolveAuthTokenRefusal(t.Context(), ""); token != "" || refusal != "" {
			t.Fatalf("token %q refusal %q, want neither", token, refusal)
		}
	})
}

// TestLookupRefusal_NoLoginIsTheWholeError: an exit 1 that says ghNoLogin is no login by itself, also behind the
// one-part join of the command runner, and a failed lookup beside any second error.
func TestLookupRefusal_NoLoginIsTheWholeError(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	exit := exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 1").Run()
	said := []byte(ghNoLogin + " found for github.com\n")
	for _, alone := range []error{exit, errors.Join(exit), errors.Join(errors.Join(exit, nil), nil)} {
		if got := lookupRefusal(alone, said); got != "" {
			t.Errorf("exit alone: refusal %q, want none", got)
		}
	}
	for _, second := range []error{context.DeadlineExceeded, context.Canceled, &OutputLimitError{Limit: 1}, errors.New("kill: refused")} {
		for _, joined := range []error{errors.Join(exit, second), errors.Join(second, exit), fmt.Errorf("%w: %w", second, exit)} {
			got := lookupRefusal(joined, said)
			if !strings.Contains(got, second.Error()) || !strings.HasSuffix(got, "; it said: "+ghNoLogin+" found for github.com") {
				t.Errorf("beside %v: refusal %q, want one that names it and what gh said", second, got)
			}
		}
	}
}

// Positive, negative and boundary: a gh that exits 75 (EX_TEMPFAIL) is a refusal named by its
// first standard error line, returned at once rather than after the deadline; a gh that exits
// 75 silently still names the exit. Every other failure is a refusal too, a silent one, one
// ended by a signal, a gh that cannot start and an exit 0 without a token included, unless
// gh says it has no login; a token wins.
func TestResolveAuthTokenRefusal_TempFailNamesTheReason(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stub required")
	}
	cases := []struct {
		name, script, token, refusal string
	}{
		{"guard refusal", "#!/bin/sh\necho '" + keyringRefusalLine + "' >&2\necho second line >&2\nexit 75\n", "", keyringRefusalLine},
		{"silent temporary failure", "#!/bin/sh\nexit 75\n", "", "gh exited 75 (temporary failure) and named no reason"},
		{"no login", "#!/bin/sh\necho 'no oauth token found for github.com' >&2\nexit 1\n", "", ""},
		{"no login behind a notice", "#!/bin/sh\necho 'notice' >&2\necho 'no oauth token found for github.com' >&2\nexit 1\n", "", ""},
		{"expired token", "#!/bin/sh\necho 'the token for github.com has expired' >&2\nexit 1\n", "", "the token for github.com has expired"},
		{"silent failure", "#!/bin/sh\nexit 1\n", "", "gh exited 1 and named no reason"},
		{"other status", "#!/bin/sh\necho 'boom' >&2\nexit 2\n", "", "boom"},
		{"other status, silent", "#!/bin/sh\nexit 4\n", "", "gh exited 4 and named no reason"},
		{"no login said with another status", "#!/bin/sh\necho 'no oauth token found for github.com' >&2\nexit 2\n", "", "no oauth token found for github.com"},
		{"ended by a signal", "#!/bin/sh\nkill -9 $$\n", "", "gh ended without an exit status (signal: killed) and named no reason"},
		{"exit 0 without output", "#!/bin/sh\nexit 0\n", "", "gh exited 0 and printed no token"},
		{"exit 0 with blank output", "#!/bin/sh\nprintf '  \\n\\n'\n", "", "gh exited 0 and printed no token"},
		{"token", "#!/bin/sh\necho gh-cli-token\n", "gh-cli-token", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeGHStub(t, tc.script)
			start := time.Now()
			token, refusal := ResolveAuthTokenRefusal(t.Context(), "")
			if token != tc.token || refusal != tc.refusal {
				t.Fatalf("got token %q refusal %q, want %q and %q", token, refusal, tc.token, tc.refusal)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("the lookup took %v, want under a second", elapsed)
			}
			if got := ResolveAuthTokenContext(t.Context(), ""); got != tc.token {
				t.Fatalf("ResolveAuthTokenContext: got %q, want %q", got, tc.token)
			}
		})
	}
}
