package agenthook

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// signInStopReviewAccount writes gh's hosts.yml of a fresh configuration folder; an empty text writes no file.
func signInStopReviewAccount(t *testing.T, hosts string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GH_CONFIG_DIR", dir)
	if hosts != "" {
		if err := os.WriteFile(filepath.Join(dir, "hosts.yml"), []byte(hosts), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// fixtureStopReviewAccount is the account that TestMain signs gh in with for every test of the package.
const fixtureStopReviewAccount = "user:fixture"

const secondAccountHosts = "github.com:\n    users:\n        first:\n        second:\n    user: second\nghe.example.com:\n    user: elsewhere\n"

// TestReadStopReviewAccount names the account as gh picks it: a token of the environment, then the signed-in user.
func TestReadStopReviewAccount(t *testing.T) {
	for _, tc := range []struct{ name, hosts, want string }{
		{"active user", secondAccountHosts, "user:second"},
		{"not signed in", "", ""},
		{"one other host, which gh then asks", "ghe.example.com:\n    user: elsewhere\n", stopReviewAccountUnread},
		{"two other hosts", "ghe.example.com:\n    user: elsewhere\ngit.example.org:\n    user: third\n", ""},
		{"signed in without a name", "github.com:\n    oauth_token: fixture\n", stopReviewAccountUnread},
		{"malformed", "github.com: [", stopReviewAccountUnread},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := signInStopReviewAccount(t, tc.hosts)
			if got := readStopReviewAccount("elsewhere"); got != tc.want {
				t.Fatalf("account %q, want %q", got, tc.want)
			}
			t.Setenv("GH_CONFIG_DIR", filepath.Base(dir))
			if got := readStopReviewAccount(filepath.Dir(dir)); got != tc.want {
				t.Fatalf("relative folder: account %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("directory in place of the file", func(t *testing.T) {
		if err := os.Mkdir(filepath.Join(signInStopReviewAccount(t, ""), "hosts.yml"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := readStopReviewAccount("elsewhere"); got != stopReviewAccountUnread {
			t.Fatalf("unreadable account named %q", got)
		}
	})
}

// TestReadStopReviewAccount_Token puts a token before the signed-in user and never keeps its text.
func TestReadStopReviewAccount_Token(t *testing.T) {
	signInStopReviewAccount(t, secondAccountHosts)
	seen := map[string]bool{"user:second": true}
	for _, set := range [][2]string{{"GITHUB_TOKEN", "fixture-one"}, {"GH_TOKEN", "fixture-two"}} {
		t.Setenv(set[0], set[1])
		got := readStopReviewAccount("elsewhere")
		if seen[got] || !strings.HasPrefix(got, "token:") || strings.Contains(got, set[1]) {
			t.Fatalf("%s gives account %q after %v", set[0], got, seen)
		}
		seen[got] = true
	}
}

// TestReadStopReviewAccount_Host reads no account while GH_HOST or the only host of hosts.yml sends gh elsewhere, a token of
// the environment included.
func TestReadStopReviewAccount_Host(t *testing.T) {
	signInStopReviewAccount(t, secondAccountHosts)
	for host, want := range map[string]string{"": "user:second", "GitHub.com": "user:second", "ghe.example.com": stopReviewAccountUnread} {
		t.Setenv("GH_HOST", host)
		if got := readStopReviewAccount("elsewhere"); got != want {
			t.Errorf("GH_HOST=%q: account %q, want %q", host, got, want)
		}
	}
	t.Setenv("GH_TOKEN", "fixture")
	t.Setenv("GH_HOST", "ghe.example.com")
	if got := readStopReviewAccount("elsewhere"); got != stopReviewAccountUnread {
		t.Errorf("token while GH_HOST names another host: account %q", got)
	}
	t.Setenv("GH_HOST", "")
	signInStopReviewAccount(t, "ghe.example.com:\n    user: elsewhere\n")
	if got := readStopReviewAccount("elsewhere"); got != stopReviewAccountUnread {
		t.Errorf("token beside one other host: account %q", got)
	}
}

// TestGHConfigDir follows the order that gh documents.
func TestGHConfigDir(t *testing.T) {
	t.Setenv("GH_CONFIG_DIR", "")
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if dir, err := ghConfigDir(); err != nil || dir != filepath.Join(xdg, "gh") {
		t.Fatalf("XDG_CONFIG_HOME gives %q, %v", dir, err)
	}
	t.Setenv("GH_CONFIG_DIR", "own-folder")
	if dir, err := ghConfigDir(); err != nil || dir != "own-folder" {
		t.Fatalf("GH_CONFIG_DIR gives %q, %v", dir, err)
	}
}

// TestStopReviewOtherAccount lets a completed verdict decide a paced stop, a failed one and the fast path only for the
// account it was read for.
func TestStopReviewOtherAccount(t *testing.T) {
	const thread = "Own pull request example/widget#7: main.go:9 by review-bot"
	for _, tc := range []struct {
		name, stored, hosts string
		decides             bool
	}{
		{"same account", "user:second", secondAccountHosts, true},
		{"other account", "user:first", secondAccountHosts, false},
		{"stored without an account", "", secondAccountHosts, false},
		{"unread account", stopReviewAccountUnread, "github.com: [", false},
		{"stored without an account while gh is signed out", "", "", false},
	} {
		for _, outcome := range []Outcome{Allow, Deny} {
			t.Run(fmt.Sprintf("%s/deny=%t", tc.name, outcome == Deny), func(t *testing.T) {
				signInStopReviewAccount(t, tc.hosts)
				checkStopReviewAccount(t, tc.stored, outcome, tc.decides, thread)
			})
		}
	}
}

// checkStopReviewAccount stores a completed verdict of one account and asks all three readers of the cache.
func checkStopReviewAccount(t *testing.T, account string, outcome Outcome, decides bool, thread string) {
	t.Helper()
	_, now, root, path := pacedStopReviews(t, true)
	stored := stopReviewCache{Repository: "example/widget", Account: account, Head: "same-head",
		CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: outcome}}
	if outcome == Deny {
		stored.Verdict.Reason = thread
	}
	writeStopReviewRecord(t, path, stored)
	if got := evaluateStopReviewThreads(t.Context(), root); !decides {
		assertStopReviewDeferred(t, got)
	} else if got.Outcome != outcome || !strings.Contains(got.Notice, "newest completed read") {
		t.Fatalf("own completed read did not decide: %+v", got)
	}
	live := Verdict{Outcome: Skip, Reason: "live failure"}
	owner := stopReviewOwner{repository: "example/widget", head: "same-head", account: readStopReviewAccount("elsewhere")}
	stored.CheckedAt = *now
	writeStopReviewRecord(t, path, stored)
	if got := stopReviewFallback(t.Context(), path, owner, *now, live, os.ErrDeadlineExceeded); (got.Outcome != Skip) != decides {
		t.Fatalf("fallback after a failed read: %+v", got)
	}
	if _, hit := loadStopReviewCache(t.Context(), path, "example/widget", owner.account, "same-head", *now); hit != (decides && outcome == Allow) {
		t.Fatalf("fast path hit=%t", hit)
	}
}

// TestStopReviewAccountPublished stores the account with a completed read, also over a newer one of another account.
func TestStopReviewAccountPublished(t *testing.T) {
	signInStopReviewAccount(t, secondAccountHosts)
	now, _ := installStopReviewRetryClock(t)
	fixture := &rateLimitedStopReviews{stopReviewFixture: reviewFixture()}
	root, path := installRateLimitedStopReviews(t, fixture)
	writeStopReviewCache(t, path, stopReviewCache{Repository: "example/widget", Account: "user:first", Head: "same-head",
		CheckedAt: now.Add(time.Minute), Verdict: Verdict{Outcome: Allow}})
	if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Deny {
		t.Fatalf("open thread passed: %+v", got)
	}
	if cache := storedStopReviewCache(t, path); cache.Account != "user:second" || cache.Verdict.Outcome != Deny {
		t.Fatalf("completed read not stored for its account: %+v", cache)
	}
}

// TestStopReviewAccountKeepsRecord leaves the record of another account alone when the account that stops cannot be read,
// is none or changes while the read runs: no later stop could use what would replace it.
func TestStopReviewAccountKeepsRecord(t *testing.T) {
	for name, hosts := range map[string][2]string{
		"signed out": {"", ""}, "unread": {"github.com: [", "github.com: ["}, "switched during the read": {secondAccountHosts, "github.com:\n    user: third\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := signInStopReviewAccount(t, hosts[0])
			now, _ := installStopReviewRetryClock(t)
			fixture := &rateLimitedStopReviews{stopReviewFixture: reviewFixture()}
			root, path := installRateLimitedStopReviews(t, switchingStopReviews{fixture, filepath.Join(dir, "hosts.yml"), hosts[1]})
			kept := stopReviewCache{Repository: "example/widget", Account: "user:first", Head: "same-head", CheckedAt: *now, Verdict: Verdict{Outcome: Allow}}
			writeStopReviewCache(t, path, kept)
			if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Deny {
				t.Fatalf("open thread passed: %+v", got)
			}
			if cache := storedStopReviewCache(t, path); cache.Account != "user:first" || cache.Verdict.Outcome != Allow {
				t.Fatalf("the record of another account is replaced: %+v", cache)
			}
		})
	}
}

// TestStopReviewUnreadAccountEndsDeferral ends a run of deferrals with a completed read although its verdict is not stored: gh
// is signed in and its hosts.yml does not say as whom. The verdict of another account stays in the record.
func TestStopReviewUnreadAccountEndsDeferral(t *testing.T) {
	signInStopReviewAccount(t, "github.com:\n    oauth_token: fixture\n")
	fixture, now, root, path := pacedStopReviews(t, true)
	fixture.snapshot.Threads = nil
	writeStopReviewCache(t, path, stopReviewCache{Repository: "example/widget", Account: "user:first", Head: "same-head",
		CheckedAt: now.Add(-time.Hour), Verdict: Verdict{Outcome: Allow}})
	paced := fixture.ownErr
	assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
	if storedStopReviewCache(t, path).DeferredSince.IsZero() {
		t.Fatal("the paced stop opened no run")
	}
	*now = now.Add(10 * time.Minute)
	fixture.ownErr = nil
	if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Allow || got.Notice != "" {
		t.Fatalf("completed read: %+v", got)
	}
	if cache := storedStopReviewCache(t, path); !cache.DeferredSince.IsZero() || cache.Account != "user:first" || !cache.Complete {
		t.Fatalf("the run is open or the stored verdict is gone: %+v", cache)
	}
	*now = now.Add(3 * time.Hour)
	fixture.ownErr = paced
	assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
}

// switchingStopReviews writes another hosts.yml while the batch is read, as `gh auth switch` does.
type switchingStopReviews struct {
	*rateLimitedStopReviews
	path, hosts string
}

func (r switchingStopReviews) ReadBatch(ctx context.Context, repo string, numbers []int) (map[int]forge.ReviewSnapshot, error) {
	if err := os.WriteFile(r.path, []byte(r.hosts), 0o600); err != nil {
		return nil, err
	}
	return r.rateLimitedStopReviews.ReadBatch(ctx, repo, numbers)
}

// TestStopReviewPartialPageOverStored denies on the open thread of a partly read pull request although a completed read of a
// few minutes ago allowed the stop.
func TestStopReviewPartialPageOverStored(t *testing.T) {
	signInStopReviewAccount(t, secondAccountHosts)
	fixture, now, root, path := pacedStopReviews(t, false)
	fixture.batchSnapshots = map[int]forge.ReviewSnapshot{7: partialStopReview(false)}
	writeStopReviewCache(t, path, stopReviewCache{Repository: "example/widget", Account: "user:second", Head: "same-head",
		CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Allow}})
	if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Deny || !strings.Contains(got.Reason, "#7 has 1 unresolved") {
		t.Fatalf("a stored verdict hides the thread that was seen: %+v", got)
	}
}

// partialStopReview is the first page of pull request 7, with its one thread open or resolved.
func partialStopReview(resolved bool) forge.ReviewSnapshot {
	snapshot := reviewFixture().snapshot
	snapshot.Partial = true
	snapshot.Threads[0].Resolved = resolved
	return snapshot
}

// TestStopReviewPartialPage denies on an open thread of the first page although pacing stopped the next one, and calls the
// pull request unread when that page shows none.
func TestStopReviewPartialPage(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		fixture, _, root, path := pacedStopReviews(t, false)
		fixture.batchSnapshots = map[int]forge.ReviewSnapshot{7: partialStopReview(resolved)}
		got := evaluateStopReviewThreads(t.Context(), root)
		if !strings.Contains(got.Notice, "unread: #7") {
			t.Fatalf("resolved=%t: a partial read is not named unread: %+v", resolved, got)
		}
		if resolved {
			assertStopReviewDeferred(t, got)
		} else if got.Outcome != Deny || !strings.Contains(got.Reason, "#7 has 1 unresolved") {
			t.Fatalf("the thread that was seen is lost: %+v", got)
		}
		if storedStopReviewCache(t, path).Complete {
			t.Fatal("a partial read is stored as complete")
		}
	}
}

// TestKeepStopReviewSnapshots lets a later partial snapshot replace an earlier one only when it shows an open thread, and a
// later complete one replace every earlier one.
func TestKeepStopReviewSnapshots(t *testing.T) {
	open, clean := partialStopReview(false), partialStopReview(true)
	complete := reviewFixture().snapshot
	complete.Threads = nil
	for _, tc := range []struct {
		name                string
		before, later, want forge.ReviewSnapshot
	}{
		{"complete, then a clean page", complete, clean, complete},
		{"complete, then an open thread", complete, open, open},
		{"open thread, then a clean page", open, clean, open},
		{"clean page, then an open thread", clean, open, open},
		{"open thread, then complete", open, complete, complete},
	} {
		known := map[int]forge.ReviewSnapshot{7: tc.before}
		keepStopReviewSnapshots(known, map[int]forge.ReviewSnapshot{7: tc.later, 8: tc.later})
		if known[7].Partial != tc.want.Partial || hasOpenThread(known[7]) != hasOpenThread(tc.want) || known[8].Partial != tc.later.Partial {
			t.Errorf("%s: %+v", tc.name, known)
		}
	}
}

// TestStopReviewLaterPages denies on an open thread of the second page although pacing stopped the third one.
func TestStopReviewLaterPages(t *testing.T) {
	installStopReviewRetryClock(t)
	thread := func(resolved bool) string {
		return fmt.Sprintf(`{"id":"t","path":"main.go","line":9,"isResolved":%t,"comments":{"nodes":[{"createdAt":"2026-11-01T18:00:00Z"}]}}`, resolved)
	}
	page := func(cursor, thread string) string {
		return fmt.Sprintf(`{"number":7,"state":"OPEN","headRefOid":"aaaa","headRefName":"fix/fixture","reviewThreads":{"pageInfo":{"hasNextPage":true,"endCursor":%q},"nodes":[%s]}}`, cursor, thread)
	}
	reader := forge.GHReviewReader{Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		switch {
		case args[0] == "pr":
			return []byte(`[{"number":7}]`), nil
		case strings.Contains(line, "pr7:pullRequest"):
			return []byte(`{"data":{"repository":{"pr7":` + page("one", thread(true)) + `}}}`), nil
		case strings.Contains(line, "threadsAfter=one"):
			return []byte(`{"data":{"repository":{"pullRequest":` + page("two", thread(false)) + `}}}`), nil
		}
		return nil, pacedStopReviewError(localCapMessage)
	}}
	root, _ := installRateLimitedStopReviews(t, reader)
	got := evaluateStopReviewThreads(t.Context(), root)
	if got.Outcome != Deny || !strings.Contains(got.Reason, "#7 has 1 unresolved") || !strings.Contains(got.Notice, "unread: #7") {
		t.Fatalf("the thread on the second page is lost: %+v", got)
	}
}
