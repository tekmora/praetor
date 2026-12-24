package util

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultCommandTimeout bounds any subprocess started through RunCommand whose
	// context does not already carry a deadline (HISS-02).
	DefaultCommandTimeout = 30 * time.Second
	// DefaultAuthTokenTimeout bounds the gh CLI token lookup, which can block on a
	// locked OS keyring.
	DefaultAuthTokenTimeout = 15 * time.Second
	// CommandWaitDelay bounds how long RunCommand waits for output pipes still held by
	// descendants after the direct child exited or the context expired. On Unix it is also
	// the grace a command asked to stop gets before it is killed: SIGTERM when its context
	// ends, or the signal that is ending this process (TerminateCommandsOnSignal).
	CommandWaitDelay = 5 * time.Second
)

// ErrRepoIdentityUnresolved is returned by ResolveRepoIdentity when neither the git
// origin remote nor the directory layout identifies an owner and repository, and by
// ReadOriginRemote and ResolveRemoteIdentity when the origin remote does not.
var ErrRepoIdentityUnresolved = errors.New("util: unable to resolve repository owner and name")

// ErrSymlinkDestination is returned by WriteFileNoFollow when the destination exists and
// is a symbolic link, or exists and is not a regular file.
var ErrSymlinkDestination = errors.New("util: refusing to write through a non-regular destination")

// MaxErrorBodyBytes bounds how much of an HTTP error response body is read into memory, and
// how much command diagnostic text an error may embed.
const MaxErrorBodyBytes = 64 * 1024

// MaxErrorBodyPreview bounds how much of a forge response body BodyPreview embeds in an
// error string that ends up on a terminal or inside a receipt.
const MaxErrorBodyPreview = 256

// ReadErrorBody reads the excerpt of an HTTP error response that may be embedded in an
// error message. The read is bounded by MaxErrorBodyBytes, so neither a hostile nor a
// misconfigured endpoint can stream an unbounded body into memory, and the excerpt goes
// through BodyPreview, so it is bounded and free of control characters and escape
// sequences. A read failure is reported rather than silently yielding a truncated body
// (HISS-07).
func ReadErrorBody(r io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(r, MaxErrorBodyBytes))
	excerpt := BodyPreview(data)
	if err != nil {
		return fmt.Sprintf("%s [reading the response body failed: %s]", excerpt, BodyPreview([]byte(err.Error())))
	}
	return excerpt
}

// BodyPreview renders a bounded, control-character-free excerpt of a response body so that
// a hostile or misconfigured endpoint cannot flood a terminal or inject escape sequences.
// Line breaks and tabs become spaces, every other control character or invalid UTF-8 byte
// becomes '.', and a body longer than MaxErrorBodyPreview bytes is cut and marked.
func BodyPreview(body []byte) string {
	truncated := false
	if len(body) > MaxErrorBodyPreview {
		body = body[:MaxErrorBodyPreview]
		truncated = true
	}
	var sb strings.Builder
	for _, r := range string(body) {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			sb.WriteByte(' ')
		case unicode.IsControl(r) || r == unicode.ReplacementChar:
			sb.WriteByte('.')
		default:
			sb.WriteRune(r)
		}
	}
	out := strings.TrimSpace(sb.String())
	if truncated {
		out += "... (truncated)"
	}
	return out
}

// TruncateExcerpt shortens s to at most limit bytes, marking that it was cut.
func TruncateExcerpt(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	return s[:limit] + "... [truncated]"
}

// outputCut stands where TruncateOutput left text out.
const outputCut = "\n... [truncated] ...\n"

// TruncateOutput shortens the output of a command to at most limit bytes of it and keeps both ends: the first quarter, which names what ran, and
// the end, where a failing command says why. TruncateExcerpt keeps the start alone, and a test run of 23 minutes lost the name of its failed test.
// Both cuts fall between runes: the bytes of a rune a cut split are left out, as is any other byte of a kept part that is no UTF-8.
func TruncateOutput(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	head := limit / 4
	return strings.ToValidUTF8(s[:head], "") + outputCut + strings.ToValidUTF8(s[len(s)-(limit-head):], "")
}

// WriteFileNoFollow writes data to path, refusing to write through a symbolic link.
//
// os.WriteFile follows symlinks and truncates their target, so a repository that ships a
// tracked ledger path (.workingdir/BACKLOG.md, .workingdir/milestones.json, docs/wiki/*)
// as a link to a file outside the repository can redirect praetor's own writes onto that
// file. The destination is inspected with an lstat that does not follow the final path
// component, and anything that exists but is not a regular file is rejected before the
// write.
//
// The write is atomic and pinned (BUG-826, BUG-827): path's directory is opened once as an
// os.Root, and the inspection, a temp-file write with fsync, and the rename onto path all
// resolve against that handle (WriteFileAtomic's implementation). A crash or a failed write
// leaves the previous ledger intact instead of truncated; an ancestor swapped for a
// symbolic link after the directory is opened cannot move the write; and a link planted at
// path after the inspection is replaced by the rename, never written through.
//
// path's directory is opened as given: its ancestors, symbolic links included, are
// followed, because without a root there is nothing for a link to escape. A caller writing
// an untrusted relative path below a root (a tracked ledger path inside a repository) uses
// WriteFileConfined, which keeps every ancestor confined to the root up to the write.
//
// perm keeps WriteFileSecure's ceiling: a zero perm selects SecureFilePerm, world-writable
// or non-permission bits are refused, a new file is created with perm under the process
// umask, and a replaced file keeps only the bits it already had that perm also grants.
// An existing file without its owner-write bit is refused with an error wrapping
// os.ErrPermission, as the in-place writer's open refused it, even though the rename itself
// would only need a writable directory. As with every rename-based writer, the directory
// must be writable and the replacement is a new inode: hard links to the old file keep the
// old contents, and its owner and extended attributes do not carry forward.
func WriteFileNoFollow(path string, data []byte, perm os.FileMode) error {
	perm, err := effectivePerm(perm, SecureFilePerm)
	if err != nil {
		return err
	}
	return inParentDirectory(path, func(dir *os.Root, name string) error {
		return replaceNoFollow(dir, name, path, data, perm)
	})
}

// WriteFileConfined is WriteFileNoFollow for rel below root, confined through the whole
// write (BUG-826). rel first passes ConfinePath's check; its directory is then opened
// through a pinned handle on root (os.Root), which follows a link only while it stays
// inside root, and WriteFileNoFollow's inspection, atomic replace and permission ceiling
// run against that directory. An ancestor swapped for an escaping link after the check is
// refused instead of followed, which a ConfinePath result handed to WriteFileNoFollow
// cannot guarantee.
//
// rel's directory must exist; MkdirConfined creates it. root's own path is resolved when
// it is opened (it is the caller's chosen boundary, and macOS ships /var and /tmp as
// links). A rel naming root itself is refused with ErrRootItself, and an in-root link with
// an absolute target is refused too, since os.Root follows only relative links. An escape
// is ErrPathEscapesRoot whether the check or the pinned handle refuses it.
func WriteFileConfined(root, rel string, data []byte, perm os.FileMode) error {
	perm, err := effectivePerm(perm, SecureFilePerm)
	if err != nil {
		return err
	}
	absRoot, inside, err := confineBelow(root, rel)
	if err != nil {
		return err
	}
	return writeConfined(absRoot, inside, data, perm)
}

// ErrDirectoryPath refuses a file path that names a directory: one ending in a path
// separator, or whose last element is "." or "..".
var ErrDirectoryPath = errors.New("path names a directory, not a file")

// SplitFilePath splits an operator-named file path into the directory the confined
// readers and writers anchor at and the file name below it. filepath.Base drops a trailing
// separator, so `out/` would split into out and out and a write would land in out/out; such
// a path, and one whose last element is "." or "..", is ErrDirectoryPath instead.
func SplitFilePath(path string) (dir, name string, err error) {
	if path == "" || os.IsPathSeparator(path[len(path)-1]) {
		return "", "", fmt.Errorf("%w: %q", ErrDirectoryPath, path)
	}
	name = filepath.Base(path)
	if name == "." || name == ".." {
		return "", "", fmt.Errorf("%w: %q", ErrDirectoryPath, path)
	}
	return filepath.Dir(path), name, nil
}

// WriteFileAt is WriteFileConfined for an operator-named file path, confined to the
// directory that holds it (SplitFilePath).
func WriteFileAt(path string, data []byte, perm os.FileMode) error {
	dir, name, err := SplitFilePath(path)
	if err != nil {
		return err
	}
	return WriteFileConfined(dir, name, data, perm)
}

// writeConfined is WriteFileConfined after the check: inside's directory resolves through
// the pinned handle on absRoot, and an escape the handle refuses is classified by
// classifyEscape.
func writeConfined(absRoot, inside string, data []byte, perm os.FileMode) error {
	return inConfinedParent(absRoot, inside, func(dir *os.Root, name string) error {
		return replaceNoFollow(dir, name, filepath.Join(absRoot, inside), data, perm)
	})
}

// inConfinedParent runs fn with a pinned handle on inside's directory, opened through the
// handle on absRoot, and inside's final element. It refuses an inside naming absRoot itself
// with ErrRootItself, and an escape the handle refuses is classified by classifyEscape. It
// is the post-check step writeConfined and writeConfinedExclusive share.
func inConfinedParent(absRoot, inside string, fn func(dir *os.Root, name string) error) error {
	if inside == "." {
		return fmt.Errorf("%w: %q", ErrRootItself, absRoot)
	}
	return classifyEscape(absRoot, inside, inRoot(absRoot, filepath.Dir(inside), func(dir *os.Root) error {
		return fn(dir, filepath.Base(inside))
	}))
}

// replaceNoFollow is the no-follow write shared by WriteFileNoFollow and WriteFileConfined:
// it refuses a destination that is a link or not a regular file and replaces name in dir
// atomically under the permission ceiling. path only labels errors.
func replaceNoFollow(dir *os.Root, name, path string, data []byte, perm os.FileMode) error {
	mode, err := noFollowPermission(dir, name, path, perm)
	if err != nil {
		return err
	}
	return replaceAtomically(dir, name, data, mode)
}

// noFollowPermission refuses a destination that exists but is a symbolic link, is not a
// regular file, or lacks its owner-write bit, and returns the mode its replacement takes:
// perm as a ceiling on the umask-filtered creation mode for a new file, or the existing
// bits intersected with perm for a file being replaced.
//
// The owner-write check keeps the write protection the in-place writer honored: a rename
// needs write permission on the directory only, so without it a file its owner made
// read-only would be replaced silently. Go reports a Windows read-only file without the
// bit as well, so the refusal is the same on every platform.
func noFollowPermission(dir *os.Root, name, path string, perm os.FileMode) (filePermission, error) {
	info, err := dir.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return filePermission{mode: perm}, nil
	case err != nil:
		return filePermission{}, fmt.Errorf("util: inspect write destination %q: %w", path, err)
	case info.Mode()&os.ModeSymlink != 0:
		return filePermission{}, fmt.Errorf("%w: %q is a symbolic link", ErrSymlinkDestination, path)
	case !info.Mode().IsRegular():
		return filePermission{}, fmt.Errorf("%w: %q is not a regular file", ErrSymlinkDestination, path)
	case info.Mode().Perm()&ownerWriteBit == 0:
		return filePermission{}, fmt.Errorf("util: %q is write-protected (mode %#o): %w",
			path, info.Mode().Perm(), os.ErrPermission)
	}
	return filePermission{mode: perm & info.Mode().Perm(), exact: true}, nil
}

// ReadFileNoFollow reads path, refusing to read through a symbolic link.
//
// It is the read-side counterpart of WriteFileNoFollow: a ledger or cache file that a
// hostile repository ships as a link to a file outside the tree must not be parsed as
// praetor's own state.
func ReadFileNoFollow(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("util: inspect %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %q is a symbolic link", ErrSymlinkDestination, path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrSymlinkDestination, path)
	}
	// #nosec G304 -- the destination has just been checked with os.Lstat to be a regular
	// file that is not a symbolic link; callers pass repository-local ledger paths.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("util: read %q: %w", path, err)
	}
	return data, nil
}

// PathExists returns true if path exists on the filesystem.
func PathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// FileExists returns true if path exists and is not a directory.
func FileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// DirExists returns true if path exists and is a directory.
func DirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// CleanGitURL normalizes git remote URLs (SSH, HTTPS, git://).
func CleanGitURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimSuffix(trimmed, "/")
	trimmed = strings.TrimSuffix(trimmed, ".git")
	return strings.TrimSuffix(trimmed, "/")
}

// ErrGitRemoteNotNetwork is returned by ParseGitRemote for a remote that does not name a
// network host: a local path, a file:// URL, a Windows drive path or an unsupported scheme.
var ErrGitRemoteNotNetwork = errors.New("util: git remote does not name a network host and repository")

// maxRemoteExcerptBytes bounds how much of a rejected remote an error repeats.
const maxRemoteExcerptBytes = 256

// GitRemote is a network git remote split into the host it talks to and the repository
// path on that host.
type GitRemote struct {
	// Host is the lower-cased host name, without user info, port or trailing dot.
	Host string
	// Path is the repository path on Host without surrounding slashes or ".git", such as
	// "acme/widgets", or "group/subgroup/widgets" on a forge with nested namespaces.
	Path string
	// Owner and Repo are the last two segments of Path, as ExtractOwnerAndRepo reports them.
	Owner string
	Repo  string
}

// gitRemoteSchemes are the URL schemes git uses to reach a network host.
var gitRemoteSchemes = map[string]bool{"https": true, "http": true, "ssh": true, "git": true, "git+ssh": true}

// ParseGitRemote parses a network git remote, as ParseGitRemoteURL accepts it, into its
// lower-cased host and its repository path without ".git". A remote that is not a
// network remote, or whose path has fewer than two segments, is ErrGitRemoteNotNetwork,
// so a caller that compares the host can never mistake a directory for a forge.
func ParseGitRemote(raw string) (GitRemote, error) {
	parsed, err := ParseGitRemoteURL(raw)
	if err != nil {
		return GitRemote{}, err
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	path := strings.Trim(CleanGitURL(parsed.Path), "/")
	owner, repo := extractPathStyle(path)
	if host == "" || owner == "" || repo == "" {
		return GitRemote{}, fmt.Errorf("%w: %q lacks a host or an <owner>/<repo> path", ErrGitRemoteNotNetwork, remoteExcerpt(raw))
	}
	return GitRemote{Host: host, Path: path, Owner: owner, Repo: repo}, nil
}

// ParseGitRemoteURL parses a network git remote into a URL: a URL with an https, http,
// ssh, git or git+ssh scheme, or git's scp-like [user@]host:path form, which becomes
// ssh://host/path. User info, query and fragment are removed; the host's case, the port
// and the path, ".git" included, stay as written. Anything else, including a local path,
// a file:// URL, a Windows drive path and a remote-helper address such as ext::..., is
// ErrGitRemoteNotNetwork. The error repeats the remote only with its user info redacted.
func ParseGitRemoteURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, reason := parseNetworkRemote(trimmed)
	if reason != "" {
		return nil, fmt.Errorf("%w: %q: %s", ErrGitRemoteNotNetwork, remoteExcerpt(trimmed), reason)
	}
	return parsed, nil
}

// parseNetworkRemote does ParseGitRemoteURL's work and reports a rejection as a fixed
// reason, never as an underlying error: net/url quotes the whole raw URL in its errors,
// user info included.
func parseNetworkRemote(trimmed string) (*url.URL, string) {
	if trimmed == "" || strings.ContainsFunc(trimmed, unicode.IsControl) || strings.ContainsAny(trimmed, " \\") {
		return nil, "empty, or contains a control character, space or backslash"
	}
	rawURL := trimmed
	if !strings.Contains(trimmed, "://") {
		var reason string
		if rawURL, reason = scpRemoteURL(trimmed); reason != "" {
			return nil, reason
		}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, "not a well-formed URL"
	}
	if reason := networkRemoteReason(parsed); reason != "" {
		return nil, reason
	}
	parsed.User = nil
	parsed.RawQuery, parsed.Fragment, parsed.RawFragment, parsed.ForceQuery = "", "", "", false
	return parsed, ""
}

// networkRemoteReason explains why a parsed URL is not a network git remote, or returns "".
func networkRemoteReason(parsed *url.URL) string {
	if !gitRemoteSchemes[strings.ToLower(parsed.Scheme)] || parsed.Opaque != "" {
		return "scheme is not a network git transport"
	}
	// Only a bracketed IPv6 literal may leave a colon in the host name.
	host := parsed.Hostname()
	if host == "" || (strings.Contains(host, ":") && !strings.HasPrefix(parsed.Host, "[")) {
		return "no valid host"
	}
	if strings.Trim(parsed.Path, "/") == "" {
		return "no repository path"
	}
	return ""
}

// scpRemoteURL rewrites git's scp-like [user@]host:path as ssh://host/path, or explains
// why the string is not one.
func scpRemoteURL(trimmed string) (string, string) {
	// git reads host:path as scp-like only when no slash precedes the first colon; any
	// other string without "://" is a local path.
	hostPart, path, found := strings.Cut(trimmed, ":")
	if !found || strings.Contains(hostPart, "/") {
		return "", "local path"
	}
	if strings.HasPrefix(path, ":") {
		return "", "remote-helper address <transport>::<address>"
	}
	if at := strings.LastIndexByte(hostPart, '@'); at >= 0 {
		hostPart = hostPart[at+1:]
	}
	if len(hostPart) < 2 || strings.ContainsAny(hostPart, "[]?#") {
		// A one-letter host is a Windows drive such as C:, which git treats as local.
		return "", "drive letter or invalid scp host"
	}
	if strings.Contains(path, "@") {
		// user:password@host:path reads as host "user"; refuse it rather than carry the
		// password on as part of a path.
		return "", "scp path contains @"
	}
	return "ssh://" + hostPart + "/" + strings.TrimPrefix(path, "/"), ""
}

// remoteExcerpt renders a remote for an error message with everything up to its last "@"
// redacted, since user info may carry a token, and bounded to maxRemoteExcerptBytes. The
// last "@" is used because a password may itself contain "/" or ":".
func remoteExcerpt(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if at := strings.LastIndexByte(trimmed, '@'); at >= 0 {
		prefix := ""
		if scheme, _, found := strings.Cut(trimmed[:at], "://"); found && !strings.ContainsAny(scheme, "@:/") {
			prefix = scheme + "://"
		}
		trimmed = prefix + "<redacted>@" + trimmed[at+1:]
	}
	return TruncateExcerpt(trimmed, maxRemoteExcerptBytes)
}

// ExtractOwnerAndRepo returns owner and repository name from a git URL. A network remote
// goes through ParseGitRemote; any other string, such as a local path, falls back to its
// last two slash-separated segments.
func ExtractOwnerAndRepo(raw string) (owner, repo string) {
	if remote, err := ParseGitRemote(raw); err == nil {
		return remote.Owner, remote.Repo
	}
	trimmed := CleanGitURL(raw)
	if trimmed == "" {
		return "", ""
	}
	if o, r, ok := extractSSHStyle(trimmed); ok {
		return o, r
	}
	return extractPathStyle(trimmed)
}

// extractSSHStyle handles scp-like remotes such as git@github.com:owner/repo.
func extractSSHStyle(trimmed string) (owner, repo string, ok bool) {
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return "", "", false
	}
	idx := strings.LastIndex(trimmed, ":")
	if idx == -1 {
		return "", "", false
	}
	parts := strings.Split(trimmed[idx+1:], "/")
	if len(parts) >= 2 {
		return parts[len(parts)-2], parts[len(parts)-1], true
	}
	if len(parts) == 1 && parts[0] != "" {
		return "", parts[0], true
	}
	return "", "", false
}

// extractPathStyle handles URL-shaped remotes by taking the last two path segments.
func extractPathStyle(trimmed string) (owner, repo string) {
	parts := strings.Split(trimmed, "/")
	filtered := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) >= 2 {
		return filtered[len(filtered)-2], filtered[len(filtered)-1]
	}
	if len(filtered) == 1 {
		return "", filtered[0]
	}
	return "", ""
}

// maxCommandDiagnosticBytes bounds how much of a failed command's standard error RunCommand
// embeds in its error, on the same terms MaxErrorBodyBytes bounds an HTTP error body.
const maxCommandDiagnosticBytes = MaxErrorBodyBytes

// RunCommand executes a command and returns its trimmed standard output.
//
// Standard error never mixes into the returned text, which callers parse as paths, JSON or
// tokens: a warning printed by a successful run is not data (BUG-847). When the command
// fails, the error holds all of its captured standard error and its text quotes up to 64 KiB of it, start and end, so
// the reason still reaches whoever reports the failure; FailureText and FailureParts give a reader all of it. The
// returned text is the standard output produced before the failure. errors.Is and errors.As still see the underlying *exec.ExitError and
// context error.
//
// RunCommand shares RunCommandBytes' execution boundary (HISS-19). HISS-02: a nil context,
// or one without a deadline, is given DefaultCommandTimeout. Each stream is capped at
// MaxCommandOutputBytes and an overflow cancels the command. On Unix the child runs in its
// own process group. Cancellation sends that group SIGTERM, so git can remove its locks,
// and the child is killed if it is still running CommandWaitDelay later; the group is
// killed on return, so a grandchild cannot outlive the call (BUG-889). The group no longer
// receives a terminal's Ctrl-C, so a program's main calls TerminateCommandsOnSignal, or
// CancelCommandsOnSignal for work that cleans up after itself, to forward that signal to it.
// The child's environment follows commandEnvironment: without WithCommandEnvironment it
// inherits the ambient one minus the variables that bind git to a repository (BUG-886).
// On Windows a batch file runs through cmd.exe as RunCommandBytes describes (#538).
func RunCommand(ctx context.Context, dir string, name string, args ...string) (string, error) {
	// ensureDeadline also turns a nil context, which runBoundedCommand refuses, into one.
	ctx, cancel := ensureDeadline(ctx, DefaultCommandTimeout)
	defer cancel()
	result, err := runBoundedCommand(ctx, dir, name, MaxCommandOutputBytes, commandStreams{}, args)
	stdout := strings.TrimSpace(string(result.Stdout))
	if err != nil {
		return stdout, withCommandDiagnostic(err, result.Stderr)
	}
	return stdout, nil
}

// withCommandDiagnostic appends a failed command's trimmed, bounded standard error to err.
func withCommandDiagnostic(err error, stderr []byte) error {
	diagnostic := strings.TrimSpace(string(stderr))
	if err == nil || diagnostic == "" {
		// A command that succeeded stays a success whatever it printed: pasta warns on stderr
		// and exits 0, which a nil err wrapped with %w turned into "%!w(<nil>): ..." (#1822 CI).
		return err
	}
	return &diagnosticError{cause: err, stderr: diagnostic}
}

// diagnosticError is a failed command's error with its standard error. Its text quotes the start and the end of that
// stream; FailureText gives a reader that looks for a marker all of it.
type diagnosticError struct {
	cause  error
	stderr string
}

// Error names the cause and quotes the standard error within maxCommandDiagnosticBytes.
func (e *diagnosticError) Error() string {
	return e.cause.Error() + ": " + TruncateOutput(e.stderr, maxCommandDiagnosticBytes)
}

// Unwrap keeps the underlying *exec.ExitError and context error visible to errors.Is and errors.As.
func (e *diagnosticError) Unwrap() error { return e.cause }

// FailureParts splits a failed command's error into what failed, such as its exit status, and its whole captured
// standard error. For an error that carries none, status is err's text and stderr is empty. err must not be nil.
func FailureParts(err error) (status, stderr string) {
	var failed *diagnosticError
	if !errors.As(err, &failed) {
		return err.Error(), ""
	}
	return failed.cause.Error(), failed.stderr
}

// FailureText returns the text of err followed by the whole captured standard error of the failed command it carries,
// or the text of err alone when it carries none; "" for nil. A reader that looks for a marker in a failure uses it,
// since err.Error() leaves out the middle of a long standard error.
func FailureText(err error) string {
	if err == nil {
		return ""
	}
	var failed *diagnosticError
	if !errors.As(err, &failed) {
		return err.Error()
	}
	return err.Error() + "\n" + failed.stderr
}

// CommandDiagnostic appends a failed command's trimmed standard error, at most
// maxCommandDiagnosticBytes of it, to err, as RunCommand and the git probes in this package do.
// A caller outside util that runs RunGitProbe or RunCommandBytes itself uses it so its errors
// carry the command's own reason, such as the path git could not read. Blank stderr returns err
// unchanged; errors.Is and errors.As still see err.
func CommandDiagnostic(err error, stderr []byte) error {
	return withCommandDiagnostic(err, stderr)
}

// ensureDeadline returns a context guaranteed to carry a deadline. A nil context or one
// without a deadline (context.Background/TODO) is given fallback; an existing deadline is
// preserved. The returned cancel func is always non-nil and must be called.
func ensureDeadline(ctx context.Context, fallback time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, fallback)
}

// RunGit executes a git command through RunCommand and returns its trimmed standard output.
func RunGit(ctx context.Context, dir string, args ...string) (string, error) {
	return RunCommand(ctx, dir, "git", args...)
}

// RunGitBytes executes a git command through RunCommandBytes: the bounded-output form of
// RunGit, for a caller that needs standard output and standard error apart and byte-exact
// (NUL-separated listings, a probe whose empty streams carry meaning) or a cap below
// MaxCommandOutputBytes. It runs under the caller's environment exactly as RunGit does;
// RunGitProbe builds its isolated, read-only inspection on top of it.
func RunGitBytes(ctx context.Context, dir string, maxBytes int, args ...string) (CommandBytes, error) {
	return RunCommandBytes(ctx, dir, "git", maxBytes, args...)
}

// ReadOriginRemote reads the configured origin remote and parses it as a network remote
// (ParseGitRemote), host included. It is the one origin-remote reader: adoption,
// onboarding, the Paperclip harness, flavor scaffolds and the forge-sync origin check all
// read the remote through it, directly or through ResolveRemoteIdentity.
//
// It returns ErrRepoIdentityUnresolved when git answers that no origin remote is configured
// (git config exits 1), and ErrRepoIdentityUnresolved wrapping ErrGitRemoteNotNetwork when
// the remote is a local path, a file:// URL, or names no host and <owner>/<repo>: such a
// remote says where a copy sits, not which forge repository it is. A read git did not
// answer (a cancelled or expired context, git failing to start, any other exit status) is
// returned wrapped and is neither, so no caller records "no identity" for a question that
// was never answered.
func ReadOriginRemote(ctx context.Context, repoPath string) (GitRemote, error) {
	return ReadGitRemote(ctx, repoPath, "origin")
}

// ReadGitRemote reads the named git remote in repoPath (or parses remote directly when it is
// already a remote URL or path) and parses it as a network remote (ParseGitRemote). An empty
// name reads "origin".
func ReadGitRemote(ctx context.Context, repoPath, name string) (GitRemote, error) {
	return readGitRemoteWith(ctx, repoPath, name, readRemoteURL)
}

// ReadGitPushRemote reads the effective push URL of the named git remote in repoPath via
// `git remote get-url --push` (or parses name directly when it is already a remote URL or path)
// and parses it as a network remote (ParseGitRemote). An empty name reads "origin".
func ReadGitPushRemote(ctx context.Context, repoPath, name string) (GitRemote, error) {
	return readGitRemoteWith(ctx, repoPath, name, readRemotePushURL)
}

// readGitRemoteWith resolves name in repoPath using readURL (or parses a direct URL/path) and
// parses it as a network remote via ParseGitRemote.
func readGitRemoteWith(ctx context.Context, repoPath, name string, readURL func(context.Context, string, string) (string, error)) (GitRemote, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "origin"
	}
	if strings.ContainsAny(name, ":/\\") {
		remote, err := ParseGitRemote(name)
		if err != nil {
			return GitRemote{}, fmt.Errorf("%w: the %s remote in %q: %w", ErrRepoIdentityUnresolved, name, repoPath, err)
		}
		return remote, nil
	}
	raw, err := readURL(ctx, repoPath, name)
	if err != nil {
		return GitRemote{}, err
	}
	remote, err := ParseGitRemote(raw)
	if err != nil {
		return GitRemote{}, fmt.Errorf("%w: the %s remote in %q: %w", ErrRepoIdentityUnresolved, name, repoPath, err)
	}
	return remote, nil
}

// ResolveRemoteIdentity returns the owner and repository name of the origin remote as
// ReadOriginRemote reads it, with the same errors. Unlike ResolveRepoIdentity it never reads
// the checkout path, so a caller that records identity as fact gets only what the
// repository itself declares.
func ResolveRemoteIdentity(ctx context.Context, repoPath string) (owner, repo string, err error) {
	remote, err := ReadOriginRemote(ctx, repoPath)
	if err != nil {
		return "", "", err
	}
	return remote.Owner, remote.Repo, nil
}

// readOriginURL returns the raw origin remote URL. No origin remote, or an empty one, is
// ErrRepoIdentityUnresolved; a read git did not answer is any other error.
func readOriginURL(ctx context.Context, repoPath string) (string, error) {
	return readRemoteURL(ctx, repoPath, "origin")
}

// readRemoteURL queries git configuration for the named remote URL in repoPath.
func readRemoteURL(ctx context.Context, repoPath, name string) (string, error) {
	remote, err := RunGit(ctx, repoPath, "config", "--get", "remote."+name+".url")
	if err != nil && !GitAnsweredUnset(ctx, err) {
		return "", fmt.Errorf("util: read the %s remote in %q: %w", name, repoPath, err)
	}
	if strings.TrimSpace(remote) == "" {
		return "", fmt.Errorf("%w: no %s remote in %q", ErrRepoIdentityUnresolved, name, repoPath)
	}
	return remote, nil
}

// readRemotePushURL queries git for the effective push URL of the named remote in repoPath.
func readRemotePushURL(ctx context.Context, repoPath, name string) (string, error) {
	remote, err := RunGit(ctx, repoPath, "remote", "get-url", "--push", "--", name)
	if err != nil {
		if gitAnsweredMissingRemote(ctx, err) {
			return "", fmt.Errorf("%w: no %s remote in %q", ErrRepoIdentityUnresolved, name, repoPath)
		}
		return "", fmt.Errorf("util: read the %s push remote in %q: %w", name, repoPath, err)
	}
	if strings.TrimSpace(remote) == "" {
		return "", fmt.Errorf("%w: no %s remote in %q", ErrRepoIdentityUnresolved, name, repoPath)
	}
	return remote, nil
}

// gitAnsweredMissingRemote reports whether err is git remote get-url's answer that a named
// remote is not configured (exit status 2) rather than a read that did not complete.
func gitAnsweredMissingRemote(ctx context.Context, err error) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 2
}

// GitAnsweredUnset reports whether err is git's answer that a requested key or ref is unset
// (exit status 1) rather than a read that did not complete. A context that ended during the
// call is never an answer, whatever status the stopped process reported: ctx, or the call's
// own time limit, which err then carries. Windows ends a stopped process with status 1.
func GitAnsweredUnset(ctx context.Context, err error) bool {
	if ctx != nil && ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 1
}

// ResolveRepoIdentity extracts the owner and repository name from the configured origin
// remote as ExtractOwnerAndRepo reads it, a local-path remote included, falling back to the
// <owner>/<repo> shape of the absolute directory path whenever the remote read fails or
// names no <owner>/<repo>. A caller that records identity as fact calls
// ResolveRemoteIdentity instead: a checkout's parent directory names wherever it sits, not
// its owner.
//
// It never invents an owner: when neither the remote nor the directory layout yields
// one, it returns ErrRepoIdentityUnresolved so that callers writing to a forge refuse to
// publish into a guessed repository.
func ResolveRepoIdentity(ctx context.Context, repoPath string) (owner, repo string, err error) {
	if raw, readErr := readOriginURL(ctx, repoPath); readErr == nil {
		if owner, repo = ExtractOwnerAndRepo(raw); owner != "" && repo != "" {
			return owner, repo, nil
		}
	}

	absPath, absErr := filepath.Abs(repoPath)
	if absErr != nil {
		return "", "", fmt.Errorf("%w: resolve %q: %w", ErrRepoIdentityUnresolved, repoPath, absErr)
	}
	normPath := filepath.Clean(absPath)
	repo = filepath.Base(normPath)
	parent := filepath.Base(filepath.Dir(normPath))
	if !isIdentitySegment(repo) || !isIdentitySegment(parent) || parent == "dev" {
		return "", "", fmt.Errorf("%w: no origin remote in %q and the path lacks an <owner>/<repo> shape",
			ErrRepoIdentityUnresolved, repoPath)
	}
	return parent, repo, nil
}

// isIdentitySegment reports whether a path segment can serve as an owner or repo name.
func isIdentitySegment(segment string) bool {
	return segment != "" && segment != "." && segment != ".." && segment != string(filepath.Separator)
}

// ResolveAuthToken resolves an authentication token from an explicit string, the
// GITHUB_TOKEN / GH_TOKEN environment variables, or the gh CLI session, in that order.
//
// HISS-02: the gh invocation is bounded by DefaultAuthTokenTimeout. Prefer
// ResolveAuthTokenContext when the caller already owns a context.
func ResolveAuthToken(explicitToken string) string {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultAuthTokenTimeout)
	defer cancel()
	return ResolveAuthTokenContext(ctx, explicitToken)
}

// ResolveAuthTokenContext resolves an authentication token under the caller's context.
// The gh CLI fallback inherits the context deadline, or DefaultCommandTimeout when the
// context carries none.
func ResolveAuthTokenContext(ctx context.Context, explicitToken string) string {
	token, _ := ResolveAuthTokenRefusal(ctx, explicitToken)
	return token
}

// TempFailExit is the exit status (EX_TEMPFAIL, sysexits.h) with which a gh on PATH refuses a
// call for a temporary reason it names on its first standard error line: a guard wrapper that
// refuses while the login keyring is locked, instead of letting gh wait on the keyring until
// the caller's deadline.
const TempFailExit = 75

// maxRefusalBytes bounds the standard error a token lookup keeps for its refusal line.
const maxRefusalBytes = 4096

// ResolveAuthTokenRefusal resolves a token as ResolveAuthTokenContext does, and when the gh
// CLI fails for another reason than having no login it also returns that reason, so the
// caller reports it rather than a missing token or a deadline error: the first standard error
// line of gh, or a line that says how gh ended when it printed none (lookupRefusal). No token
// and no refusal means no login: gh is absent or says so. A gh that exits 0 and prints no
// token is a refusal too.
func ResolveAuthTokenRefusal(ctx context.Context, explicitToken string) (token, refusal string) {
	if explicitToken != "" {
		return explicitToken, ""
	}
	for _, name := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if tok := os.Getenv(name); tok != "" {
			return tok, ""
		}
	}
	ctx, cancel := ensureDeadline(ctx, DefaultCommandTimeout)
	defer cancel()
	result, err := RunCommandBytes(ctx, "", "gh", maxRefusalBytes, "auth", "token")
	if err != nil {
		return "", lookupRefusal(err, result.Stderr)
	}
	if token = strings.TrimSpace(string(result.Stdout)); token == "" {
		return "", "gh exited 0 and printed no token"
	}
	return token, ""
}

// ghNoLogin is what gh auth token writes to standard error when no login holds a token: "no
// oauth token found for <host>" (cli/cli, pkg/cmd/auth/token, read 2026-12-26).
const ghNoLogin = "no oauth token"

// lookupRefusal says why a gh that failed gave no token. It is "" only for a gh that is not
// installed and for an exit 1 that says ghNoLogin and is all that went wrong: an audit takes
// that for a missing login and may go on in part, so a lookup that failed in any other way must
// not look like it. A joined error has a line for each part, so its text equals that of the
// exit only when nothing else is in it, such as a deadline that passed while the output was
// still open. A gh that ended this way has answered, also when a process it started holds the
// output: the runner then goes on with the exit after CommandWaitDelay.
func lookupRefusal(err error, stderr []byte) string {
	if errors.Is(err, exec.ErrNotFound) {
		return ""
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(stderr)), "\n")
	first = strings.TrimSpace(first)
	var exit *exec.ExitError
	switch {
	case !errors.As(err, &exit) || err.Error() != exit.Error():
		refusal := "gh could not be run or did not answer: " + strings.ReplaceAll(err.Error(), "\n", "; ")
		if first != "" {
			refusal += "; it said: " + first
		}
		return refusal
	case exit.ExitCode() == 1 && strings.Contains(string(stderr), ghNoLogin):
		return ""
	case first != "":
		return first
	case exit.ExitCode() == TempFailExit:
		return fmt.Sprintf("gh exited %d (temporary failure) and named no reason", TempFailExit)
	case exit.ExitCode() < 0:
		return "gh ended without an exit status (" + exit.Error() + ") and named no reason"
	default:
		return fmt.Sprintf("gh exited %d and named no reason", exit.ExitCode())
	}
}

// commandEnvironmentKey scopes subprocess environment to one operation tree.
type commandEnvironmentKey struct{}

// maxEnvironmentEntries bounds caller-supplied environment lists and override lists.
const maxEnvironmentEntries = 256

// WithCommandEnvironment makes RunCommand, RunGit, RunCommandBytes and RunCommandStream use
// exactly environment for this context's child processes, in place of the ambient
// environment minus the git repository variables. It is also how a caller opts back into an
// inherited GIT_DIR. It copies the input and never changes process-wide state.
func WithCommandEnvironment(ctx context.Context, environment []string) (context.Context, error) {
	if ctx == nil {
		return nil, errors.New("command environment requires a context")
	}
	if len(environment) > maxEnvironmentEntries {
		return nil, errors.New("command environment exceeds 256 entries")
	}
	copied := make([]string, len(environment))
	copy(copied, environment)
	ctx = context.WithValue(ctx, commandEntriesKey{}, []string(nil))
	return context.WithValue(ctx, commandEnvironmentKey{}, copied), nil
}
