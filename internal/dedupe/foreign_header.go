// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxLicenceLines = 100
	// jscpd 5.4.2 defaults to 1mb (src/options.rs, src/cli.rs parse_size).
	maxJscpdInputBytes = 1 << 20
)

var licenceMarker = regexp.MustCompile(`(?i)\b(?:SPDX-License-Identifier|SPDX-FileCopyrightText|licen[cs]e)\b`)

// readJscpdContent lets tests count confined reads separately from scanner arguments.
var readJscpdContent = util.ReadConfinedLimited

// Hold a bounded prefix until the first licence. Spill larger prefixes to the
// private mirror so a late licence never requires rereading the sources.
const maxPendingJscpdBytes = 8 << 20

type jscpdInput struct {
	path, original, rel string
	data                []byte
}

type jscpdMirror struct {
	dir       string
	pending   []jscpdInput
	size      int
	required  bool
	paths     []string
	originals map[string]string
}

// jscpdInputs selects each canonical target once, retaining direct arguments
// unless a leading licence requires the whole set to be mirrored.
func jscpdInputs(ctx context.Context, dir string, files []string, roots []rootMapping, report *DedupeReport) ([]string, map[string]string, error) {
	if len(files) > maxForeignScanFiles {
		return nil, nil, fmt.Errorf("foreign files count %d exceeds limit %d", len(files), maxForeignScanFiles)
	}
	resolved, err := canonicalJscpdRoots(ctx, roots)
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]bool, len(files))
	paths := make([]string, 0, len(files))
	mirror := jscpdMirror{dir: dir}
	// Count omissions directly. Scanned files in another root must not
	// cancel an unscanned file of the same language in the main root.
	report.Unscanned = make(map[string]int)
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		input, reason, err := readJscpdInput(files[i], roots, resolved, seen)
		if err != nil {
			return nil, nil, err
		}
		if reason != "" {
			report.skipForeignInput(files[i], reason)
			continue
		}
		paths = append(paths, input.path)
		if err := mirror.add(ctx, input, len(roots) > 1); err != nil {
			return nil, nil, err
		}
	}
	if mirror.required {
		return mirror.paths, mirror.originals, nil
	}
	return paths, nil, nil
}

// readJscpdInput checks eligibility and canonical identity before opening a file.
// The confined read also enforces the limit if the file grows after Lstat.
func readJscpdInput(path string, roots []rootMapping, resolved map[string]string, seen map[string]bool) (jscpdInput, string, error) {
	loc := resolveFileLocation(rawJscpdFile{Name: path}, roots, true)
	if loc.Root == "" || !filepath.IsLocal(loc.Path) {
		return jscpdInput{}, "", fmt.Errorf("input outside scan roots: %q", path)
	}
	input, reason, err := jscpdTarget(path, loc, resolved[loc.Root])
	if err != nil || reason != "" {
		return jscpdInput{}, reason, err
	}
	if seen[input.original] {
		return jscpdInput{}, "duplicate target", nil
	}
	seen[input.original] = true
	input.data, err = readJscpdContent(loc.Root, input.rel, maxJscpdInputBytes)
	if errors.Is(err, util.ErrFileTooLarge) {
		return jscpdInput{}, "oversized", nil
	}
	return input, "", err
}

// jscpdTarget keeps the lexical root for confined reads and the canonical
// target for deduplication and restoration of staged report paths.
func jscpdTarget(path string, loc FileLocation, realRoot string) (jscpdInput, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return jscpdInput{}, "", err
	}
	input := jscpdInput{path: path, rel: loc.Path, original: filepath.Join(realRoot, loc.Path)}
	if info.Mode()&os.ModeSymlink != 0 {
		input, err = resolveJscpdLink(path, realRoot)
		if err != nil {
			reason, linkErr := jscpdLinkError(err)
			return jscpdInput{}, reason, linkErr
		}
		if input.path == "" {
			return jscpdInput{}, "escaping link", nil
		}
		info, err = os.Lstat(input.path)
		if err != nil {
			return jscpdInput{}, "", err
		}
	}
	if !info.Mode().IsRegular() {
		return jscpdInput{}, "non-regular file", nil
	}
	if info.Size() > maxJscpdInputBytes {
		return jscpdInput{}, "oversized", nil
	}
	return input, "", nil
}

// resolveJscpdLink rejects links outside their own root, even across repositories.
func resolveJscpdLink(path, realRoot string) (jscpdInput, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil || !util.WithinRoot(realRoot, target) {
		return jscpdInput{}, err
	}
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return jscpdInput{}, err
	}
	return jscpdInput{path: target, original: target, rel: rel}, nil
}

// jscpdLinkError classifies broken links and propagates other filesystem errors.
func jscpdLinkError(err error) (string, error) {
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return "dangling link", nil
	// filepath.walkSymlinks returns a plain error at its link limit.
	case errors.Is(err, syscall.ELOOP), err.Error() == "EvalSymlinks: too many links":
		return "looping link", nil
	default:
		return "", err
	}
}

// add buffers plain inputs until a licence or the byte bound forces staging.
func (m *jscpdMirror) add(ctx context.Context, input jscpdInput, across bool) error {
	m.required = m.required || len(leadingLicence(input.rel, input.data)) != 0
	if across {
		input.rel = jscpdAcrossPath(input.original)
	} else {
		input.rel = filepath.Join("inputs", input.rel)
	}
	m.pending = append(m.pending, input)
	m.size += cap(input.data)
	if !m.required && m.size < maxPendingJscpdBytes {
		return nil
	}
	return m.flush(ctx)
}

// flush writes each pending source once and releases its contents.
func (m *jscpdMirror) flush(ctx context.Context) error {
	if m.originals == nil {
		dir, err := filepath.EvalSymlinks(m.dir)
		if err != nil {
			return err
		}
		m.dir = dir
		m.originals = make(map[string]string)
	}
	for i := 0; i < len(m.pending) && i < maxForeignScanFiles; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		input := m.pending[i]
		if err := stageJscpdInput(m.dir, input.rel, input.data); err != nil {
			return fmt.Errorf("stage %q: %w", input.path, err)
		}
		staged := filepath.Join(m.dir, input.rel)
		m.paths = append(m.paths, staged)
		m.originals[staged] = input.original
	}
	clear(m.pending)
	m.pending = m.pending[:0]
	m.size = 0
	return nil
}

// A nested root can sort between files of its parent. Preserve the entire
// hierarchy across roots, encoding Windows drive and share names as one
// local path component so a volume cannot redirect a write.
func jscpdAcrossPath(path string) string {
	volume := filepath.VolumeName(path)
	return filepath.Join(fmt.Sprintf("inputs-%x", volume), strings.TrimPrefix(path, volume))
}

// stageJscpdInput blanks any leading licence header in data in place while preserving newlines, then writes the result to rel under dir.
// It returns an error if creating parent directories or writing the confined file fails.
func stageJscpdInput(dir, rel string, data []byte) error {
	header := leadingLicence(rel, data)
	for i := 0; i < len(header) && i < maxJscpdInputBytes; i++ {
		if header[i] != '\n' && header[i] != '\r' {
			header[i] = ' '
		}
	}
	if err := util.MkdirConfined(dir, filepath.Dir(rel), util.SecureDirPerm); err != nil {
		return err
	}
	return util.WriteFileConfined(dir, rel, data, util.SecureFilePerm)
}

// leadingLicence returns a slice of the first comment only, preserving a shebang,
// code on the closing line and any later comment, even another licence.
func leadingLicence(path string, data []byte) []byte {
	body := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if bytes.HasPrefix(body, []byte("#!")) {
		_, body, _ = bytes.Cut(body, []byte("\n"))
	}
	body = bytes.TrimLeft(body, " \t\r\n")
	header := firstComment(path, body)
	if !licenceMarker.Match(header) {
		return nil
	}
	return header
}

// firstComment extracts the leading line or block comment slice from body according to the file extension or detected source language of path.
// It returns nil for unsupported languages or when body does not start with a comment.
func firstComment(path string, body []byte) []byte {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".markdown":
		return blockComment(body, "<!--", "-->", false)
	case ".yaml", ".yml":
		return lineComments(body, "#")
	}
	switch util.SourceLanguage(path) {
	case "shell", "zsh", "ksh", "python", "ruby", "perl", "r", "powershell":
		return lineComments(body, "#")
	case "rust", "swift", "kotlin", "scala", "dart":
		return slashComment(body, true)
	case "c", "cpp", "cuda", "objective-c++", "go", "java", "csharp", "javascript", "typescript", "groovy":
		return slashComment(body, false)
	default:
		return nil
	}
}

// slashComment reads adjacent // lines or a block using the language's nesting rule.
func slashComment(body []byte, nested bool) []byte {
	if bytes.HasPrefix(body, []byte("//")) {
		return lineComments(body, "//")
	}
	return blockComment(body, "/*", "*/", nested)
}

// blockComment returns the complete leading block within the line and byte
// limits. Each nested opener consumes two bytes, bounding depth without recursion.
func blockComment(body []byte, open, closeMark string, nested bool) []byte {
	if !bytes.HasPrefix(body, []byte(open)) {
		return nil
	}
	depth, lines := 1, 1
	for i := len(open); i < len(body) && i < maxJscpdInputBytes; {
		switch {
		case bytes.HasPrefix(body[i:], []byte(closeMark)):
			i += len(closeMark)
			depth--
			if depth == 0 {
				return body[:i]
			}
		case nested && bytes.HasPrefix(body[i:], []byte(open)):
			i += len(open)
			depth++
		default:
			if body[i] == '\n' {
				lines++
			}
			i++
		}
		if lines > maxLicenceLines {
			return nil
		}
	}
	return nil
}

// lineComments extracts consecutive leading lines starting with marker from body up to maxLicenceLines.
// It returns nil if the comment block exceeds maxLicenceLines.
func lineComments(body []byte, marker string) []byte {
	rest := body
	for i := 0; i <= maxLicenceLines; i++ {
		line, next, more := bytes.Cut(rest, []byte("\n"))
		if !bytes.HasPrefix(bytes.TrimLeft(line, " \t"), []byte(marker)) {
			return body[:len(body)-len(rest)]
		}
		if i == maxLicenceLines {
			return nil
		}
		if !more {
			return body
		}
		rest = next
	}
	return nil
}

// restoreJscpdPaths rewrites staged file names in pairs back to their original repository paths using originals.
// Unmapped paths and pairs beyond maxDuplicatePairs are left unchanged.
func restoreJscpdPaths(pairs []rawJscpdDuplicate, originals map[string]string) {
	for i := 0; i < len(pairs) && i < maxDuplicatePairs; i++ {
		for _, file := range []*rawJscpdFile{&pairs[i].FirstFile, &pairs[i].SecondFile} {
			if path, ok := originals[filepath.Clean(file.Name)]; ok {
				file.Name = path
			}
		}
	}
}
