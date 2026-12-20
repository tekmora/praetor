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

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxLicenceLines = 100
	// jscpd 5.4.2 defaults to 1mb (src/options.rs, src/cli.rs parse_size).
	maxJscpdInputBytes = 1 << 20
)

var licenceMarker = regexp.MustCompile(`(?i)\b(?:SPDX-License-Identifier|SPDX-FileCopyrightText|licen[cs]e)\b`)

// jscpdInputs checks each explicit argument before header detection. A single
// licence requires mirroring all eligible files to preserve jscpd's path order.
func jscpdInputs(ctx context.Context, dir string, files []string, roots []rootMapping) ([]string, map[string]string, error) {
	if len(files) > maxForeignScanFiles {
		return nil, nil, fmt.Errorf("foreign files count %d exceeds limit %d", len(files), maxForeignScanFiles)
	}
	inputs := make([]string, 0, len(files))
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		input, err := readJscpdInput(ctx, files[i], roots)
		if err != nil {
			return nil, nil, err
		}
		if input.path == "" {
			continue
		}
		if len(leadingLicence(input.rel, input.data)) != 0 {
			return mirrorJscpdInputs(ctx, dir, files, roots)
		}
		inputs = append(inputs, input.path)
	}
	return inputs, nil, nil
}

type jscpdInput struct {
	path string
	root string
	rel  string
	data []byte
}

// readJscpdInput returns a zero input for files skipped in both passes.
// Keep the read limit even after the size check in case the file grows.
func readJscpdInput(ctx context.Context, path string, roots []rootMapping) (jscpdInput, error) {
	if err := ctx.Err(); err != nil {
		return jscpdInput{}, err
	}
	loc := resolveFileLocation(rawJscpdFile{Name: path}, roots, true)
	if loc.Root == "" || !filepath.IsLocal(loc.Path) {
		return jscpdInput{}, fmt.Errorf("input outside scan roots: %q", path)
	}
	target, info, err := jscpdTarget(path, loc.Root)
	if err != nil || target == "" {
		return jscpdInput{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxJscpdInputBytes {
		return jscpdInput{}, nil
	}
	if target != path {
		loc = resolveFileLocation(rawJscpdFile{Name: target}, roots, true)
	}
	data, err := util.ReadConfinedLimited(loc.Root, loc.Path, maxJscpdInputBytes)
	if errors.Is(err, util.ErrFileTooLarge) {
		return jscpdInput{}, nil
	}
	return jscpdInput{path: target, root: loc.Root, rel: loc.Path, data: data}, err
}

// jscpdTarget mirrors jscpd's absolute-mode canonicalization within the
// input's own root. Dangling, looping and escaping links supply no scan argument.
func jscpdTarget(path, root string) (string, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return path, info, err
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		// Go's filepath.walkSymlinks returns a plain error at its link limit.
		if errors.Is(err, os.ErrNotExist) || err.Error() == "EvalSymlinks: too many links" {
			return "", nil, nil
		}
		return "", nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", nil, err
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil || !util.WithinRoot(realRoot, target) {
		return "", nil, err
	}
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return "", nil, err
	}
	path = filepath.Join(abs, rel)
	info, err = os.Lstat(path)
	return path, info, err
}

// mirrorJscpdInputs stages each target once. In absolute mode jscpd orders
// and reports files by canonical path, even when only the root is a symlink.
func mirrorJscpdInputs(ctx context.Context, dir string, files []string, roots []rootMapping) ([]string, map[string]string, error) {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, err
	}
	resolved, err := canonicalJscpdRoots(ctx, roots)
	if err != nil {
		return nil, nil, err
	}
	inputs := make([]string, 0, len(files))
	originals := make(map[string]string, len(files))
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		input, err := readJscpdInput(ctx, files[i], roots)
		if err != nil {
			return nil, nil, err
		}
		if input.path == "" {
			continue
		}
		original := filepath.Join(resolved[input.root], input.rel)
		rel := filepath.Join("inputs", input.rel)
		if len(roots) > 1 {
			rel = jscpdAcrossPath(original)
		}
		staged := filepath.Join(dir, rel)
		if _, exists := originals[staged]; exists {
			continue
		}
		if err := stageJscpdInput(dir, rel, input.data); err != nil {
			return nil, nil, fmt.Errorf("stage %q: %w", input.path, err)
		}
		inputs = append(inputs, staged)
		originals[staged] = original
	}
	return inputs, originals, nil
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
