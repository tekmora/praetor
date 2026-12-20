// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxLicenceLines = 100
	// jscpd 5.4.2 defaults to 1mb (src/options.rs, src/cli.rs parse_size).
	maxJscpdInputBytes = 1 << 20
)

var licenceMarker = regexp.MustCompile(`(?i)\b(?:SPDX-License-Identifier|SPDX-FileCopyrightText|licen[cs]e)\b`)

// jscpdInputs blanks only the leading licence in private copies. A clone can span
// the header and code, so jscpd must apply its thresholds after removing the header.
// Its ignorePattern regexes have no file or language selector.
func jscpdInputs(ctx context.Context, dir string, files []string, roots []rootMapping) ([]string, map[string]string, error) {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, err
	}
	inputs := slices.Clone(files)
	originals := make(map[string]string)
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		path := files[i]
		data, err := withoutLicence(path, roots)
		if err != nil {
			return nil, nil, fmt.Errorf("read %q: %w", path, err)
		}
		if data == nil {
			continue
		}
		inputs[i] = filepath.Join(dir, fmt.Sprintf("%06d%s", i, filepath.Ext(path)))
		if err := os.WriteFile(inputs[i], data, util.SecureFilePerm); err != nil {
			return nil, nil, fmt.Errorf("stage %q: %w", path, err)
		}
		originals[inputs[i]] = path
	}
	return inputs, originals, nil
}

// withoutLicence returns nil to pass the original path through to jscpd.
func withoutLicence(path string, roots []rootMapping) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxJscpdInputBytes {
		return nil, nil
	}
	loc := resolveFileLocation(rawJscpdFile{Name: path}, roots, true)
	data, err := util.ReadConfinedLimited(loc.Root, loc.Path, maxJscpdInputBytes)
	if err != nil {
		return nil, err
	}
	header := leadingLicence(path, data)
	if len(header) == 0 {
		return nil, nil
	}
	for i := 0; i < len(header) && i < maxJscpdInputBytes; i++ {
		if header[i] != '\n' && header[i] != '\r' {
			header[i] = ' '
		}
	}
	return data, nil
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

func firstComment(path string, body []byte) []byte {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".markdown":
		return blockComment(body, "<!--", "-->")
	case ".yaml", ".yml":
		return lineComments(body, "#")
	}
	switch util.SourceLanguage(path) {
	case "shell", "zsh", "ksh", "python", "ruby", "perl", "r", "powershell":
		return lineComments(body, "#")
	case "c", "cpp", "cuda", "objective-c++", "go", "rust", "java", "kotlin", "scala",
		"csharp", "javascript", "typescript", "swift", "groovy", "dart":
		if bytes.HasPrefix(body, []byte("//")) {
			return lineComments(body, "//")
		}
		return blockComment(body, "/*", "*/")
	default:
		return nil
	}
}

func blockComment(body []byte, open, closeMark string) []byte {
	rest, ok := bytes.CutPrefix(body, []byte(open))
	if !ok {
		return nil
	}
	for i := 0; i < maxLicenceLines; i++ {
		line, next, more := bytes.Cut(rest, []byte("\n"))
		if text, _, closed := bytes.Cut(line, []byte(closeMark)); closed {
			return body[:len(body)-len(rest)+len(text)+len(closeMark)]
		}
		if !more {
			break
		}
		rest = next
	}
	return nil
}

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

func restoreJscpdPaths(pairs []rawJscpdDuplicate, originals map[string]string) {
	for i := 0; i < len(pairs) && i < maxDuplicatePairs; i++ {
		for _, file := range []*rawJscpdFile{&pairs[i].FirstFile, &pairs[i].SecondFile} {
			if path, ok := originals[filepath.Clean(file.Name)]; ok {
				file.Name = path
			}
		}
	}
}
