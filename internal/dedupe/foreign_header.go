// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"bytes"
	"context"
	"fmt"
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

// jscpd orders files by path when pairing clones. Leave a header-free scan
// alone. As soon as one file needs a copy, mirror the entire input set.
func jscpdInputs(ctx context.Context, dir string, files []string, roots []rootMapping) ([]string, map[string]string, error) {
	if len(files) > maxForeignScanFiles {
		return nil, nil, fmt.Errorf("foreign files count %d exceeds limit %d", len(files), maxForeignScanFiles)
	}
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		loc, data, err := readJscpdInput(ctx, files[i], roots)
		if err != nil {
			return nil, nil, err
		}
		if len(leadingLicence(loc.Path, data)) != 0 {
			return mirrorJscpdInputs(ctx, dir, files, roots)
		}
	}
	return files, nil, nil
}

func readJscpdInput(ctx context.Context, path string, roots []rootMapping) (FileLocation, []byte, error) {
	if err := ctx.Err(); err != nil {
		return FileLocation{}, nil, err
	}
	loc := resolveFileLocation(rawJscpdFile{Name: path}, roots, true)
	if loc.Root == "" || !filepath.IsLocal(loc.Path) {
		return loc, nil, fmt.Errorf("input outside scan roots: %q", path)
	}
	data, err := util.ReadConfinedLimited(loc.Root, loc.Path, maxJscpdInputBytes)
	return loc, data, err
}

func mirrorJscpdInputs(ctx context.Context, dir string, files []string, roots []rootMapping) ([]string, map[string]string, error) {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, err
	}
	inputs := make([]string, len(files))
	originals := make(map[string]string, len(files))
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		loc, data, err := readJscpdInput(ctx, files[i], roots)
		if err != nil {
			return nil, nil, err
		}
		rel := filepath.Join("inputs", loc.Path)
		if len(roots) > 1 {
			rel = jscpdAcrossPath(files[i])
		}
		if err := stageJscpdInput(dir, rel, data); err != nil {
			return nil, nil, fmt.Errorf("stage %q: %w", files[i], err)
		}
		inputs[i] = filepath.Join(dir, rel)
		originals[inputs[i]] = files[i]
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
