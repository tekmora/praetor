// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package mutantrun executes exact-string mutation cases in isolated scratch workspaces inside the Linux mutant sandbox.
package mutantrun

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// ExitOK reports that every mutation case ran and was killed.
	ExitOK = 0
	// ExitFailed reports at least one surviving, timed-out or invalid case, or a spec/control failure.
	ExitFailed = 1
	// ExitNoBox reports an unavailable or non-isolating Linux sandbox; no case was executed.
	ExitNoBox = 97

	// MaxSpecBytes bounds the raw JSON byte length of a mutant specification (1 MiB).
	MaxSpecBytes = 1 << 20
	// MaxCases bounds the number of mutation cases in one specification.
	MaxCases = 64
	// MaxCopyPaths bounds the number of relative paths copied into each scratch workspace.
	MaxCopyPaths = 256
	// MaxCommandWords bounds the argv length of one case test command.
	MaxCommandWords = 256
	// MinTimeoutSeconds is the shortest allowed per-command timeout in seconds.
	MinTimeoutSeconds = 1
	// MaxTimeoutSeconds is the longest allowed per-command timeout in seconds.
	MaxTimeoutSeconds = 600

	maxCaseNameBytes = 128
	maxSpecJSONDepth = 32
)

// Spec declares the copied repository paths, per-command timeout and mutation cases. Devices names the device nodes of the host that the
// commands need, none by default.
type Spec struct {
	Copy           []string `json:"copy"`
	Devices        []string `json:"devices,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Cases          []Case   `json:"cases"`
}

// Case declares one exact-string mutation and the command expected to turn red.
type Case struct {
	Name    string   `json:"name"`
	File    string   `json:"file"`
	Old     string   `json:"old"`
	New     string   `json:"new"`
	Command []string `json:"command"`
}

// LoadSpec reads a bounded regular JSON specification file and validates its fields.
func LoadSpec(path string) (Spec, error) {
	if strings.TrimSpace(path) == "" {
		return Spec{}, errors.New("mutant spec path must not be empty")
	}
	raw, err := util.ReadFileLimited(path, MaxSpecBytes)
	if err != nil {
		return Spec{}, fmt.Errorf("read mutant spec %s: %w", path, err)
	}
	spec, err := DecodeSpec(raw)
	if err != nil {
		return Spec{}, fmt.Errorf("parse mutant spec %s: %w", path, err)
	}
	return spec, nil
}

// DecodeSpec decodes raw JSON strictly (disallowing unknown fields, duplicate keys and nulls) and validates bounds.
func DecodeSpec(raw []byte) (Spec, error) {
	var spec Spec
	opts := strictjson.Options{
		MaxBytes:   MaxSpecBytes,
		MaxDepth:   maxSpecJSONDepth,
		RejectNull: true,
	}
	if err := strictjson.Decode(raw, &spec, opts); err != nil {
		return Spec{}, fmt.Errorf("decode mutant spec JSON: %w", err)
	}
	if err := ValidateSpec(spec); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

// ValidateSpec enforces bounds, path rules, unique case names and command shapes on a decoded Spec.
func ValidateSpec(spec Spec) error {
	if spec.TimeoutSeconds < MinTimeoutSeconds || spec.TimeoutSeconds > MaxTimeoutSeconds {
		return fmt.Errorf("mutant spec timeout_seconds %d out of bounds (%d..%d)",
			spec.TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds)
	}
	if err := sandbox.ValidateDevices(spec.Devices); err != nil {
		return fmt.Errorf("mutant spec devices: %w", err)
	}
	cleanedCopy, err := validateCopyList(spec.Copy)
	if err != nil {
		return err
	}
	return validateCaseList(spec.Cases, cleanedCopy)
}

// validateCopyList refuses an empty or oversized copy list, a path that does not stay inside the repository and a repeated path, and
// returns the cleaned paths.
func validateCopyList(paths []string) ([]string, error) {
	if len(paths) == 0 || len(paths) > MaxCopyPaths {
		return nil, fmt.Errorf("mutant spec copy requires 1..%d paths (got %d)", MaxCopyPaths, len(paths))
	}
	cleaned := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	limit := min(len(paths), MaxCopyPaths)
	for i := 0; i < limit; i++ {
		norm, err := cleanRelativePath(paths[i], true)
		if err != nil {
			return nil, fmt.Errorf("mutant spec copy[%d]: %w", i, err)
		}
		if seen[norm] {
			return nil, fmt.Errorf("mutant spec copy repeats path %q", paths[i])
		}
		seen[norm] = true
		cleaned = append(cleaned, norm)
	}
	return cleaned, nil
}

// validateCaseList refuses an empty list, more than MaxCases cases and the first case that validateOneCase refuses.
func validateCaseList(cases []Case, cleanedCopy []string) error {
	if len(cases) == 0 || len(cases) > MaxCases {
		return fmt.Errorf("mutant spec cases requires 1..%d entries (got %d)", MaxCases, len(cases))
	}
	seenNames := make(map[string]bool, len(cases))
	limit := min(len(cases), MaxCases)
	for i := 0; i < limit; i++ {
		if err := validateOneCase(cases[i], i, seenNames, cleanedCopy); err != nil {
			return err
		}
	}
	return nil
}

// validateOneCase refuses a case with a bad or repeated name, a bad file path, a file that no copy path covers or a bad command, and
// records the name in seenNames.
func validateOneCase(c Case, index int, seenNames map[string]bool, cleanedCopy []string) error {
	if err := validateCaseName(c.Name); err != nil {
		return fmt.Errorf("mutant case %d: %w", index, err)
	}
	if seenNames[c.Name] {
		return fmt.Errorf("mutant case %d repeats name %q", index, c.Name)
	}
	seenNames[c.Name] = true
	normFile, err := cleanRelativePath(c.File, false)
	if err != nil {
		return fmt.Errorf("mutant case %q file: %w", c.Name, err)
	}
	if !copyCoversFile(cleanedCopy, normFile) {
		return fmt.Errorf("mutant case %q file %q is not covered by spec copy paths", c.Name, c.File)
	}
	return validateCaseCommand(c.Name, c.Command)
}

// validateCaseName refuses an empty or overlong name, . and .., and a name with a path separator or a control character.
func validateCaseName(name string) error {
	if name == "" || len(name) > maxCaseNameBytes || name == "." || name == ".." {
		return fmt.Errorf("invalid case name %q (want 1..%d bytes, not '.' or '..')", name, maxCaseNameBytes)
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("case name %q must not contain path separators or control characters", name)
	}
	return nil
}

// isRootedOrVolumePath reports whether raw starts at a root or names a volume, in the form of this platform or with a leading slash or
// backslash.
func isRootedOrVolumePath(raw string) bool {
	return filepath.IsAbs(raw) || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) || filepath.VolumeName(raw) != ""
}

// cleanRelativePath returns raw as a clean slash-separated path inside the repository. It refuses empty, rooted and escaping paths, a NUL
// byte, and the root itself unless allowDot is set.
func cleanRelativePath(raw string, allowDot bool) (string, error) {
	if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("path %q must be non-empty without NUL", raw)
	}
	if isRootedOrVolumePath(raw) {
		return "", fmt.Errorf("path %q must be relative", raw)
	}
	slashed := strings.ReplaceAll(raw, `\`, "/")
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(slashed)))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("path %q escapes repository root", raw)
	}
	if clean == "." && !allowDot {
		return "", fmt.Errorf("path %q must name a file inside repository", raw)
	}
	return clean, nil
}

// copyCoversFile reports whether a copy entry is the file itself, a directory above it or the whole repository.
func copyCoversFile(cleanedCopy []string, normFile string) bool {
	limit := min(len(cleanedCopy), MaxCopyPaths)
	for i := 0; i < limit; i++ {
		entry := cleanedCopy[i]
		if entry == "." || entry == normFile || strings.HasPrefix(normFile, entry+"/") {
			return true
		}
	}
	return false
}

// validateCaseCommand refuses a command without words or with more than MaxCommandWords words, an empty first word and a NUL byte.
func validateCaseCommand(caseName string, command []string) error {
	if len(command) == 0 || len(command) > MaxCommandWords || command[0] == "" {
		return fmt.Errorf("mutant case %q command requires 1..%d non-empty words", caseName, MaxCommandWords)
	}
	limit := min(len(command), MaxCommandWords)
	for i := 0; i < limit; i++ {
		if strings.ContainsRune(command[i], 0) {
			return fmt.Errorf("mutant case %q command[%d] contains NUL", caseName, i)
		}
	}
	return nil
}
