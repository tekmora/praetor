// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/util"
)

// Engine pins are the places where an adopter's workflow names the engine commit it runs. The
// hook engine launcher reads them, adoption and Renovate move them, and the window an arrival
// entry opens on a file holds across such a move (WindowDigest).

const (
	// EngineRepository is the engine's public identity on the forge, and FormerEngineRepository
	// the one that pins written before the move still name.
	EngineRepository       = "tekmora/praetor"
	FormerEngineRepository = "cordanaLLM/praetor"
	// EnginePinPattern is the line-leading declaration the launcher reads, shell assignments
	// included, for the names (first %s) and the values (second %s) a reader asks for.
	EnginePinPattern = `(?m)^[\t ]*(%s)[\t ]*[:=][\t ]*["']?(?<currentDigest>%s)["']?[\t ]*(#[^\r\n]*)?\r?$`
	// maxEnginePinLines bounds the workflow lines read for uses: pins (HISS-02).
	maxEnginePinLines = 20000
	// blankedPin stands for a pin value. YAML refuses a NUL byte, so no readable workflow holds
	// what blanking writes, and an emptied value is not mistaken for a blanked one.
	blankedPin = 0
)

var (
	// CommitID is a commit id as a pin may write it.
	CommitID = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
	// EngineUsesPin is a ref of the engine's action or reusable workflows, which the launcher
	// reads as the pin where no line declares one (uses_pins in the launcher script).
	EngineUsesPin = regexp.MustCompile(`(?m)^[\t ]*(?:-[\t ]*)?uses:[\t ]*["']?` + EngineRepositoryPattern() +
		`/\.github/(?:actions/praetor-adopt|workflows/[^@\s"']*)@(?<currentDigest>[^\s"'#]+)`)
	enginePinDeclaration = regexp.MustCompile(fmt.Sprintf(EnginePinPattern, "PRAETOR_COMMIT|PRAETOR_REF", `[0-9a-fA-F]{7,40}`))
)

// EngineRepositoryPattern builds a case-insensitive POSIX ERE from the two slugs.
func EngineRepositoryPattern() string {
	repositories := [...]string{EngineRepository, FormerEngineRepository}
	var pattern strings.Builder
	pattern.WriteByte('(')
	for i, repository := range repositories {
		if i > 0 {
			pattern.WriteByte('|')
		}
		for _, char := range repository {
			upper, lower := unicode.ToUpper(char), unicode.ToLower(char)
			if upper == lower {
				pattern.WriteString(regexp.QuoteMeta(string(char)))
				continue
			}
			pattern.WriteByte('[')
			pattern.WriteRune(upper)
			pattern.WriteRune(lower)
			pattern.WriteByte(']')
		}
	}
	pattern.WriteByte(')')
	return pattern.String()
}

// EnginePin is one commit declaration: its name, its value, its one-based line and the bytes
// [Start, End) of the value.
type EnginePin struct {
	Name, SHA        string
	Line, Start, End int
}

// LauncherReadsPin reports whether the hook engine launcher takes ref, declared under name, as a
// pin: it notes and ignores a PRAETOR_COMMIT that is no full lower-case commit id (declared_pins
// in the launcher script).
func LauncherReadsPin(name, ref string) bool {
	return name != "PRAETOR_COMMIT" || len(ref) == 40 && CommitID.MatchString(ref) && ref == strings.ToLower(ref)
}

// EnginePins locates the PRAETOR_COMMIT and PRAETOR_REF declarations of a commit in data.
func EnginePins(data []byte) []EnginePin {
	pins := []EnginePin{}
	for _, m := range enginePinDeclaration.FindAllSubmatchIndex(data, -1) {
		name, sha := string(data[m[2]:m[3]]), string(data[m[4]:m[5]])
		if !LauncherReadsPin(name, sha) {
			continue
		}
		pins = append(pins, EnginePin{Name: name, SHA: sha, Line: bytes.Count(data[:m[0]], []byte("\n")) + 1, Start: m[4], End: m[5]})
	}
	return pins
}

// WindowDigest is the digest an arrival entry records for the file rel: util.CheckoutTextDigest
// of its text, in a workflow with the value of each engine pin blanked. Those values are what an
// engine update rewrites: a declared commit (EnginePins), and the commit and version comment of a
// uses: ref of the engine. Every other byte counts.
func WindowDigest(rel string, data []byte) string {
	if IsWorkflowPath(rel) {
		data = withoutEnginePinValues(data)
	}
	digest, _ := util.CheckoutTextDigest(data)
	return digest
}

// byteSpan is the bytes [start, end) of a document.
type byteSpan struct{ start, end int }

// withoutEnginePinValues returns data with each engine pin value replaced by blankedPin.
func withoutEnginePinValues(data []byte) []byte {
	spans := engineUsesValues(data)
	for _, pin := range EnginePins(data) {
		spans = append(spans, byteSpan{pin.Start, pin.End})
	}
	// Back to front, so that each replacement leaves the earlier offsets in place. Two refs on one
	// LF line can find one version text: a span that reaches into one already blanked is left.
	slices.SortFunc(spans, func(a, b byteSpan) int { return cmp.Compare(b.start, a.start) })
	blanked, limit := slices.Clone(data), len(data)
	for _, span := range spans {
		if span.end > limit {
			continue
		}
		blanked, limit = slices.Replace(blanked, span.start, span.end, blankedPin), span.start
	}
	return blanked
}

// engineUsesValues locates the commit and the version of each uses: ref of the engine that is
// pinned by full commit with its release as the comment (util.ScanActionUses, the reader bump
// uses). A document it cannot read has none, so its whole text counts.
func engineUsesValues(data []byte) []byteSpan {
	_, uses, err := util.ScanActionUses(string(data), maxEnginePinLines)
	if err != nil {
		return nil
	}
	spans := []byteSpan{}
	for _, use := range uses {
		if !use.Pinned || !EngineUsesPin.MatchString("uses: "+use.Value) {
			continue
		}
		comment, _, _ := bytes.Cut(data[use.End:], []byte("\n"))
		commit := bytes.Index(data[use.Start:use.End], []byte(use.Pin.SHA))
		release := bytes.LastIndex(comment, []byte(use.Pin.Release))
		if commit < 0 || release < 0 {
			continue
		}
		commit, release = use.Start+commit, use.End+release
		spans = append(spans, byteSpan{commit, commit + len(use.Pin.SHA)}, byteSpan{release, release + len(use.Pin.Release)})
	}
	return spans
}
