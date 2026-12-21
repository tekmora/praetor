// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// GlobMatcherGobwas selects Lefthook's default gobwas/glob matcher (no path separator restriction).
	GlobMatcherGobwas = "gobwas"
	// GlobMatcherDoublestar selects Lefthook's bmatcuk/doublestar/v4 matcher ('/' path separator).
	GlobMatcherDoublestar = "doublestar"
	// MaxGlobRunes bounds glob pattern and path lengths in rune count (HISS-02).
	MaxGlobRunes = 1024
	// MaxExpandedPatterns bounds brace-alternation expansion fan-out per pattern (HISS-02).
	MaxExpandedPatterns = 64
	// MaxBraceExpansionSteps bounds iterative brace-expansion queue steps (HISS-02).
	MaxBraceExpansionSteps = 128
)

type globTokenKind uint8

const (
	globLiteral globTokenKind = iota
	globAnyAll
	globAnyNonSep
	globStarAll
	globStarNonSep
	globDoubleStarSlash
	globDoubleStarEnd
	globClassToken
)

// globCharClass holds a compiled '[...]' character class.
type globCharClass struct {
	negate  bool
	singles []rune
	ranges  [][2]rune
}

// globToken represents one compiled element of a brace-free glob pattern.
type globToken struct {
	kind  globTokenKind
	lit   rune
	class globCharClass
}

// CompiledGlob holds pre-expanded, pre-tokenized alternatives for one Lefthook glob or exclude pattern.
type CompiledGlob struct {
	mode         string
	alternatives [][]globToken
}

// NormalizeGlobMatcher validates a Lefthook glob_matcher value ("", "gobwas", or "doublestar").
func NormalizeGlobMatcher(raw any) (string, error) {
	if raw == nil {
		return GlobMatcherGobwas, nil
	}
	val, ok := raw.(string)
	if !ok {
		return "", errors.New("lefthookconfig: glob_matcher must be a string")
	}
	switch val {
	case "", GlobMatcherGobwas:
		return GlobMatcherGobwas, nil
	case GlobMatcherDoublestar:
		return GlobMatcherDoublestar, nil
	default:
		return "", fmt.Errorf("lefthookconfig: unsupported glob_matcher %q", util.BodyPreview([]byte(val)))
	}
}

// CompileGlob compiles pattern under globMatcher ("gobwas" or "doublestar"), folding case when foldCase is true.
func CompileGlob(pattern, globMatcher string, foldCase bool) (CompiledGlob, error) {
	mode, err := NormalizeGlobMatcher(globMatcher)
	if err != nil {
		return CompiledGlob{}, err
	}
	if !utf8.ValidString(pattern) || utf8.RuneCountInString(pattern) > MaxGlobRunes {
		return CompiledGlob{}, fmt.Errorf("lefthookconfig: invalid or oversized glob pattern %q", util.BodyPreview([]byte(pattern)))
	}
	pat := pattern
	if foldCase {
		pat = strings.ToLower(pat)
	}
	doublestarMode := mode == GlobMatcherDoublestar
	expanded, err := expandGlobBraces(pat, doublestarMode)
	if err != nil {
		return CompiledGlob{}, fmt.Errorf("lefthookconfig: invalid glob pattern %q: %w", util.BodyPreview([]byte(pattern)), err)
	}
	alts := make([][]globToken, 0, len(expanded))
	for i := 0; i < len(expanded) && i < MaxExpandedPatterns; i++ {
		toks, tokErr := tokenizeBraceFreeGlob(expanded[i], doublestarMode)
		if tokErr != nil {
			return CompiledGlob{}, fmt.Errorf("lefthookconfig: invalid glob pattern %q: %w", util.BodyPreview([]byte(pattern)), tokErr)
		}
		alts = append(alts, toks)
	}
	return CompiledGlob{mode: mode, alternatives: alts}, nil
}

// Match reports whether slashPath matches g, folding path case when foldCase is true.
func (g CompiledGlob) Match(slashPath string, foldCase bool) (bool, error) {
	if !utf8.ValidString(slashPath) || utf8.RuneCountInString(slashPath) > MaxGlobRunes {
		return false, fmt.Errorf("lefthookconfig: invalid or oversized path %q", util.BodyPreview([]byte(slashPath)))
	}
	target := util.NormalizeSlashes(slashPath)
	if foldCase {
		target = strings.ToLower(target)
	}
	tRunes := []rune(target)
	doublestarMode := g.mode == GlobMatcherDoublestar
	for i := 0; i < len(g.alternatives) && i < MaxExpandedPatterns; i++ {
		if matchGlobTokens(g.alternatives[i], tRunes, doublestarMode) {
			return true, nil
		}
	}
	return false, nil
}

// expandGlobBraces iteratively expands '{a,b}' alternations within MaxExpandedPatterns (HISS-01, HISS-02).
func expandGlobBraces(pattern string, doublestarMode bool) ([]string, error) {
	queue := []string{pattern}
	expanded := make([]string, 0, 4)
	for step := 0; len(queue) > 0 && step < MaxBraceExpansionSteps; step++ {
		cur := queue[0]
		queue = queue[1:]
		openIdx, closeIdx, alts, err := findFirstBraceGroup(cur, doublestarMode)
		if err != nil {
			return nil, err
		}
		if openIdx < 0 {
			expanded, err = appendBraceFreeCandidate(expanded, cur)
		} else {
			queue, err = enqueueBraceAlternatives(queue, alts, cur[:openIdx], cur[closeIdx+1:], len(expanded))
		}
		if err != nil {
			return nil, err
		}
	}
	if len(queue) > 0 {
		return nil, errors.New("glob brace expansion exceeded step limit")
	}
	return expanded, nil
}

// appendBraceFreeCandidate validates cur against rune/count bounds and appends it to expanded.
func appendBraceFreeCandidate(expanded []string, cur string) ([]string, error) {
	if utf8.RuneCountInString(cur) > MaxGlobRunes || len(expanded) >= MaxExpandedPatterns {
		return nil, errors.New("glob expansion exceeds complexity bound")
	}
	return append(expanded, cur), nil
}

// enqueueBraceAlternatives appends expanded prefix+alt+suffix candidates onto queue within MaxExpandedPatterns.
func enqueueBraceAlternatives(queue, alts []string, prefix, suffix string, doneCount int) ([]string, error) {
	if doneCount+len(queue)+len(alts) > MaxExpandedPatterns {
		return nil, errors.New("glob brace expansion exceeds pattern bound")
	}
	for i := 0; i < len(alts) && i < MaxExpandedPatterns; i++ {
		queue = append(queue, prefix+alts[i]+suffix)
	}
	return queue, nil
}

// findFirstBraceGroup locates the first top-level '{...}' group and splits its alternatives, validating bracket syntax.
func findFirstBraceGroup(s string, doublestarMode bool) (int, int, []string, error) {
	openIdx, closeIdx, depth := -1, -1, 0
	for i := 0; i < len(s) && i <= MaxGlobRunes*4; {
		nextIdx, nextDepth, err := scanBraceSyntaxStep(s, i, depth, doublestarMode)
		if err != nil {
			return -1, -1, nil, err
		}
		openIdx, closeIdx = updateFirstBraceBounds(s[i], i, depth, nextDepth, openIdx, closeIdx)
		depth = nextDepth
		i = nextIdx
	}
	if depth != 0 {
		return -1, -1, nil, errors.New("unclosed '{' in glob")
	}
	if openIdx < 0 {
		return -1, -1, nil, nil
	}
	alts, err := splitBraceGroupAlts(s[openIdx+1:closeIdx], doublestarMode)
	return openIdx, closeIdx, alts, err
}

// updateFirstBraceBounds records the opening and closing indices of the first top-level '{...}' group.
func updateFirstBraceBounds(ch byte, idx, prevDepth, nextDepth, openIdx, closeIdx int) (int, int) {
	if ch == '{' && prevDepth == 0 && openIdx < 0 {
		return idx, closeIdx
	}
	if ch == '}' && nextDepth == 0 && openIdx >= 0 && closeIdx < 0 {
		return openIdx, idx
	}
	return openIdx, closeIdx
}

// scanBraceSyntaxStep advances across one byte, escape sequence, or character class while tracking brace depth.
func scanBraceSyntaxStep(s string, idx, depth int, doublestarMode bool) (int, int, error) {
	switch s[idx] {
	case '\\':
		if idx+1 >= len(s) {
			return 0, 0, errors.New("trailing '\\' in glob")
		}
		return idx + 2, depth, nil
	case '[':
		nextIdx, err := skipCharClassSyntax(s, idx, doublestarMode)
		return nextIdx, depth, err
	case '{':
		return idx + 1, depth + 1, nil
	case '}':
		if depth == 0 {
			return 0, 0, errors.New("unmatched '}' in glob")
		}
		return idx + 1, depth - 1, nil
	default:
		return idx + 1, depth, nil
	}
}

// skipCharClassSyntax scans past a '[...]' character class starting at openIdx, returning the index after ']'.
func skipCharClassSyntax(s string, openIdx int, doublestarMode bool) (int, error) {
	i, err := charClassBodyStartIdx(s, openIdx, doublestarMode)
	if err != nil {
		return 0, err
	}
	return findCharClassClosingBracket(s, i)
}

// charClassBodyStartIdx returns the index of the first member byte inside '[...]' or an error if empty/unclosed.
func charClassBodyStartIdx(s string, openIdx int, doublestarMode bool) (int, error) {
	i := openIdx + 1
	if i < len(s) && isCharClassNegator(rune(s[i]), doublestarMode) {
		i++
	}
	if i >= len(s) || s[i] == ']' {
		return 0, errors.New("empty or unclosed character class in glob")
	}
	return i, nil
}

// isCharClassNegator reports whether r negates a '[...]' character class in the selected matcher mode.
func isCharClassNegator(r rune, doublestarMode bool) bool {
	return r == '!' || (doublestarMode && r == '^')
}

// findCharClassClosingBracket scans from start until an unescaped ']', returning the index after ']'.
func findCharClassClosingBracket(s string, start int) (int, error) {
	i := start
	for steps := 0; i < len(s) && steps <= MaxGlobRunes*4; steps++ {
		if s[i] == ']' {
			return i + 1, nil
		}
		if s[i] == '\\' {
			i++
			if i >= len(s) {
				return 0, errors.New("trailing '\\' in character class")
			}
		}
		i++
	}
	return 0, errors.New("unclosed '[' in glob")
}

// splitBraceGroupAlts splits the interior of '{...}' on unescaped top-level commas.
func splitBraceGroupAlts(body string, doublestarMode bool) ([]string, error) {
	alts := make([]string, 0, 4)
	start, depth := 0, 0
	for i := 0; i < len(body) && i <= MaxGlobRunes*4; {
		if body[i] == ',' && depth == 0 {
			if len(alts) >= MaxExpandedPatterns {
				return nil, errors.New("too many brace alternatives")
			}
			alts = append(alts, body[start:i])
			i++
			start = i
			continue
		}
		nextIdx, nextDepth, err := scanBraceSyntaxStep(body, i, depth, doublestarMode)
		if err != nil {
			return nil, err
		}
		depth = nextDepth
		i = nextIdx
	}
	if len(alts) >= MaxExpandedPatterns {
		return nil, errors.New("too many brace alternatives")
	}
	return append(alts, body[start:]), nil
}

// tokenizeBraceFreeGlob converts a brace-free glob string into an ordered slice of globToken values.
func tokenizeBraceFreeGlob(pat string, doublestarMode bool) ([]globToken, error) {
	pRunes := []rune(pat)
	tokens := make([]globToken, 0, len(pRunes))
	atSegStart := true
	for i := 0; i < len(pRunes) && i < MaxGlobRunes; {
		switch pRunes[i] {
		case '\\':
			lit, nextIdx, err := readEscapableRune(pRunes, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, globToken{kind: globLiteral, lit: lit})
			atSegStart = doublestarMode && lit == '/'
			i = nextIdx
		case '[':
			cc, nextIdx, err := parseGlobCharClass(pRunes, i+1, doublestarMode)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, globToken{kind: globClassToken, class: cc})
			atSegStart = false
			i = nextIdx
		case '?':
			tokens = append(tokens, questionToken(doublestarMode))
			atSegStart = false
			i++
		case '*':
			tok, nextIdx, nextSeg := tokenizeStarRun(pRunes, i, atSegStart, doublestarMode)
			tokens = append(tokens, tok)
			atSegStart = nextSeg
			i = nextIdx
		default:
			tokens = append(tokens, globToken{kind: globLiteral, lit: pRunes[i]})
			atSegStart = pRunes[i] == '/'
			i++
		}
	}
	return tokens, nil
}

// questionToken returns the single-rune wildcard token for the selected matcher mode.
func questionToken(doublestarMode bool) globToken {
	if doublestarMode {
		return globToken{kind: globAnyNonSep}
	}
	return globToken{kind: globAnyAll}
}

// tokenizeStarRun converts '*' or '**' at idx into the corresponding token and next segment-start flag.
func tokenizeStarRun(pRunes []rune, idx int, atSegStart, doublestarMode bool) (globToken, int, bool) {
	if !doublestarMode {
		next := idx + 1
		for ; next < len(pRunes) && pRunes[next] == '*'; next++ {
		}
		return globToken{kind: globStarAll}, next, false
	}
	if idx+1 >= len(pRunes) || pRunes[idx+1] != '*' {
		return globToken{kind: globStarNonSep}, idx + 1, false
	}
	return tokenizeDoubleStarAt(pRunes, idx, atSegStart)
}

// tokenizeDoubleStarAt classifies '**' at idx in doublestar mode according to segment boundaries.
func tokenizeDoubleStarAt(pRunes []rune, idx int, atSegStart bool) (globToken, int, bool) {
	if !atSegStart {
		return globToken{kind: globStarNonSep}, idx + 2, false
	}
	if idx+2 == len(pRunes) {
		return globToken{kind: globDoubleStarEnd}, idx + 2, false
	}
	if pRunes[idx+2] == '/' {
		return globToken{kind: globDoubleStarSlash}, idx + 3, true
	}
	return globToken{kind: globStarNonSep}, idx + 2, false
}

// charClassBuilder accumulates single runes and lo-hi ranges while parsing '[...]'.
type charClassBuilder struct {
	class   globCharClass
	prev    rune
	hasPrev bool
}

// flushPending appends any buffered single rune onto class.singles.
func (b *charClassBuilder) flushPending() {
	if b.hasPrev {
		b.class.singles = append(b.class.singles, b.prev)
		b.hasPrev = false
	}
}

// consumeMember parses one range or single rune at idx inside pRunes.
func (b *charClassBuilder) consumeMember(pRunes []rune, idx int) (int, error) {
	if b.hasPrev && pRunes[idx] == '-' && idx+1 < len(pRunes) && pRunes[idx+1] != ']' {
		hi, nextIdx, err := readEscapableRune(pRunes, idx+1)
		if err != nil || hi < b.prev {
			return 0, errors.New("invalid character range in glob")
		}
		b.class.ranges = append(b.class.ranges, [2]rune{b.prev, hi})
		b.hasPrev = false
		return nextIdx, nil
	}
	b.flushPending()
	cur, nextIdx, err := readEscapableRune(pRunes, idx)
	if err != nil {
		return 0, err
	}
	b.prev = cur
	b.hasPrev = true
	return nextIdx, nil
}

// parseGlobCharClass parses the interior of '[...]' beginning at start and returns the index after ']'.
func parseGlobCharClass(pRunes []rune, start int, doublestarMode bool) (globCharClass, int, error) {
	i := start
	var builder charClassBuilder
	if i < len(pRunes) && isCharClassNegator(pRunes[i], doublestarMode) {
		builder.class.negate = true
		i++
	}
	if i >= len(pRunes) || pRunes[i] == ']' {
		return globCharClass{}, 0, errors.New("empty or unclosed character class")
	}
	for step := 0; i < len(pRunes) && step <= MaxGlobRunes; step++ {
		if pRunes[i] == ']' {
			builder.flushPending()
			return builder.class, i + 1, nil
		}
		nextIdx, err := builder.consumeMember(pRunes, i)
		if err != nil {
			return globCharClass{}, 0, err
		}
		i = nextIdx
	}
	return globCharClass{}, 0, errors.New("unclosed '[' in glob")
}

// readEscapableRune reads one rune or '\x' escape sequence at idx.
func readEscapableRune(pRunes []rune, idx int) (rune, int, error) {
	if pRunes[idx] != '\\' {
		return pRunes[idx], idx + 1, nil
	}
	if idx+1 >= len(pRunes) {
		return 0, 0, errors.New("trailing '\\' in glob")
	}
	return pRunes[idx+1], idx + 2, nil
}

// matches reports whether r satisfies character class c.
func (c globCharClass) matches(r rune) bool {
	inSet := false
	for i := 0; i < len(c.singles) && i <= MaxGlobRunes; i++ {
		if c.singles[i] == r {
			inSet = true
			break
		}
	}
	for i := 0; !inSet && i < len(c.ranges) && i <= MaxGlobRunes; i++ {
		if c.ranges[i][0] <= r && r <= c.ranges[i][1] {
			inSet = true
			break
		}
	}
	return inSet != c.negate
}

// matchGlobTokens runs tokens as a bounded NFA over tRunes without backtracking or recursion (HISS-01, HISS-02).
func matchGlobTokens(tokens []globToken, tRunes []rune, doublestarMode bool) bool {
	states := make([]bool, len(tokens)+1)
	states[0] = true
	closeGlobStates(tokens, states, true)

	for ti := 0; ti < len(tRunes) && ti < MaxGlobRunes; ti++ {
		r := tRunes[ti]
		next := make([]bool, len(tokens)+1)
		anyAlive := false
		for k := 0; k < len(tokens); k++ {
			if states[k] && stepGlobToken(tokens[k], r, k, next) {
				anyAlive = true
			}
		}
		if !anyAlive {
			return false
		}
		closeGlobStates(tokens, next, r == '/')
		states = next
	}
	if doublestarMode && matchesTrailingSlashDoublestar(tokens, states) {
		return true
	}
	return states[len(tokens)]
}

// stepGlobToken advances NFA state k across rune r into next, reporting whether any target state became reachable.
func stepGlobToken(tok globToken, r rune, k int, next []bool) bool {
	if tok.loopsOnRune(r) {
		next[k] = true
		return true
	}
	if tok.advancesOnRune(r) {
		next[k+1] = true
		return true
	}
	return false
}

// loopsOnRune reports whether a multi-rune wildcard token tok stays active after consuming r.
func (tok globToken) loopsOnRune(r rune) bool {
	switch tok.kind {
	case globStarAll, globDoubleStarSlash, globDoubleStarEnd:
		return true
	case globStarNonSep:
		return r != '/'
	default:
		return false
	}
}

// advancesOnRune reports whether a single-rune token tok matches r and advances to k+1.
func (tok globToken) advancesOnRune(r rune) bool {
	switch tok.kind {
	case globAnyAll:
		return true
	case globAnyNonSep:
		return r != '/'
	case globLiteral:
		return r == tok.lit
	case globClassToken:
		return tok.class.matches(r)
	default:
		return false
	}
}

// closeGlobStates propagates zero-length wildcard transitions across states.
func closeGlobStates(tokens []globToken, states []bool, atSegStart bool) {
	for k := 0; k < len(tokens); k++ {
		if !states[k] {
			continue
		}
		switch tokens[k].kind {
		case globStarAll, globStarNonSep, globDoubleStarEnd:
			states[k+1] = true
		case globDoubleStarSlash:
			if atSegStart {
				states[k+1] = true
			}
		}
	}
}

// matchesTrailingSlashDoublestar implements doublestar's zero-length '/**' and '/**/' tail match (doublestar/v4 match.go:333).
func matchesTrailingSlashDoublestar(tokens []globToken, states []bool) bool {
	n := len(tokens)
	if n < 2 || !states[n-2] {
		return false
	}
	if tokens[n-2].kind != globLiteral || tokens[n-2].lit != '/' {
		return false
	}
	return tokens[n-1].kind == globDoubleStarEnd || tokens[n-1].kind == globDoubleStarSlash
}
