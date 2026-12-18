package agenthook

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/caveman"
)

const (
	// SessionRoleEnv names the environment variable declaring the active session role.
	SessionRoleEnv = "PRAETOR_SESSION_ROLE"
	// SessionAskHintEnv names the environment variable describing how a worker session sends questions.
	SessionAskHintEnv = "PRAETOR_SESSION_ASK_HINT"

	workerSessionRole   = "worker"
	defaultAskChannel   = "controller's ask channel"
	maxAskHintChars     = 200
	maxAskHintScanBytes = 4096
)

// sessionRole holds the session role and cleaned ask-channel hint read once per hook invocation;
// hintNote says why a set hint was not used, so the fallback channel is never silent. outside
// marks a session whose repository root differs from the checkout named by ControllerCheckoutEnv:
// its question tool is refused, so the stop check must not steer toward it.
type sessionRole struct {
	worker   bool
	outside  bool
	askHint  string
	hintNote string
}

// readSessionRole reads SessionRoleEnv and SessionAskHintEnv at most once from getenv.
func readSessionRole(getenv func(string) string) sessionRole {
	if getenv == nil || getenv(SessionRoleEnv) != workerSessionRole {
		return sessionRole{}
	}
	role := readAskChannel(getenv)
	role.worker = true
	return role
}

// readAskChannel reads SessionAskHintEnv once from getenv, whatever the session role, and
// answers the cleaned hint or the note saying why a set hint was not used.
func readAskChannel(getenv func(string) string) sessionRole {
	var role sessionRole
	raw := getenv(SessionAskHintEnv)
	switch {
	case len(raw) > maxAskHintScanBytes:
		role.hintNote = SessionAskHintEnv + " over " + strconv.Itoa(maxAskHintScanBytes) + " bytes, not read"
	case raw != "":
		role.askHint = cleanAskHint(raw)
		if role.askHint == "" {
			role.hintNote = SessionAskHintEnv + " blank after cleaning"
		}
	}
	return role
}

// askChannel formats the destination phrase for worker questions in caveman register.
func (r sessionRole) askChannel() string {
	if r.askHint != "" {
		return "through " + r.askHint
	}
	if r.hintNote != "" {
		return "through " + defaultAskChannel + " (" + r.hintNote + ")"
	}
	return "through " + defaultAskChannel
}

// lineChannel formats the destination phrase for a question refused outside the controller
// checkout: the hint when one is set, else the generic ASK or DECISION line, with the note of
// a hint that was set but not used.
func (r sessionRole) lineChannel() string {
	if r.askHint != "" {
		return "through " + r.askHint
	}
	if r.hintNote != "" {
		return genericQuestionChannel + " (" + r.hintNote + ")"
	}
	return genericQuestionChannel
}

// isDroppedHintRune reports whether a decoded rune is an invalid UTF-8 byte, a tab, or a rune
// runtime text must not carry (caveman.IsUnsafeTextRune: controls, U+2028 and U+2029, format
// controls such as bidi overrides and other default-ignorable runes).
func isDroppedHintRune(r rune, width int) bool {
	return r == utf8.RuneError && width == 1 || r == '\t' || caveman.IsUnsafeTextRune(r)
}

// cleanAskHint drops the runes isDroppedHintRune names and any leading white space from raw, so a
// blank prefix does not use up the cap, and caps the result at maxAskHintChars runes;
// readSessionRole refuses a hint over maxAskHintScanBytes before it reaches here.
func cleanAskHint(raw string) string {
	raw = raw[:min(len(raw), maxAskHintScanBytes)]
	var out strings.Builder
	kept := 0
	limit := len(raw)
	for i := 0; i < limit && kept < maxAskHintChars; {
		r, width := utf8.DecodeRuneInString(raw[i:])
		i += width
		if isDroppedHintRune(r, width) || kept == 0 && unicode.IsSpace(r) {
			continue
		}
		out.WriteRune(r)
		kept++
	}
	cleaned := out.String()
	if strings.TrimSpace(cleaned) == "" {
		return ""
	}
	return cleaned
}

// evaluateWorkerOutsideRoot runs the worker-only checks judge applies where no governed root
// resolves: the question-tool refusal at pre-tool and the closing-question refusal at stop. A
// session that is not a worker, and every other event, is Allow, so the governed-root skip stands.
func evaluateWorkerOutsideRoot(row Registration, canonical Canonical, in Invocation) Verdict {
	role := readSessionRole(in.Getenv)
	if !role.worker {
		return Verdict{Outcome: Allow}
	}
	switch row.Event {
	case EventPreTool:
		return evaluateWorkerQuestion(row, canonical, role)
	case EventStop:
		return evaluateStopQuestionForRole(row, canonical, role)
	default:
		return Verdict{Outcome: Allow}
	}
}

// questionToolCall reports whether a pre-tool call is the client's structured question tool.
func questionToolCall(row Registration, canonical Canonical) bool {
	tool, known := questionTools[row.Client]
	return row.Event == EventPreTool && known && canonical.Tool == tool
}

// evaluateWorkerQuestion denies a worker session's call to the client's structured question tool.
func evaluateWorkerQuestion(row Registration, canonical Canonical, role sessionRole) Verdict {
	if !role.worker || !questionToolCall(row, canonical) {
		return Verdict{Outcome: Allow}
	}
	tool := questionTools[row.Client]
	reason := "[BLOCKED BY HISS] worker session (" + SessionRoleEnv + "=" + workerSessionRole +
		"): structured question tool " + tool + " refused; send questions " + role.askChannel()
	return Verdict{Outcome: Deny, Reason: reason}
}
