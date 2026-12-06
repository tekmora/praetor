package agenthook

import (
	"strings"
	"unicode"
	"unicode/utf8"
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

// sessionRole holds the session role and cleaned ask-channel hint read once per hook invocation.
type sessionRole struct {
	worker  bool
	askHint string
}

// readSessionRole reads SessionRoleEnv and SessionAskHintEnv at most once from getenv.
func readSessionRole(getenv func(string) string) sessionRole {
	if getenv == nil || getenv(SessionRoleEnv) != workerSessionRole {
		return sessionRole{}
	}
	return sessionRole{
		worker:  true,
		askHint: cleanAskHint(getenv(SessionAskHintEnv)),
	}
}

// askChannel formats the destination phrase for worker questions in caveman register.
func (r sessionRole) askChannel() string {
	if r.askHint != "" {
		return "through " + r.askHint
	}
	return "through " + defaultAskChannel
}

// isDroppedHintRune reports whether a decoded rune is an invalid UTF-8 byte or control character.
func isDroppedHintRune(r rune, width int) bool {
	return r == utf8.RuneError && width == 1 || unicode.IsControl(r)
}

// cleanAskHint drops control characters and invalid UTF-8 bytes from raw and caps the result at maxAskHintChars runes.
func cleanAskHint(raw string) string {
	if len(raw) > maxAskHintScanBytes {
		raw = raw[:maxAskHintScanBytes]
	}
	var out strings.Builder
	kept := 0
	limit := len(raw)
	for i := 0; i < limit && kept < maxAskHintChars; {
		r, width := utf8.DecodeRuneInString(raw[i:])
		i += width
		if isDroppedHintRune(r, width) {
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

// evaluateWorkerQuestion denies a worker session's call to the client's structured question tool.
func evaluateWorkerQuestion(row Registration, canonical Canonical, role sessionRole) Verdict {
	if !role.worker {
		return Verdict{Outcome: Allow}
	}
	tool, known := questionTools[row.Client]
	if !known || canonical.Tool != tool {
		return Verdict{Outcome: Allow}
	}
	reason := "[BLOCKED BY HISS] worker session (" + SessionRoleEnv + "=" + workerSessionRole +
		"): structured question tool " + tool + " refused; send questions " + role.askChannel()
	return Verdict{Outcome: Deny, Reason: reason}
}
