package mutantrun

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxOutputBytes = 64 << 10
	boxStartName   = "praetor-mutant-start"
	// boxStartScript is the first thing that runs in the box. It writes the token to standard error and then starts the command, so the
	// token stands in front of all the command prints. It is no file, so the case folder holds nothing but the copy. The command gets a
	// session of its own: the box starts it in the process group of its init, 1, which a test that signals its own group must not name. It
	// is a child of the shell and leads no process group, so that no setsid has to fork for it and the shell sees its exit code: the one of
	// BusyBox knows no --wait. The exit behind it keeps the shell from becoming the command, which could lead a group. It does not run in the
	// background, where a shell has it ignore SIGINT and SIGQUIT. A box without setsid writes no token, so it is a box that did not start and
	// no killed case. The token stands once more behind the command: without that line the shell ended first.
	boxStartScript = `setsid true && printf '%s\n' "$1" >&2 && praetor_mutant_token=$1 && shift && ` +
		`{ setsid -- "$@"; rc=$?; printf '%s ended\n' "$praetor_mutant_token" >&2; exit "$rc"; }`
	// boxParentEnded is the cause behind a command whose shell ended before it.
	boxParentEnded = "the shell that starts the command ended before it: a limit does that, and so does a command that signals its parent ($PPID)"
)

type boxStartError struct {
	reason string
	cause  error
}

// Error says that the box did not start the command, with the reason and the cause when one exists.
func (e *boxStartError) Error() string {
	if e.cause == nil {
		return "box start failure: " + e.reason
	}
	return fmt.Sprintf("box start failure: %s: %v", e.reason, e.cause)
}

// Unwrap returns the sandbox error behind the failed start.
func (e *boxStartError) Unwrap() error { return e.cause }

// startProof is the word that only a command in the box writes: a fresh token for each command.
type startProof struct{ token string }

// newStartProof draws 32 random bytes as the token of one command and fails when randomness is unavailable.
func newStartProof() (startProof, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return startProof{}, fmt.Errorf("randomize box start token: %w", err)
	}
	return startProof{token: boxStartName + "-" + hex.EncodeToString(raw)}, nil
}

// command wraps command in a shell that writes the token on standard error, starts the command, writes the
// token once more behind it and ends with its exit code.
func (p startProof) command(command []string) []string {
	return append([]string{"/bin/sh", "-c", boxStartScript, boxStartName, p.token}, command...)
}

// startWatch passes standard error on to tail without the two lines of the start script, and remembers that they came: the token in front of the
// command and the one behind it.
type startWatch struct {
	line, end []byte
	tail      *util.TailBuffer
	// head holds what may be a part of the line that is waited for: of the first one up to maxOutputBytes more than its length, of the second one as much as it is long.
	head           []byte
	started, ended bool
}

// watch returns a writer for standard error that takes out both lines of the start script and passes the rest to tail.
func (p startProof) watch(tail *util.TailBuffer) *startWatch {
	return &startWatch{line: []byte(p.token + "\n"), end: []byte(p.token + " ended\n"), tail: tail}
}

// Write holds bytes back until it finds the token line, which marks the command as started, and hands the oldest to the tail when more than
// maxOutputBytes wait. Behind it, it looks for the line that the shell writes when the command is over.
func (w *startWatch) Write(p []byte) (int, error) {
	w.head = append(w.head, p...)
	keep := len(w.line) + maxOutputBytes // the token may have begun in the last bytes
	if !w.started {
		w.started = w.take(w.line)
	}
	if w.started && !w.ended {
		w.ended, keep = w.take(w.end), len(w.end)
	}
	if w.ended {
		keep = 0
	}
	if past := len(w.head) - keep; past > 0 {
		if _, err := w.tail.Write(w.head[:past]); err != nil {
			return 0, err
		}
		w.head = append([]byte(nil), w.head[past:]...)
	}
	return len(p), nil
}

// take cuts line out of the bytes held back and tells whether it was there.
func (w *startWatch) take(line []byte) bool {
	at := bytes.Index(w.head, line)
	if at >= 0 {
		w.head = append(w.head[:at:at], w.head[at+len(line):]...)
	}
	return at >= 0
}

// text is what the box or the command wrote on standard error, of a started command the last maxOutputBytes.
func (w *startWatch) text() string {
	text := w.tail.String() + string(w.head)
	if past := len(text) - maxOutputBytes; w.started && past > 0 {
		return text[past:]
	}
	return text
}

// removeScratchPath removes the folder of the start check, which the runner made itself; one that stays is reported with its path.
func removeScratchPath(path string) error {
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("remove mutant scratch folder %s: %w", path, err)
	}
	return nil
}

// isLimitExitCode tells a command that a limit of the box or a signal ended: 128 and the number of KILL, TERM, XCPU or XFSZ, and
// the -1 of a box that a signal ended itself. The words of an error are no sign: they hold what the command wrote.
func isLimitExitCode(code int) bool {
	return code == -1 || code == 137 || code == 143 || code == 152 || code == 153
}

// limitReason words the end of a command by a box limit or a signal, with its exit code and the output excerpt.
func limitReason(code int, excerpt string) string {
	reason := fmt.Sprintf("box resource or signal limit ended command (exit %d)", code)
	if excerpt != "" {
		reason += ": " + excerpt
	}
	return reason
}
