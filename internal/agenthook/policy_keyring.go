// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import "strings"

const (
	keyringInvariant = "fleet-keyring-probe-crash-20261025"
	keyringMessage   = "Secret Service read or unlock prohibited. Read keyring memo wf/keyring-state.json in planning data folder"
	keyringService   = "org.freedesktop.secrets"
	keyringTool      = "secret-tool"
	keyringBreak     = ` \t\r\n;&|()<>\x60`
	keyringEnd       = `(?:[` + keyringBreak + `]|$)`
	keyringPathChar  = keyringBreak + `\x22\x27\\`
	keyringQuote     = `\x22(?:[^\x22\\\n]|\\[^\n])*\x22|\x27[^\x27\n]*\x27`
	keyringNonDash   = `(?:[^` + keyringPathChar + `-]|\\[^\n]|` + keyringQuote + `)`
	keyringAtom      = `(?:-|` + keyringNonDash + `)`
	keyringValue     = keyringNonDash + keyringAtom + `*`
	keyringArgs      = `(?:` + shellBlank + keyringAtom + `+)*`
	// An unquoted -- converts later options to operands.
	keyringOptionArgs = `(?:` + shellBlank + `(?:(?:` + keyringNonDash + `|-` + keyringNonDash + `|--` + keyringAtom + `)` + keyringAtom + `*|-))*`
)

var keyringLiterals = []string{keyringService, keyringTool}

var keyringCommandSource = keyringCommandRule()

// keyringProgram keeps launcher paths disjoint from options and assignments. A slash
// before an equals sign makes the word a path, as in ./dir=name/busctl.
func keyringProgram(name string) string {
	return `(?:(?:[^` + keyringPathChar + `/=-][^` + keyringPathChar + `/=]*)?/(?:[^` + keyringPathChar + `]*/)?)?` + keyringLiteral(name)
}

// keyringLiteral matches a complete literal word, including explicit shell quotes.
func keyringLiteral(word string) string {
	return `(?:` + word + `|\x22` + word + `\x22|\x27` + word + `\x27)`
}

// keyringCommandRule matches a D-Bus service target or any secret-tool run: the tool reads,
// writes or unlocks the Secret Service whatever its subcommand (answer
// engine-keyring-defences-r3-20261210-scope, after a session polled the Locked property in a
// Monitor loop).
// The anchored prefix parses quoted data in one way. At each command boundary the
// launcher alternatives and blank-delimited argument runs have disjoint token
// parses, bounding Python re to quadratic work across candidate boundaries.
func keyringCommandRule() string {
	target := keyringLiteral(strings.ReplaceAll(keyringService, ".", `\.`)) + keyringEnd
	busctl := keyringProgram("busctl") + busctlKeyringOptions() + shellBlank +
		`(?:(?:(?:call|introspect|get-property|set-property|status|wait)|(?:tree|monitor|capture)` + keyringArgs + `)` +
		shellBlank + `|--destination(?:=|` + shellBlank + `))` + target
	gdbus := keyringProgram("gdbus") + shellBlank + `(?:(?:call|introspect|monitor|emit|wait)` +
		keyringOptionArgs + shellBlank + `(?:--dest|-d)(?:=|` + shellBlank + `)|wait(?:` + shellBlank + `--session)?` + shellBlank + `)` + target
	dbusSend := keyringProgram("dbus-send") + `(?:` + shellBlank + `--` + keyringAtom + `+)*` + shellBlank + `--dest=` + target
	secretTool := keyringProgram(keyringTool) + keyringEnd
	return launcherCommandPrefix(keyringProgram, keyringValue) + `(?:` + strings.Join([]string{busctl, gdbus, dbusSend, secretTool}, `|`) + `)`
}

// busctlKeyringOptions skips global options before the verb. A separated value
// starts with a non-dash atom, so it cannot also start the next option.
func busctlKeyringOptions() string {
	return `(?:` + shellBlank + `(?:(?:-[HMCN]|--(?:host|machine|capsule|address|match|size|json|expect-reply|auto-start|allow-interactive-authorization|timeout|augment-creds|watch-bind|limit-messages))` +
		shellBlank + keyringValue + `|-` + keyringAtom + `+))*`
}
