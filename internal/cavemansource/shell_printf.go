package cavemansource

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// The text of an echo or printf call: static words as the shell reads them, and a fixed
// placeholder for each value only the running script knows.

// shellDataSlot stands for one runtime value, as in the text of Python f-strings.
const shellDataSlot = "{value}"

// shellSlotForms is the closed list of expansions that put a value, and no text of the script, into a word.
// Whatever is not one of them is refused: a parameter, a prefix and an operator are never combined freely,
// since bash reads "${!#:+text}" as the last argument with an alternate word, not as $! with a pattern.
//
//   - a parameter by its name, its number or its sign, with or without braces
//   - the length of a value and the value that another one names
//   - a default or alternate word that is empty or digits and signs: a letter in it is text of the script, and so
//     can be what stands behind a variable ("$1blocked"); ${name:?} is not on the list, as bash prints the name
//   - a prefix or suffix cut off, a change of case, a part by offset and length, and @Q, @E, @U, @u and @L
var shellSlotForms = func() *regexp.Regexp {
	const (
		name    = `[A-Za-z_][A-Za-z0-9_]*`
		sign    = `[0-9@*#?$!-]`
		index   = `\[(?:[@*]|-?[0-9]+|\$?` + name + `(?: ?[-+] ?[0-9]+)?)\]`
		value   = `(?:` + name + `(?:` + index + `)?|[0-9]+|[@*])`
		digits  = `[^\sA-Za-z'"$` + "`" + `{}\\\x80-\x{10FFFF}]*`
		pattern = `(?:[^{}$` + "`" + `\\]|\\[^{}]|\$(?:` + name + `|` + sign + `))*`
	)
	return regexp.MustCompile(`^(?:\$(?:` + name + `|` + sign + `)|\$\{(?:` + strings.Join([]string{
		value, `[#?$!-]`, `#` + value, `!(?:` + name + `(?:` + index + `)?|[0-9]+|#)`,
		value + `:?[-=+]` + digits,
		value + `(?:##?|%%?)` + pattern,
		value + `(?:\^\^?|,,?|@[QEUuL])`,
		value + `:(?: +-?)?[0-9]+(?:: *-?[0-9]+)?`,
	}, `|`) + `)\})$`)
}()

// shellSlot reports an expansion that is data alone. A substitution is one: the calls inside
// it are judged by themselves.
func shellSlot(expansion string) bool {
	return strings.HasPrefix(expansion, "$(") || strings.HasPrefix(expansion, "`") || shellSlotForms.MatchString(expansion)
}

// shellWordCarriesText reports text of the script in a word: a literal that is not blank, or
// an expansion that is not data alone.
func shellWordCarriesText(word hiss.ShellScriptWord) bool {
	return slices.ContainsFunc(word.Parts, func(part hiss.ShellWordPart) bool {
		if part.Expansion {
			return !shellSlot(part.Text)
		}
		return strings.TrimSpace(part.Text) != ""
	})
}

// shellFormatSyntax is what a printf format can hold besides text.
var shellFormatSyntax = regexp.MustCompile(`%%|%[-+ #0-9.*]*[A-Za-z]|\\[abfnrtv]`)

// shellEchoFlag matches the options of echo.
var shellEchoFlag = regexp.MustCompile(`^-[neE]+$`)

// carriesText reports that the call has text of its own, apart from the values it is given.
func (c shellCall) carriesText() bool {
	args := c.args
	if c.name == "echo" {
		for len(args) > 0 && shellEchoFlag.MatchString(args[0].Code) {
			args = args[1:]
		}
		return slices.ContainsFunc(args, shellWordCarriesText)
	}
	if len(args) > 0 && args[0].Code == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return false
	}
	return shellWordCarriesText(withoutFormatSyntax(args[0])) || slices.ContainsFunc(args[1:], shellWordCarriesText)
}

// withoutFormatSyntax returns a copy of a printf format with only its text left.
func withoutFormatSyntax(format hiss.ShellScriptWord) hiss.ShellScriptWord {
	format.Parts = slices.Clone(format.Parts)
	for index := range format.Parts {
		if !format.Parts[index].Expansion {
			format.Parts[index].Text = shellFormatSyntax.ReplaceAllString(format.Parts[index].Text, "")
		}
	}
	return format
}

// render returns the text an output call writes, or why it cannot be verified.
func (c shellCall) render() (string, error) {
	if c.name == "echo" {
		return renderEcho(c.args)
	}
	return renderPrintf(c.args)
}

// shellStaticWord returns the text of a word that one pair of quotes holds and that expands
// nothing.
func shellStaticWord(word hiss.ShellScriptWord) (string, error) {
	if err := requireQuotedWord(word); err != nil {
		return "", err
	}
	if word.Expanded() {
		return "", errors.New("interpolated shell string is unsupported")
	}
	return word.Literal(), nil
}

// opensQuoted reports a word that starts with a quote character.
func opensQuoted(word hiss.ShellScriptWord) bool {
	return strings.HasPrefix(word.Raw, "'") || strings.HasPrefix(word.Raw, `"`)
}

// requireQuotedWord refuses a word that one pair of quotes does not hold.
func requireQuotedWord(word hiss.ShellScriptWord) error {
	switch {
	case word.Quote != 0:
		return nil
	case opensQuoted(word):
		return errors.New("concatenated shell words are unsupported")
	}
	return errors.New("unquoted or computed arguments are unsupported")
}

// renderEcho joins static quoted words as echo does, with an optional -n.
func renderEcho(args []hiss.ShellScriptWord) (string, error) {
	newline := true
	if len(args) > 0 && args[0].Raw == "-n" {
		newline = false
		args = args[1:]
	}
	if len(args) == 0 {
		return "", errors.New("empty output")
	}
	values := make([]string, len(args))
	for index := range args {
		value, err := shellStaticWord(args[index])
		if err != nil {
			return "", err
		}
		values[index] = value
	}
	value := strings.Join(values, " ")
	if newline {
		value += "\n"
	}
	return value, nil
}

// printfValue is one argument of printf as it stands in the output.
type printfValue struct {
	text string
	// own reports text of the script in it; list a value that is a word for each element at runtime.
	own, list bool
}

// shellPrintfValue reads one argument: quoted, its expansions written as data slots.
func shellPrintfValue(word hiss.ShellScriptWord) (printfValue, error) {
	if err := requireQuotedWord(word); err != nil {
		return printfValue{}, err
	}
	value := printfValue{own: !word.Expanded()}
	var text strings.Builder
	for _, part := range word.Parts {
		switch {
		case !part.Expansion:
			value.own = value.own || part.Text != ""
			text.WriteString(part.Text)
		case !shellSlot(part.Text):
			return printfValue{}, errors.New("parameter expansion carries text")
		default:
			value.list = value.list || hiss.ShellListExpansion(part.Text)
			text.WriteString(shellDataSlot)
		}
	}
	value.text = text.String()
	return value, nil
}

// renderPrintf applies a static quoted format to quoted arguments.
func renderPrintf(args []hiss.ShellScriptWord) (string, error) {
	if len(args) > 0 && args[0].Raw == "--" {
		args = args[1:]
	}
	if len(args) == 0 || !opensQuoted(args[0]) {
		return "", errors.New("static quoted format required")
	}
	format, err := shellStaticWord(args[0])
	if err != nil {
		return "", err
	}
	values, err := shellPrintfValues(args[1:])
	if err != nil {
		return "", err
	}
	return formatPrintf(format, values)
}

// shellPrintfValues reads the arguments behind the format. A list stands only at the end:
// how many words it becomes is known at runtime alone.
func shellPrintfValues(words []hiss.ShellScriptWord) ([]printfValue, error) {
	values := make([]printfValue, len(words))
	for index := range words {
		value, err := shellPrintfValue(words[index])
		if err != nil {
			return nil, err
		}
		if value.list && index != len(words)-1 {
			return nil, errors.New("list expansion before another printf argument")
		}
		values[index] = value
	}
	return values, nil
}

// printfRender applies one format to its arguments as printf does.
type printfRender struct {
	out    strings.Builder
	values []printfValue
	next   int
	// taken reports that the running pass consumed an argument; listed that it reached a list.
	taken, listed bool
}

// formatPrintf writes format once, and again while arguments are left and the last pass
// consumed one, as printf reuses its format.
func formatPrintf(format string, values []printfValue) (string, error) {
	render := printfRender{values: values}
	for pass := 0; pass <= len(values); pass++ {
		render.taken = false
		if err := render.pass(format); err != nil {
			return "", err
		}
		if render.listed || !render.taken || render.next >= len(values) {
			break
		}
	}
	return render.out.String(), nil
}

// pass reads the format once: escapes and conversions in one left to right walk.
func (r *printfRender) pass(format string) error {
	for index := 0; index < len(format); index++ {
		var consumed int
		var err error
		switch format[index] {
		case '\\':
			if index+1 >= len(format) {
				return errors.New("trailing printf escape")
			}
			consumed, err = appendPrintfEscape(&r.out, format[index+1:])
		case '%':
			consumed, err = r.conversion(format[index+1:])
		default:
			r.out.WriteByte(format[index])
		}
		if err != nil {
			return err
		}
		if r.out.Len() > maxSelectionBytes {
			return fmt.Errorf("printf output exceeds %d bytes", maxSelectionBytes)
		}
		index += consumed
	}
	return nil
}

// shellPlainNumber matches a number that %d writes as it is given.
var shellPlainNumber = regexp.MustCompile(`^(?:0|-?[1-9][0-9]{0,17})$`)

// writeOwn puts text of the script in the place of a conversion other than %s and %b, where printf writes that very text.
func (r *printfRender) writeOwn(text, verb, conversion string) error {
	switch {
	case verb == "c" && text != "" && text[0] != shellDataSlot[0] && text[0] < utf8.RuneSelf:
		r.out.WriteByte(text[0])
		return nil
	case verb == "c":
		return errors.New("printf %c without one plain character is unsupported")
	case verb == "q":
		return errors.New("static text in %q, which printf quotes, is unsupported")
	case conversion != verb || !strings.Contains("di", verb) || !shellPlainNumber.MatchString(text):
		return errors.New("static printf number that printf writes in another form is unsupported")
	}
	r.out.WriteString(text)
	return nil
}

// writeMissing writes what printf puts in the place of a conversion without an argument.
func (r *printfRender) writeMissing(verb, conversion string) error {
	switch {
	case verb == "c":
		return errors.New("printf %c without one plain character is unsupported")
	case verb == "q" && !strings.Contains(conversion, "."):
		r.out.WriteString("''")
	case strings.Contains("sb", verb):
	case conversion != verb || strings.Contains("fFeEaA", verb):
		return errors.New("printf number without an argument in another form than 0 is unsupported")
	default:
		r.out.WriteByte('0')
	}
	return nil
}

// printfConversion matches what follows a percent sign: flags, width, precision and verb.
var printfConversion = regexp.MustCompile(`^[-+ #0]*(\*|[0-9]*)(?:\.(\*|[0-9]*))?([sdiouxXcbqfFeEgGaA])`)

// conversion writes the conversion at the start of rest and returns its length.
func (r *printfRender) conversion(rest string) (int, error) {
	if strings.HasPrefix(rest, "%") {
		r.out.WriteByte('%')
		return 1, nil
	}
	if rest == "" {
		return 0, errors.New("trailing printf percent")
	}
	match := printfConversion.FindStringSubmatch(rest)
	if match == nil {
		return 0, errors.New("unsupported printf conversion")
	}
	for _, size := range match[1:3] {
		if size == "*" {
			r.take()
		}
	}
	value, given := r.take()
	return len(match[0]), r.write(value, given, match[3], match[0])
}

// take returns the next argument. A list stays: it fills every later conversion of the pass.
func (r *printfRender) take() (printfValue, bool) {
	if r.next >= len(r.values) {
		return printfValue{}, false
	}
	value := r.values[r.next]
	r.taken = true
	if value.list {
		r.listed = true
		return value, true
	}
	r.next++
	return value, true
}

// write puts one argument in the place of its conversion. Values alone are slots under every conversion. Text of the
// script stands as it is where printf would not change it; the padding of a width is left out.
func (r *printfRender) write(value printfValue, given bool, verb, conversion string) error {
	switch {
	case !given:
		return r.writeMissing(verb, conversion)
	case !value.own:
		r.out.WriteString(value.text)
	case !strings.Contains("sb", verb):
		return r.writeOwn(value.text, verb, conversion)
	case strings.Contains(conversion, "."):
		return errors.New("precision on a static printf argument is unsupported")
	case verb == "b":
		decoded, err := decodePrintfArgument(value.text)
		r.out.WriteString(decoded)
		return err
	default:
		r.out.WriteString(value.text)
	}
	return nil
}

// decodePrintfEscapes reads the escapes of a printf format.
func decodePrintfEscapes(value string) (string, error) {
	return decodeShellEscapes(value, appendPrintfEscape)
}

// decodePrintfArgument reads the escapes of a %b argument, where \0 opens up to three more
// octal digits and a quote or question mark keeps its backslash.
func decodePrintfArgument(value string) (string, error) {
	return decodeShellEscapes(value, func(out *strings.Builder, rest string) (int, error) {
		if rest[0] == '0' {
			used, err := appendPrintfNumber(out, rest[1:], 8, 3)
			return used + 1, err
		}
		if strings.IndexByte(`'"?`, rest[0]) >= 0 {
			out.WriteString(`\` + rest[:1])
			return 1, nil
		}
		return appendPrintfEscape(out, rest)
	})
}

// decodeShellEscapes replaces every backslash escape of value through escape.
func decodeShellEscapes(value string, escape func(*strings.Builder, string) (int, error)) (string, error) {
	var out strings.Builder
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' {
			out.WriteByte(value[index])
			continue
		}
		if index+1 >= len(value) {
			return "", errors.New("trailing printf escape")
		}
		consumed, err := escape(&out, value[index+1:])
		if err != nil {
			return "", err
		}
		index += consumed
	}
	return out.String(), nil
}

// appendPrintfEscape writes the escape at the start of value, the backslash left out, as
// bash printf reads a format, and returns the bytes it used.
func appendPrintfEscape(out *strings.Builder, value string) (int, error) {
	switch value[0] {
	case 'e', 'E':
		out.WriteByte(0x1b)
	case 'c':
		return 0, errors.New("printf \\c early termination is unsupported")
	case '?':
		out.WriteByte('?')
	case '0', '1', '2', '3', '4', '5', '6', '7':
		return appendPrintfNumber(out, value, 8, 3)
	case 'x', 'u', 'U':
		return appendPrintfCode(out, value)
	default:
		if decoded, ok := simpleEscapes[value[0]]; ok {
			out.WriteByte(decoded)
			return 1, nil
		}
		out.WriteByte('\\')
		out.WriteByte(value[0])
	}
	return 1, nil
}

// appendPrintfCode reads \xHH as one byte and \uHHHH or \UHHHHHHHH as one code point.
func appendPrintfCode(out *strings.Builder, value string) (int, error) {
	length := digitRun(value[1:], 16, map[byte]int{'x': 2, 'u': 4, 'U': 8}[value[0]])
	if length == 0 {
		return 0, errors.New("invalid printf hexadecimal escape")
	}
	if value[0] == 'x' {
		used, err := appendPrintfNumber(out, value[1:], 16, length)
		return 1 + used, err
	}
	number, err := strconv.ParseUint(value[1:1+length], 16, 32)
	if err != nil || number > utf8.MaxRune || !utf8.ValidRune(rune(number)) {
		return 0, errors.New("invalid printf hexadecimal escape")
	}
	out.WriteRune(rune(number))
	return 1 + length, nil
}

// appendPrintfNumber writes the byte of the first most digits of value in base; no digit is
// the byte zero.
func appendPrintfNumber(out *strings.Builder, value string, base, most int) (int, error) {
	length := digitRun(value, base, most)
	number := uint64(0)
	if length > 0 {
		parsed, err := strconv.ParseUint(value[:length], base, 16)
		if err != nil {
			return 0, errors.New("invalid printf octal escape")
		}
		number = parsed
	}
	out.WriteByte(byte(number & 0xff))
	return length, nil
}

// digitRun counts the digits of base 8 or 16 at the start of value, at most most.
func digitRun(value string, base, most int) int {
	digits := "01234567"
	if base == 16 {
		digits = "0123456789abcdefABCDEF"
	}
	length := 0
	for length < len(value) && length < most && strings.IndexByte(digits, value[length]) >= 0 {
		length++
	}
	return length
}
