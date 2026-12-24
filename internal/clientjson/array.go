// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package clientjson

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"strings"
)

// SameValue reports whether a and b hold the same JSON value, member order and formatting aside (RFC 8785 canonical form).
func SameValue(a, b jsontext.Value) bool {
	left, right := a.Clone(), b.Clone()
	if left.Canonicalize() != nil || right.Canonicalize() != nil {
		return false
	}
	return string(left) == string(right)
}

// span is the half-open byte range of one value in a document.
type span struct{ start, end int }

// edit replaces the bytes of at with text.
type edit struct {
	at   span
	text []byte
}

// document is one JSON object and how it is written: the indentation of one level, and whether it is written over lines.
type document struct {
	raw   []byte
	unit  string
	lines bool
}

// ReplaceArray returns raw, the text of one JSON object with LF line ends, with its top-level array member called name
// holding elements. Only what differs is written: an element that differs is rewritten where it stands, member by member
// when both are objects with the same member names; a new element follows the last one, a member raw lacks follows the
// last member, and one removed element goes with its comma. Every other byte stays as written, and new text takes the
// indentation and line layout of raw. raw must be valid without a duplicate member name, the member an array or absent,
// and elements at most one shorter than the array.
func ReplaceArray(raw []byte, name string, elements []jsontext.Value) ([]byte, error) {
	if !jsontext.Value(raw).IsValid() {
		return nil, errNotObject
	}
	object, ends, err := decodeMembers(raw)
	if err != nil {
		return nil, err
	}
	doc := layoutOf(raw, len(object))
	for i, member := range object {
		if member.Name == name {
			return doc.editArray(span{ends[i] - len(member.Value), ends[i]}, elements)
		}
	}
	return doc.addArray(name, object, ends, elements)
}

// layoutOf reads the indentation of raw from its first indented line. An object without members, as {}, is written over
// lines with two spaces; one with members on a single line stays on one line.
func layoutOf(raw []byte, members int) document {
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		rest := bytes.TrimLeft(line, " \t")
		if len(rest) > 0 && len(rest) < len(line) {
			return document{raw: raw, unit: string(line[:len(line)-len(rest)]), lines: true}
		}
	}
	single := members > 0 && bytes.IndexByte(bytes.TrimSpace(raw), '\n') < 0
	return document{raw: raw, unit: "  ", lines: !single}
}

// lineIndent returns the white space that opens the line offset stands on.
func (d document) lineIndent(offset int) string {
	line := d.raw[bytes.LastIndexByte(d.raw[:offset], '\n')+1:]
	return string(line[:len(line)-len(bytes.TrimLeft(line, " \t"))])
}

// overLines reports whether the bytes of at hold a line break.
func (d document) overLines(at span) bool {
	return bytes.IndexByte(d.raw[at.start:at.end], '\n') >= 0
}

// render writes value over lines that start with prefix, or on one line, spaced as a document over lines writes it.
func (d document) render(value jsontext.Value, prefix string, over bool) ([]byte, error) {
	out := value.Clone()
	var err error
	switch {
	case over:
		err = out.Indent(jsontext.WithIndent(d.unit), jsontext.WithIndentPrefix(prefix))
	case d.lines:
		err = out.Compact(jsontext.SpaceAfterColon(true), jsontext.SpaceAfterComma(true))
	default:
		err = out.Compact()
	}
	if err != nil {
		return nil, errEncode
	}
	return out, nil
}

// array renders elements as a new array whose closing bracket stands at prefix.
func (d document) array(elements []jsontext.Value, prefix string) ([]byte, error) {
	if len(elements) == 0 {
		return []byte("[]"), nil
	}
	inner, open, separator, closing := prefix+d.unit, "[", ",", "]"
	if d.lines {
		open, separator, closing = "[\n"+inner, ",\n"+inner, "\n"+prefix+"]"
	}
	parts := make([]string, 0, len(elements))
	for _, element := range elements {
		text, err := d.render(element, inner, d.lines)
		if err != nil {
			return nil, err
		}
		parts = append(parts, string(text))
	}
	return []byte(open + strings.Join(parts, separator) + closing), nil
}

// addArray inserts the member name, holding elements, after the last member of the object.
func (d document) addArray(name string, object Object, ends []int, elements []jsontext.Value) ([]byte, error) {
	key, err := jsontext.AppendQuote(nil, name)
	if err != nil {
		return nil, errEncode
	}
	var at span
	prefix, before, colon, after := d.unit, "\n"+d.unit, ": ", "\n"
	if last := len(object) - 1; last >= 0 {
		at = span{ends[last], ends[last]}
		prefix = d.lineIndent(ends[last] - len(object[last].Value))
		before, after = ",\n"+prefix, ""
		if !d.lines {
			before, colon = ",", ":"
		}
	} else {
		at = span{bytes.IndexByte(d.raw, '{') + 1, bytes.LastIndexByte(d.raw, '}')}
	}
	value, err := d.array(elements, prefix)
	if err != nil {
		return nil, err
	}
	text := before + string(key) + colon + string(value) + after
	return d.apply([]edit{{at, []byte(text)}}), nil
}

// editArray rewrites the array at at so that it holds elements.
func (d document) editArray(at span, elements []jsontext.Value) ([]byte, error) {
	old, err := d.elementSpans(at)
	if err != nil {
		return nil, err
	}
	switch {
	case len(elements) == len(old)-1:
		return d.removeElement(at, old, elements)
	case len(elements) < len(old):
		return nil, fmt.Errorf("cannot remove %d elements of an array at once", len(old)-len(elements))
	}
	edits := []edit{}
	for i := range old {
		changed, err := d.patchElement(old[i], elements[i])
		if err != nil {
			return nil, err
		}
		edits = append(edits, changed...)
	}
	if len(elements) == len(old) {
		return d.apply(edits), nil
	}
	added, err := d.appendElements(at, old, elements[len(old):])
	if err != nil {
		return nil, err
	}
	return d.apply(append(edits, added)), nil
}

// elementSpans returns where each element of the array at at stands. The loop reads at most one element per input byte.
func (d document) elementSpans(at span) ([]span, error) {
	decoder := jsontext.NewDecoder(bytes.NewReader(d.raw[at.start:at.end]))
	if open, err := decoder.ReadToken(); err != nil || open.Kind() != '[' {
		return nil, fmt.Errorf("the member to rewrite is not an array")
	}
	spans := []span{}
	for i := 0; i <= at.end-at.start; i++ {
		if decoder.PeekKind() == ']' {
			return spans, nil
		}
		value, err := decoder.ReadValue()
		if err != nil {
			return nil, errNotObject
		}
		end := at.start + int(decoder.InputOffset())
		spans = append(spans, span{end - len(value), end})
	}
	return nil, errNotObject
}

// removeElement drops the one element of old that elements lacks, with the comma that separated it.
func (d document) removeElement(at span, old []span, elements []jsontext.Value) ([]byte, error) {
	gone := len(elements)
	for i := range elements {
		if !SameValue(d.raw[old[i].start:old[i].end], elements[i]) {
			gone = i
			break
		}
	}
	for i := gone; i < len(elements); i++ {
		if !SameValue(d.raw[old[i+1].start:old[i+1].end], elements[i]) {
			return nil, fmt.Errorf("cannot remove and rewrite elements of an array at once")
		}
	}
	switch {
	case len(old) == 1:
		return d.apply([]edit{{at, []byte("[]")}}), nil
	case gone == len(old)-1:
		return d.apply([]edit{{at: span{old[gone-1].end, old[gone].end}}}), nil
	}
	return d.apply([]edit{{at: span{old[gone].start, old[gone+1].start}}}), nil
}

// patchElement returns the edits that make the element at at equal next: none when it already is, one per differing
// member when both are objects with the same member names, else the whole element.
func (d document) patchElement(at span, next jsontext.Value) ([]edit, error) {
	old := jsontext.Value(d.raw[at.start:at.end])
	if SameValue(old, next) {
		return nil, nil
	}
	was, ends, oldErr := decodeMembers(old)
	want, newErr := DecodeObject(next)
	if oldErr != nil || newErr != nil || !sameNames(was, want) {
		text, err := d.render(next, d.lineIndent(at.start), d.overLines(at))
		return []edit{{at, text}}, err
	}
	edits := []edit{}
	for i, member := range was {
		value, _ := want.Get(member.Name)
		if SameValue(member.Value, value) {
			continue
		}
		where := span{at.start + ends[i] - len(member.Value), at.start + ends[i]}
		text, err := d.render(value, d.lineIndent(where.start), d.overLines(where))
		if err != nil {
			return nil, err
		}
		edits = append(edits, edit{where, text})
	}
	return edits, nil
}

// sameNames reports whether a and b, neither with a duplicate, hold the same member names.
func sameNames(a, b Object) bool {
	if len(a) != len(b) {
		return false
	}
	for _, member := range a {
		if _, found := b.Get(member.Name); !found {
			return false
		}
	}
	return true
}

// appendElements is the edit that puts elements after the last element of the array at at.
func (d document) appendElements(at span, old []span, elements []jsontext.Value) (edit, error) {
	if len(old) == 0 {
		text, err := d.array(elements, d.lineIndent(at.start))
		return edit{at, text}, err
	}
	last := old[len(old)-1]
	over := d.overLines(span{at.start, old[0].start})
	prefix, separator := d.lineIndent(last.start), ","
	switch {
	case over:
		separator = ",\n" + prefix
	case d.lines:
		separator = ", "
	}
	text := []byte{}
	for _, element := range elements {
		rendered, err := d.render(element, prefix, over)
		if err != nil {
			return edit{}, err
		}
		text = append(append(text, separator...), rendered...)
	}
	return edit{span{last.end, last.end}, text}, nil
}

// apply returns the document with edits made; they are in ascending order and do not overlap.
func (d document) apply(edits []edit) []byte {
	out, from := make([]byte, 0, len(d.raw)), 0
	for _, change := range edits {
		out = append(append(out, d.raw[from:change.at.start]...), change.text...)
		from = change.at.end
	}
	return append(out, d.raw[from:]...)
}
