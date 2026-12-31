// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

// TailBuffer is a writer that keeps the end of what is written to it, at most Limit bytes. The zero value keeps nothing.
type TailBuffer struct {
	Limit int
	buf   []byte
}

// Write keeps the last Limit bytes of all that is written and reports every byte as accepted. A limit of zero or less keeps nothing.
func (w *TailBuffer) Write(p []byte) (int, error) {
	if w.Limit <= 0 {
		return len(p), nil
	}
	if len(p) >= w.Limit {
		w.buf = append(w.buf[:0], p[len(p)-w.Limit:]...)
		return len(p), nil
	}
	overflow := len(w.buf) + len(p) - w.Limit
	if overflow > 0 {
		copy(w.buf, w.buf[overflow:])
		w.buf = w.buf[:len(w.buf)-overflow]
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

// String returns the bytes kept from the end of the output.
func (w *TailBuffer) String() string { return string(w.buf) }
