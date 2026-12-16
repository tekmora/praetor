// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"encoding/binary"
	"io"
)

// MS-FSCC 2.4.15 places the UTF-16 name after two ULONGs, six 64-bit
// timestamps and sizes, and three ULONGs for attributes, name length and EA size.
const (
	windowsDirAttributes = 2*4 + 6*8
	windowsDirNameLength = windowsDirAttributes + 4
	windowsDirReparseTag = windowsDirNameLength + 4
	windowsDirNameStart  = windowsDirReparseTag + 4
)

// splitWindowsDirectoryRecord confines the name and attributes to one native record.
func splitWindowsDirectoryRecord(block []byte) (record, rest []byte, err error) {
	if len(block) < windowsDirNameStart {
		return nil, nil, io.ErrUnexpectedEOF
	}
	next := binary.LittleEndian.Uint32(block)
	if next == 0 {
		return block, nil, nil
	}
	if next < windowsDirNameStart || next%8 != 0 || int64(next) > int64(len(block))-windowsDirNameStart {
		return nil, nil, io.ErrUnexpectedEOF
	}
	return block[:next], block[next:], nil
}

func windowsDirectoryNameUnits(record []byte) ([]uint16, error) {
	size := binary.LittleEndian.Uint32(record[windowsDirNameLength:])
	if size == 0 || size%2 != 0 || int64(size) > int64(len(record))-windowsDirNameStart {
		return nil, io.ErrUnexpectedEOF
	}
	name := record[windowsDirNameStart:][:size]
	units := make([]uint16, len(name)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(name[2*i:])
	}
	return units, nil
}
