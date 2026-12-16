// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"
)

func TestWindowsDirectoryRecordOffsets(t *testing.T) {
	const recordSize = 72 // 68-byte header plus two UTF-16 code units.
	for _, tt := range []struct {
		name   string
		length int
		next   uint32
	}{
		{"short header", 67, 0},
		{"offset inside header", 144, 64},
		{"misaligned offset", 144, 70},
		{"short next header", 139, recordSize},
	} {
		t.Run(tt.name, func(t *testing.T) {
			block := make([]byte, tt.length)
			binary.LittleEndian.PutUint32(block, tt.next)
			if _, _, err := splitWindowsDirectoryRecord(block); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("offset %d in %d bytes: %v", tt.next, tt.length, err)
			}
		})
	}
}

func TestWindowsDirectoryRecordNameBounds(t *testing.T) {
	const recordSize = 72
	block := make([]byte, 2*recordSize)
	binary.LittleEndian.PutUint32(block, recordSize)
	copy(block[68:], []byte{'a', 0, 'b', 0})
	record, rest, err := splitWindowsDirectoryRecord(block)
	if err != nil || len(record) != recordSize || len(rest) != recordSize {
		t.Fatalf("record=%d rest=%d err=%v", len(record), len(rest), err)
	}
	for _, tt := range []struct {
		name string
		size uint32
	}{
		{"empty name", 0},
		{"odd UTF-16 length", 3},
		{"name crosses record boundary", 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			binary.LittleEndian.PutUint32(record[60:], tt.size)
			if _, err := windowsDirectoryNameUnits(record); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("accepted name size %d: %v", tt.size, err)
			}
		})
	}
	binary.LittleEndian.PutUint32(record[60:], 4)
	if units, err := windowsDirectoryNameUnits(record); err != nil || !slices.Equal(units, []uint16{'a', 'b'}) {
		t.Fatalf("exact-fit name: units=%v err=%v", units, err)
	}
}
