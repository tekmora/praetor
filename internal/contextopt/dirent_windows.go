// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"github.com/cordanaLLM/praetor/internal/util"
	"golang.org/x/sys/windows"
)

// readNames issues a single checked query per native block on the held handle.
func (dir *SnapshotDirectory) readNames(ctx context.Context, n int) ([]listedName, error) {
	return dir.bufferedNames(ctx, n, func(first bool) ([]listedName, error) {
		return dir.readWindowsBlock(ctx, first)
	})
}

// readWindowsBlock uses FILE_FULL_DIR_INFO, which supplies the enumerated kind
// without a volume lookup. File IDs are obtained separately from the opened leaf.
func (dir *SnapshotDirectory) readWindowsBlock(ctx context.Context, first bool) ([]listedName, error) {
	conn, err := dir.SyscallConn()
	if err != nil {
		return nil, err
	}
	class := uint32(windows.FileFullDirectoryInfo)
	if first {
		class = windows.FileFullDirectoryRestartInfo
	}
	var buf [64 * 1024]byte // Same native directory block size as Go's os package.
	var readErr error
	err = conn.Control(func(fd uintptr) {
		_, readErr = util.CheckedIO(ctx, func() (int, error) {
			err := windows.GetFileInformationByHandleEx(windows.Handle(fd), class, &buf[0], uint32(len(buf)))
			status := windowsDirectoryStatus(err, first)
			if status == nil || IsDirectoryEOF(status) {
				dir.started = true
			}
			return 0, status
		})
	})
	if err != nil {
		return nil, errors.Join(err, readErr)
	}
	if IsDirectoryEOF(readErr) {
		return nil, io.EOF
	}
	if readErr != nil {
		return nil, &os.PathError{Op: "read directory", Path: dir.Name(), Err: readErr}
	}
	return decodeWindowsDirectoryBlock(buf[:])
}

// windowsDirectoryStatus follows Go's empty-root rule for the first query.
// Translate EOF before CheckedIO adds a cancellation observed on return.
func windowsDirectoryStatus(err error, first bool) error {
	cause := util.SoleCause(err)
	if errors.Is(cause, windows.ERROR_NO_MORE_FILES) || first && errors.Is(cause, windows.ERROR_FILE_NOT_FOUND) {
		return io.EOF
	}
	return err
}

// MS-FSCC 2.4.15 places the UTF-16 name after two ULONGs, six 64-bit
// timestamps and sizes, and three ULONGs for attributes, name length and EA size.
const (
	windowsDirAttributes = 2*4 + 6*8
	windowsDirNameLength = windowsDirAttributes + 4
	windowsDirReparseTag = windowsDirNameLength + 4
	windowsDirNameStart  = windowsDirReparseTag + 4
)

func decodeWindowsDirectoryBlock(block []byte) ([]listedName, error) {
	var names []listedName
	for remaining := len(block)/windowsDirNameStart + 1; len(block) != 0 && remaining > 0; remaining-- {
		record, rest, err := splitWindowsDirectoryRecord(block)
		if err != nil {
			return nil, err
		}
		block = rest
		name, err := windowsDirectoryName(record)
		if err != nil {
			return nil, err
		}
		if name != "." && name != ".." {
			attrs := binary.LittleEndian.Uint32(record[windowsDirAttributes:])
			tag := binary.LittleEndian.Uint32(record[windowsDirReparseTag:])
			names = append(names, listedName{name: name, kind: windowsDirectoryKind(attrs, tag)})
		}
	}
	if len(block) != 0 {
		return nil, io.ErrNoProgress
	}
	return names, nil
}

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

func windowsDirectoryName(record []byte) (string, error) {
	size := binary.LittleEndian.Uint32(record[windowsDirNameLength:])
	if size == 0 || size%2 != 0 || int64(size) > int64(len(record))-windowsDirNameStart {
		return "", io.ErrUnexpectedEOF
	}
	name := record[windowsDirNameStart:][:size]
	units := make([]uint16, len(name)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(name[2*i:])
	}
	return windows.UTF16ToString(units), nil
}

// windowsDirectoryKind uses the enumeration's attributes and reparse tag,
// matching the kinds returned by Go's Windows FileInfo.Mode.
func windowsDirectoryKind(attributes, tag uint32) os.FileMode {
	const (
		nameSurrogate = 0x20000000 // IsReparseTagNameSurrogate in winnt.h.
		dedupTag      = 0x80000013 // IO_REPARSE_TAG_DEDUP
		unixSocketTag = 0x80000023 // IO_REPARSE_TAG_AF_UNIX
	)
	reparse := attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	var kind os.FileMode
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && (!reparse || tag&nameSurrogate == 0) {
		kind = os.ModeDir
	}
	if !reparse || tag == dedupTag {
		return kind
	}
	switch tag {
	case windows.IO_REPARSE_TAG_SYMLINK:
		return kind | os.ModeSymlink
	case unixSocketTag:
		return kind | os.ModeSocket
	default:
		return kind | os.ModeIrregular
	}
}
