// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"debug/elf"
	"encoding/binary"
)

// executableELF checks the executable header and its entry point's load segment in the
// sampled prefix. Section tables are irrelevant to program loading and can be elsewhere.
func executableELF(prefix []byte, size uint64) bool {
	if len(prefix) < elf.EI_NIDENT || prefix[elf.EI_VERSION] != byte(elf.EV_CURRENT) {
		return false
	}
	order := elfByteOrder(prefix[elf.EI_DATA])
	if order == nil {
		return false
	}
	header, progSize, ok := elfLoadHeader(prefix, order)
	if !ok || header.Phentsize != progSize {
		return false
	}
	if header.Phoff < uint64(header.Ehsize) || header.Phoff > uint64(len(prefix)) {
		return false
	}
	return elfExecutableSegment(prefix[header.Phoff:], size, header, order)
}

// elfByteOrder returns the byte order declared by ELF's identification bytes.
func elfByteOrder(data byte) binary.ByteOrder {
	switch elf.Data(data) {
	case elf.ELFDATA2LSB:
		return binary.LittleEndian
	case elf.ELFDATA2MSB:
		return binary.BigEndian
	}
	return nil
}

// elfLoadHeader reads either ELF header width into the fields shared by both.
func elfLoadHeader(prefix []byte, order binary.ByteOrder) (elf.Header64, uint16, bool) {
	var hdr elf.Header64
	switch elf.Class(prefix[elf.EI_CLASS]) {
	case elf.ELFCLASS64:
		n, err := binary.Decode(prefix, order, &hdr)
		return hdr, 56, err == nil && validELFHeader(hdr, n)
	case elf.ELFCLASS32:
		var narrow elf.Header32
		n, err := binary.Decode(prefix, order, &narrow)
		hdr = elf.Header64{
			Type: narrow.Type, Machine: narrow.Machine, Version: narrow.Version, Entry: uint64(narrow.Entry),
			Phoff: uint64(narrow.Phoff), Ehsize: narrow.Ehsize, Phentsize: narrow.Phentsize, Phnum: narrow.Phnum,
		}
		return hdr, 32, err == nil && validELFHeader(hdr, n)
	}
	return hdr, 0, false
}

// validELFHeader checks the header's type, machine, version and declared size.
func validELFHeader(hdr elf.Header64, size int) bool {
	kind := elf.Type(hdr.Type)
	return (kind == elf.ET_EXEC || kind == elf.ET_DYN) && elf.Machine(hdr.Machine) != elf.EM_NONE &&
		hdr.Version == uint32(elf.EV_CURRENT) && int(hdr.Ehsize) == size
}

// elfExecutableSegment checks that the sampled table describes a file-backed entry point.
func elfExecutableSegment(table []byte, size uint64, hdr elf.Header64, order binary.ByteOrder) bool {
	stride := int(hdr.Phentsize)
	if int(hdr.Phnum) > len(table)/stride {
		return false
	}
	for i := 0; i < int(hdr.Phnum); i++ {
		prog := elfLoadProgram(table[i*stride:(i+1)*stride], order)
		if elf.ProgType(prog.Type) == elf.PT_LOAD && elf.ProgFlag(prog.Flags)&elf.PF_X != 0 &&
			prog.Off <= size && prog.Filesz <= size-prog.Off && prog.Filesz <= prog.Memsz &&
			hdr.Entry >= prog.Vaddr && hdr.Entry-prog.Vaddr < prog.Filesz {
			return true
		}
	}
	return false
}

// elfLoadProgram reads a program header of either width after its size has been checked.
func elfLoadProgram(entry []byte, order binary.ByteOrder) elf.Prog64 {
	if len(entry) == 56 {
		var prog elf.Prog64
		if _, err := binary.Decode(entry, order, &prog); err == nil {
			return prog
		}
		return elf.Prog64{}
	}
	var prog elf.Prog32
	if _, err := binary.Decode(entry, order, &prog); err != nil {
		return elf.Prog64{}
	}
	return elf.Prog64{
		Type: prog.Type, Flags: prog.Flags, Off: uint64(prog.Off), Vaddr: uint64(prog.Vaddr),
		Filesz: uint64(prog.Filesz), Memsz: uint64(prog.Memsz),
	}
}
