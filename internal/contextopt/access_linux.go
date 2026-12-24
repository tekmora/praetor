// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
)

// comparesAccess says whether sameAccess can tell who may use a file on this platform.
const comparesAccess = true

// maxAttributeBytes is the most Linux returns for the names, or for one value, of a file's extended attributes (xattr(7)).
const maxAttributeBytes = 64 << 10

// sameAccess reports whether two open files have the same owner, group, number of hard links and extended attributes. The attributes
// hold the access list and the security label.
func sameAccess(a, b *os.File) (bool, error) {
	first, err := ownership(a)
	if err != nil {
		return false, err
	}
	second, err := ownership(b)
	if err != nil || first != second {
		return false, err
	}
	names, err := attributeNames(a)
	if err != nil {
		return false, err
	}
	others, err := attributeNames(b)
	if err != nil || !slices.Equal(names, others) {
		return false, err
	}
	for i := 0; i < len(names) && i < maxAttributeBytes; i++ {
		equal, err := sameAttribute(a, b, names[i])
		if err != nil || !equal {
			return false, err
		}
	}
	return true, nil
}

// owner is the user and the group a file belongs to, and the number of names it has.
type owner struct {
	user, group uint32
	names       string
}

// ownership returns the owner of file.
func ownership(file *os.File) (owner, error) {
	info, err := file.Stat()
	if err != nil {
		return owner{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return owner{}, fmt.Errorf("no owner known for %s", file.Name())
	}
	return owner{stat.Uid, stat.Gid, fmt.Sprint(stat.Nlink)}, nil
}

// descriptorPath names the open file itself, so a rename in between cannot swap it.
func descriptorPath(file *os.File) string {
	return fmt.Sprintf("/proc/self/fd/%d", file.Fd())
}

// attributeNames lists the extended attributes of file in order; none on a file system without them.
func attributeNames(file *os.File) ([]string, error) {
	buffer := make([]byte, maxAttributeBytes)
	size, err := syscall.Listxattr(descriptorPath(file), buffer)
	if errors.Is(err, syscall.ENOTSUP) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list attributes of %s: %w", file.Name(), err)
	}
	names := strings.Split(strings.TrimSuffix(string(buffer[:size]), "\x00"), "\x00")
	slices.Sort(names)
	return names, nil
}

// sameAttribute reports whether both files hold one value under name.
func sameAttribute(a, b *os.File, name string) (bool, error) {
	if name == "" {
		return true, nil
	}
	first, err := attribute(a, name)
	if err != nil {
		return false, err
	}
	second, err := attribute(b, name)
	return err == nil && bytes.Equal(first, second), err
}

// attribute reads the extended attribute name of file.
func attribute(file *os.File, name string) ([]byte, error) {
	value := make([]byte, maxAttributeBytes)
	size, err := syscall.Getxattr(descriptorPath(file), name, value)
	if err != nil {
		return nil, fmt.Errorf("read attribute %s of %s: %w", name, file.Name(), err)
	}
	return value[:size], nil
}
