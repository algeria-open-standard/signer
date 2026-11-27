// Package aos reads, writes, seals and verifies files of the Algeria Open
// Standard, core 0.2 (github.com/algeria-open-standard/standard): the
// container, the segments and their chain, the seals, and the rules of the
// format .hr. It is written from the specification, apart from the reference
// implementation, and is held to the same example files.
package aos

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"regexp"
	"strings"
)

// The ZIP container, read and written strictly (AOS Core, section 2).
//
// A file received from someone else is hostile until proved otherwise. The
// reader accepts only what the standard allows and refuses the rest: paths
// that leave the archive, two entries of one name, encryption, ZIP64, data
// descriptors, comments, an entry that inflates beyond the limits. The
// standard library is not used for the container: its writer emits data
// descriptors, which the standard forbids, and its reader is lenient where
// the standard is not.

// Limits bound what a reader inflates.
type Limits struct {
	Entries   int
	EntrySize int64
	TotalSize int64
}

// DefaultLimits are the bounds the standard sets (AOS Core, section 2): a
// file beyond them is refused by every reader, so that none accepts what
// another refuses.
var DefaultLimits = Limits{Entries: 10_000, EntrySize: 64 << 20, TotalSize: 512 << 20}

// ContainerError is a container the standard refuses.
type ContainerError struct{ Why string }

func (e *ContainerError) Error() string { return e.Why }

func refuse(format string, args ...any) error {
	return &ContainerError{Why: fmt.Sprintf(format, args...)}
}

// Entry is one file of an archive.
type Entry struct {
	Name string
	Data []byte
}

var driveLetter = regexp.MustCompile(`^[a-zA-Z]:`)

// SafePath says whether a name may be a path inside the archive: relative,
// forward slashes, no empty, "." or ".." segment, 512 bytes at most.
func SafePath(name string) bool {
	if name == "" || len(name) > 512 {
		return false
	}
	if strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") || driveLetter.MatchString(name) {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

const (
	sigLocal   = 0x04034b50
	sigCentral = 0x02014b50
	sigEnd     = 0x06054b50
)

// WriteZip writes an archive of the entries, in their order. The entry
// "mimetype" is stored uncompressed; dates are fixed, so that the same content
// gives the same bytes.
func WriteZip(entries []Entry) ([]byte, error) {
	var out, central bytes.Buffer
	seen := map[string]bool{}
	le := binary.LittleEndian
	for _, e := range entries {
		if !SafePath(e.Name) {
			return nil, refuse("unsafe path: %s", e.Name)
		}
		if seen[e.Name] {
			return nil, refuse("duplicate entry: %s", e.Name)
		}
		seen[e.Name] = true
		store := e.Name == "mimetype" || len(e.Data) == 0
		body := e.Data
		if !store {
			var packed bytes.Buffer
			w, err := flate.NewWriter(&packed, flate.BestCompression)
			if err != nil {
				return nil, err
			}
			if _, err := w.Write(e.Data); err != nil {
				return nil, err
			}
			if err := w.Close(); err != nil {
				return nil, err
			}
			body = packed.Bytes()
		}
		if len(e.Data) > 0xfffffffe || len(body) > 0xfffffffe || out.Len() > 0xfffffffe {
			return nil, refuse("%s: too large for a container without ZIP64", e.Name)
		}
		offset := uint32(out.Len())
		head := make([]byte, 30)
		le.PutUint32(head[0:], sigLocal)
		le.PutUint16(head[4:], 20)     // version needed
		le.PutUint16(head[6:], 0x0800) // names are UTF-8
		if !store {
			le.PutUint16(head[8:], 8)
		}
		le.PutUint16(head[12:], 0x0021) // date: 1980-01-01
		le.PutUint32(head[14:], crc32.ChecksumIEEE(e.Data))
		le.PutUint32(head[18:], uint32(len(body)))
		le.PutUint32(head[22:], uint32(len(e.Data)))
		le.PutUint16(head[26:], uint16(len(e.Name)))
		out.Write(head)
		out.WriteString(e.Name)
		out.Write(body)

		dir := make([]byte, 46)
		le.PutUint32(dir[0:], sigCentral)
		le.PutUint16(dir[4:], 20)
		copy(dir[6:32], head[4:30]) // version needed … extra length
		le.PutUint32(dir[42:], offset)
		central.Write(dir)
		central.WriteString(e.Name)
	}
	if len(entries) >= 0xffff {
		return nil, refuse("too many entries for a container without ZIP64")
	}
	end := make([]byte, 22)
	le.PutUint32(end[0:], sigEnd)
	le.PutUint16(end[8:], uint16(len(entries)))
	le.PutUint16(end[10:], uint16(len(entries)))
	le.PutUint32(end[12:], uint32(central.Len()))
	le.PutUint32(end[16:], uint32(out.Len()))
	out.Write(central.Bytes())
	out.Write(end)
	return out.Bytes(), nil
}

// ReadZip reads an archive into its entries, in the order of the archive, or
// returns a *ContainerError.
func ReadZip(b []byte, limits Limits) ([]Entry, error) {
	le := binary.LittleEndian
	if len(b) < 22 {
		return nil, refuse("not a ZIP archive")
	}
	// the end record is the last thing in the file: a comment after it is not allowed
	end := len(b) - 22
	if le.Uint32(b[end:]) != sigEnd {
		return nil, refuse("no end record at the end of the file (a comment or trailing data is not allowed)")
	}
	if le.Uint16(b[end+4:]) != 0 || le.Uint16(b[end+6:]) != 0 {
		return nil, refuse("archives on several disks are not allowed")
	}
	count := int(le.Uint16(b[end+10:]))
	dirSize := int64(le.Uint32(b[end+12:]))
	dirAt := int64(le.Uint32(b[end+16:]))
	if count == 0xffff || dirAt == 0xffffffff {
		return nil, refuse("ZIP64 is not allowed")
	}
	if count > limits.Entries {
		return nil, refuse("too many entries (%d)", count)
	}
	if dirAt+dirSize != int64(end) {
		return nil, refuse("the central directory does not end at the end record")
	}

	entries := make([]Entry, 0, count)
	seen := map[string]bool{}
	at := dirAt
	var total, expected int64 // entries must follow each other without gap: nothing is hidden between them
	for i := 0; i < count; i++ {
		if at+46 > int64(end) || le.Uint32(b[at:]) != sigCentral {
			return nil, refuse("damaged central directory")
		}
		flags := le.Uint16(b[at+8:])
		method := le.Uint16(b[at+10:])
		sum := le.Uint32(b[at+16:])
		packed := int64(le.Uint32(b[at+20:]))
		size := int64(le.Uint32(b[at+24:]))
		nameLen := int64(le.Uint16(b[at+28:]))
		extraLen := int64(le.Uint16(b[at+30:]))
		commentLen := int64(le.Uint16(b[at+32:]))
		local := int64(le.Uint32(b[at+42:]))
		if at+46+nameLen > int64(end) {
			return nil, refuse("damaged central directory")
		}
		name := string(b[at+46 : at+46+nameLen])
		at += 46 + nameLen + extraLen + commentLen
		switch {
		case flags&0x0001 != 0:
			return nil, refuse("%s: encrypted entries are not allowed", name)
		case flags&0x0008 != 0:
			return nil, refuse("%s: entries with a data descriptor are not allowed", name)
		case method != 0 && method != 8:
			return nil, refuse("%s: compression method %d is not allowed", name, method)
		case name == "mimetype" && (method != 0 || extraLen != 0):
			// the kind of file must be readable at a fixed place, without unpacking anything
			return nil, refuse("mimetype must be stored uncompressed, without extra field")
		case !SafePath(name):
			return nil, refuse("unsafe path: %q", name)
		case seen[name]:
			return nil, refuse("duplicate entry: %s", name)
		case size > limits.EntrySize:
			return nil, refuse("%s: larger than %d bytes", name, limits.EntrySize)
		}
		seen[name] = true
		total += size
		if total > limits.TotalSize {
			return nil, refuse("the archive inflates beyond %d bytes", limits.TotalSize)
		}
		if local != expected {
			return nil, refuse("%s: entries must follow each other without gap", name)
		}
		if local+30 > dirAt || le.Uint32(b[local:]) != sigLocal {
			return nil, refuse("%s: damaged entry", name)
		}
		localNameLen := int64(le.Uint16(b[local+26:]))
		localExtra := int64(le.Uint16(b[local+28:]))
		if name == "mimetype" && localExtra != 0 {
			return nil, refuse("mimetype must be stored uncompressed, without extra field")
		}
		start := local + 30 + localNameLen + localExtra
		if start > dirAt {
			return nil, refuse("%s: damaged entry", name)
		}
		if localName := string(b[local+30 : local+30+localNameLen]); localName != name {
			return nil, refuse("%s: named %q in its own header", name, localName)
		}
		if le.Uint16(b[local+8:]) != method || int64(le.Uint32(b[local+18:])) != packed || int64(le.Uint32(b[local+22:])) != size {
			return nil, refuse("%s: its two headers disagree", name)
		}
		if start+packed > dirAt {
			return nil, refuse("%s: runs past the central directory", name)
		}
		expected = start + packed
		body := b[start : start+packed]
		var data []byte
		if method == 0 {
			data = bytes.Clone(body)
		} else {
			// one byte more than announced is enough to know the entry lies about its size
			r := flate.NewReader(bytes.NewReader(body))
			var err error
			data, err = io.ReadAll(io.LimitReader(r, size+1))
			if err != nil {
				return nil, refuse("%s: cannot be inflated", name)
			}
		}
		if int64(len(data)) != size {
			return nil, refuse("%s: is %d bytes, its header says %d", name, len(data), size)
		}
		if crc32.ChecksumIEEE(data) != sum {
			return nil, refuse("%s: checksum mismatch", name)
		}
		entries = append(entries, Entry{Name: name, Data: data})
	}
	if expected != dirAt {
		return nil, refuse("data between the last entry and the central directory")
	}
	return entries, nil
}

// IsContainerError tells a refusal of the standard from a fault of the program.
func IsContainerError(err error) bool {
	var ce *ContainerError
	return errors.As(err, &ce)
}
