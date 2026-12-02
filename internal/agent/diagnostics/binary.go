package diagnostics

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	model "shixpeer.com/ward/pkg/diagnostics"
	"strconv"
	"syscall"
)

// Standard package-manager roots, not product-specific paths. A signed rule supplies
// only a relative file inside each already matched installed keg.
var binaryRoots = []string{"/opt/homebrew/Cellar", "/usr/local/Cellar", "/home/linuxbrew/.linuxbrew/Cellar"}

func observeComponentBits(components []model.MatchedComponent, omitted int, c model.Check, roots []string) model.Evidence {
	out := model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "The architecture of every matched component could not be established."}
	if len(components) == 0 {
		return out
	}
	expected, _ := strconv.Atoi(c.Equals)
	unknown := omitted > 0
	expectedPresent, differentPresent := false, false
	for _, component := range components {
		if component.Origin != "homebrew-formula" || !model.ValidIdentity("package", component.Component) || !model.ValidIdentity("version", component.Version) {
			unknown = true
			continue
		}
		var bits []int
		for _, root := range roots {
			cellar, e := os.OpenRoot(root)
			if e != nil {
				continue
			}
			packageInfo, packageErr := cellar.Lstat(component.Component)
			versionPath := filepath.Join(component.Component, component.Version)
			versionInfo, versionErr := cellar.Lstat(versionPath)
			if packageErr != nil || versionErr != nil || !packageInfo.IsDir() || !versionInfo.IsDir() {
				cellar.Close()
				continue
			}
			directory, e := cellar.OpenRoot(versionPath)
			cellar.Close()
			if e != nil {
				continue
			}
			f, e := directory.OpenFile(c.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if e == nil {
				st, err := f.Stat()
				if err == nil && st.Mode().IsRegular() {
					bits, e = binaryWordSizes(f, st.Size())
				}
				f.Close()
			}
			directory.Close()
			if len(bits) > 0 {
				break
			}
		}
		if len(bits) == 0 {
			unknown = true
			continue
		}
		for _, b := range bits {
			if b == expected {
				expectedPresent = true
			} else {
				differentPresent = true
			}
		}

	}
	if !unknown && expectedPresent && !differentPresent {
		out.Status = "present"
		out.Detail = "All inspected matching package binaries have the required " + c.Equals + "-bit word size. No binary was executed."
	} else if !unknown && !expectedPresent && differentPresent {
		out.Status = "absent"
		out.Detail = "Required: " + c.Equals + "-bit. None of the inspected matching library files has that width. Other copies are not covered."
	}

	return out
}

// Only bounded metadata reads: at most 16 fat entries and their 32-byte headers.
// A malformed, truncated or unsupported image is unknown, never a negative result.
func binaryWordSizes(r io.ReaderAt, size int64) ([]int, error) {
	if size < 32 || size > 4<<30 {
		return nil, errors.New("binary size unsupported")
	}
	header := make([]byte, 32)
	if _, e := r.ReadAt(header, 0); e != nil {
		return nil, e
	}
	if string(header[:4]) == "\x7fELF" {
		if header[6] != 1 || (header[5] != 1 && header[5] != 2) {
			return nil, errors.New("ELF metadata unsupported")
		}
		switch header[4] {
		case 1:
			return []int{32}, nil
		case 2:
			if size < 64 {
				return nil, io.ErrUnexpectedEOF
			}
			return []int{64}, nil
		}
		return nil, errors.New("ELF class unsupported")
	}
	if bits, e := machOBits(header); e == nil {
		return []int{bits}, nil
	}
	magic := binary.BigEndian.Uint32(header[:4])
	var order binary.ByteOrder = binary.BigEndian
	entrySize := 20
	switch magic {
	case 0xcafebabe:
	case 0xbebafeca:
		order = binary.LittleEndian
	case 0xcafebabf:
		entrySize = 32
	case 0xbfbafeca:
		order = binary.LittleEndian
		entrySize = 32
	default:
		return nil, errors.New("binary format unsupported")
	}
	count := order.Uint32(header[4:8])
	if count == 0 || count > 16 {
		return nil, errors.New("fat architecture limit")
	}
	tableEnd := int64(8 + int(count)*entrySize)
	if tableEnd > size {
		return nil, io.ErrUnexpectedEOF
	}
	out := []int{}
	for n := 0; n < int(count); n++ {
		entry := make([]byte, entrySize)
		if _, e := r.ReadAt(entry, int64(8+n*entrySize)); e != nil {
			return nil, e
		}
		offset, length := uint64(order.Uint32(entry[8:12])), uint64(order.Uint32(entry[12:16]))
		if entrySize == 32 {
			offset = order.Uint64(entry[8:16])
			length = order.Uint64(entry[16:24])
		}
		if offset < uint64(tableEnd) || length < 32 || offset > uint64(size) || length > uint64(size)-offset {
			return nil, errors.New("fat slice bounds")
		}
		inner := make([]byte, 32)
		if _, e := r.ReadAt(inner, int64(offset)); e != nil {
			return nil, e
		}
		bits, e := machOBits(inner)
		if e != nil {
			return nil, e
		}
		innerOrder := binary.ByteOrder(binary.BigEndian)
		if inner[0] == 0xce || inner[0] == 0xcf {
			innerOrder = binary.LittleEndian
		}
		if innerOrder.Uint32(inner[4:8]) != order.Uint32(entry[:4]) {
			return nil, errors.New("fat CPU metadata mismatch")
		}
		out = append(out, bits)
	}
	return out, nil
}
func machOBits(header []byte) (int, error) {
	var order binary.ByteOrder = binary.BigEndian
	bits := 0
	switch binary.BigEndian.Uint32(header[:4]) {
	case 0xfeedface:
		bits = 32
	case 0xcefaedfe:
		bits = 32
		order = binary.LittleEndian
	case 0xfeedfacf:
		bits = 64
	case 0xcffaedfe:
		bits = 64
		order = binary.LittleEndian
	default:
		return 0, errors.New("not Mach-O")
	}
	cpu := order.Uint32(header[4:8])
	if cpu&0x02000000 != 0 {
		return 0, errors.New("unsupported mixed-width ABI")
	}
	if (cpu&0x01000000 != 0) != (bits == 64) {
		return 0, errors.New("Mach-O width mismatch")
	}
	return bits, nil
}
