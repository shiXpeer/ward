package diagnostics

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	model "shixpeer.com/ward/pkg/diagnostics"
	"testing"
)

func macho(bits int) []byte {
	b := make([]byte, 64)
	magic, cpu := uint32(0xfeedface), uint32(7)
	if bits == 64 {
		magic = 0xfeedfacf
		cpu = 0x01000007
	}
	binary.LittleEndian.PutUint32(b, magic)
	binary.LittleEndian.PutUint32(b[4:], cpu)
	return b
}
func TestBinaryMetadataAndRootConfinement(t *testing.T) {
	for _, bits := range []int{32, 64} {
		raw := macho(bits)
		got, e := binaryWordSizes(bytes.NewReader(raw), int64(len(raw)))
		if e != nil || len(got) != 1 || got[0] != bits {
			t.Fatal(got, e)
		}
	}
	elf := make([]byte, 64)
	copy(elf, "\x7fELF")
	elf[4] = 2
	elf[5] = 1
	elf[6] = 1
	if got, e := binaryWordSizes(bytes.NewReader(elf), 64); e != nil || got[0] != 64 {
		t.Fatal(got, e)
	}
	fat := make([]byte, 192)
	binary.BigEndian.PutUint32(fat, 0xcafebabe)
	binary.BigEndian.PutUint32(fat[4:], 2)
	for i, bits := range []int{32, 64} {
		offset := 64 + i*64
		cpu := uint32(7)
		if bits == 64 {
			cpu |= 0x01000000
		}
		entry := fat[8+i*20:]
		binary.BigEndian.PutUint32(entry, cpu)
		binary.BigEndian.PutUint32(entry[8:], uint32(offset))
		binary.BigEndian.PutUint32(entry[12:], 64)
		copy(fat[offset:], macho(bits))
	}
	if got, e := binaryWordSizes(bytes.NewReader(fat), 192); e != nil || len(got) != 2 || got[0] != 32 || got[1] != 64 {
		t.Fatal(got, e)
	}
	mixed := append([]byte(nil), fat...)
	binary.BigEndian.PutUint32(fat[16:], 300)
	if _, e := binaryWordSizes(bytes.NewReader(fat), 192); e == nil {
		t.Fatal("out-of-range slice accepted")
	}
	for _, raw := range [][]byte{make([]byte, 32), macho(64)[:16]} {
		if _, e := binaryWordSizes(bytes.NewReader(raw), int64(len(raw))); e == nil {
			t.Fatal("malformed binary accepted")
		}
	}
	root := t.TempDir()
	dir := filepath.Join(root, "fixture", "1", "lib")
	os.MkdirAll(dir, 0700)
	os.WriteFile(filepath.Join(dir, "library"), macho(64), 0600)
	check := model.Check{ID: "bits", Kind: "component_binary_bits", Equals: "32", Path: "lib/library"}
	components := []model.MatchedComponent{{Component: "fixture", Version: "1", Origin: "homebrew-formula", Status: "review"}}
	if got := observeComponentBits(components, 0, check, []string{root}); got.Status != "absent" {
		t.Fatal(got)
	}
	if got := observeComponentBits(components, 1, check, []string{root}); got.Status != "unknown" {
		t.Fatal("omitted components hidden", got)
	}
	os.WriteFile(filepath.Join(dir, "library"), mixed, 0600)
	if got := observeComponentBits(components, 0, check, []string{root}); got.Status != "unknown" {
		t.Fatal("mixed-width variants treated as a definitive condition", got)
	}
	os.WriteFile(filepath.Join(dir, "library"), macho(32), 0600)
	if got := observeComponentBits(components, 0, check, []string{root}); got.Status != "present" {
		t.Fatal(got)
	}
	os.Remove(filepath.Join(dir, "library"))
	outside := filepath.Join(t.TempDir(), "file")
	os.WriteFile(outside, macho(64), 0600)
	os.Symlink(outside, filepath.Join(dir, "library"))
	if got := observeComponentBits(components, 0, check, []string{root}); got.Status != "unknown" {
		t.Fatal("escaped keg", got)
	}
	components[0].Origin = "docker:fixture"
	if got := observeComponentBits(components, 0, check, []string{root}); got.Status != "unknown" {
		t.Fatal("container inspected as host", got)
	}
}
