// SentinelGo's tests for the vendored parser: damaged MSIs are errors, never
// a panic, a hang or a runaway allocation. Not part of upstream.

package certificatetag

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
)

func signedMSI(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../enrollment/testdata/signed.msi")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// parse runs the parser without ReadTag's recover, so a panic fails the
// test, and fails it too if parsing doesn't finish.
func parse(t *testing.T, name string, contents []byte) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("%s: panic: %v", name, r)
				done <- nil
			}
		}()
		_, err := NewMSIBinary(contents)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: parsing didn't finish", name)
		return nil
	}
}

func TestNewMSIBinary_Valid(t *testing.T) {
	if err := parse(t, "valid", signedMSI(t)); err != nil {
		t.Fatal(err)
	}
}

// A file cut anywhere is an error, not a panic.
func TestNewMSIBinary_Truncated(t *testing.T) {
	full := signedMSI(t)
	step := len(full) / 200
	for n := numHeaderTotalBytes; n < len(full); n += step {
		c := append([]byte(nil), full[:n]...)
		_ = parse(t, "truncated", c)
	}
}

// A header claiming more DIFAT sectors than the file holds is refused
// before anything is allocated for them.
func TestNewMSIBinary_DifatCount(t *testing.T) {
	c := signedMSI(t)
	binary.LittleEndian.PutUint32(c[0x48:], 0xFFFFFFFF)
	if err := parse(t, "difat", c); err == nil {
		t.Error("a huge DIFAT count was accepted")
	}
}

// A directory chain that loops back on itself ends with an error.
func TestNewMSIBinary_DirectoryCycle(t *testing.T) {
	c := signedMSI(t)
	// Hide the signature entry, so the parser walks the whole chain.
	i := bytes.Index(c, signatureName)
	if i < 0 {
		t.Fatal("no signature entry in the test MSI")
	}
	c[i] = 'X'
	size := 1 << binary.LittleEndian.Uint16(c[0x1E:])
	dir := binary.LittleEndian.Uint32(c[0x30:])
	fat := binary.LittleEndian.Uint32(c[0x4C:]) // the first FAT sector
	if int(dir) >= size/4 {
		t.Skip("the first directory sector's FAT entry isn't in the first FAT sector")
	}
	// The directory sector's FAT entry points at itself.
	binary.LittleEndian.PutUint32(c[size+int(fat)*size+int(dir)*4:], dir)
	if err := parse(t, "cycle", c); err == nil {
		t.Error("a looping directory chain was accepted")
	}
}

// Damage anywhere in the file is an error or a parse, never a panic.
func TestNewMSIBinary_Corrupted(t *testing.T) {
	full := signedMSI(t)
	step := len(full) / 500
	for off := 0; off < len(full); off += step {
		c := append([]byte(nil), full...)
		for j := 0; j < 8 && off+j < len(c); j++ {
			c[off+j] = 0xFF
		}
		_ = parse(t, "corrupted", c)
	}
}

// A SignedData whose length takes three bytes reads back (upstream read at
// most two).
func TestLengthAsn1(t *testing.T) {
	for _, c := range []struct {
		in   []byte
		want int
	}{
		{[]byte{0x30, 0x05}, 7},
		{[]byte{0x30, 0x81, 0x80}, 0x80 + 3},
		{[]byte{0x30, 0x82, 0x01, 0x00}, 0x100 + 4},
		{[]byte{0x30, 0x83, 0x01, 0x00, 0x00}, 0x10000 + 5},
	} {
		if got, err := lengthAsn1(c.in); err != nil || got != c.want {
			t.Errorf("lengthAsn1(% x) = %d, %v; want %d", c.in, got, err, c.want)
		}
	}
	for _, in := range [][]byte{{}, {0x30}, {0x30, 0x80}, {0x30, 0x85, 1, 2, 3, 4, 5}, {0x30, 0x83, 0x01}} {
		if _, err := lengthAsn1(in); err == nil {
			t.Errorf("lengthAsn1(% x) accepted", in)
		}
	}
}

// ReadTag turns a panic into an error.
func TestReadTag_Recovers(t *testing.T) {
	if _, err := ReadTag([]byte("MZ not really a PE file")); err == nil {
		t.Error("garbage accepted")
	}
}

// DIFAT entries that all name the same sector can't make the FAT list
// longer than the file has sectors (#623 review: 1 MiB allocated ~5 GB).
func TestNewMSIBinary_RepeatedFatSector(t *testing.T) {
	c := append([]byte(nil), signedMSI(t)[:5*4096]...) // the header sector and four more (4 KiB sectors)
	binary.LittleEndian.PutUint32(c[0x48:], 0)         // no DIFAT sectors beyond the header
	for i := 0; i < numDifatHeaderEntries; i++ {
		binary.LittleEndian.PutUint32(c[numHeaderContentBytes+i*4:], 0)
	}
	err := parse(t, "repeated FAT sector", c)
	if err == nil || !strings.Contains(err.Error(), "more FAT sectors than the file holds") {
		t.Errorf("a DIFAT naming the same FAT sector 109 times: %v", err)
	}
}
