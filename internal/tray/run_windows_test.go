package tray

import (
	"encoding/binary"
	"testing"
)

// The icon resource is a BITMAPINFOHEADER of the doubled height, BGRA rows
// bottom-up, then the AND mask; and Windows turns it into an HICON.
func TestIconResource(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32} {
		res := iconResource(size, 1)
		mask := ((size + 31) / 32) * 4 * size
		if len(res) != 40+size*size*4+mask {
			t.Fatalf("size %d: %d bytes", size, len(res))
		}
		if h := binary.LittleEndian.Uint32(res[8:]); int(h) != size*2 {
			t.Errorf("size %d: height %d", size, h)
		}
		if h := makeIcon(size, 1); h == 0 {
			t.Errorf("size %d: CreateIconFromResourceEx failed", size)
		} else {
			_, _, _ = procDestroyIcon.Call(h)
		}
	}
}
