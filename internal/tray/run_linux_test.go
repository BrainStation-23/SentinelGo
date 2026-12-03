package tray

import "testing"

// Each pixmap is the spec's ARGB32: four bytes a pixel, alpha first.
func TestSNIPixmaps(t *testing.T) {
	px := sniPixmaps(2)
	if len(px) != len(pixmapSizes) {
		t.Fatalf("%d pixmaps", len(px))
	}
	for i, p := range px {
		n := pixmapSizes[i]
		if int(p.W) != n || int(p.H) != n || len(p.Data) != n*n*4 {
			t.Errorf("pixmap %d: %dx%d, %d bytes", i, p.W, p.H, len(p.Data))
		}
	}
	// The top-right pixel of the badge is red: alpha, then R.
	p := px[len(px)-1]
	n := int(p.W)
	i := (2*n + n - 6) * 4
	if p.Data[i] != 0xff || p.Data[i+1] != badgeRed.R {
		t.Errorf("badge pixel = % x", p.Data[i:i+4])
	}
}
