package tray

import (
	"bytes"
	_ "embed"
	"image"
	"image/color"
	"image/png"
	"math"
	"strconv"
	"sync"
)

// sentinelgo.png is assets/icons/sentinelgo.png (256 x 256).
//
//go:embed sentinelgo.png
var logoPNG []byte

var (
	logoOnce sync.Once
	logo     *image.RGBA
)

func logoImage() *image.RGBA {
	logoOnce.Do(func() {
		img, err := png.Decode(bytes.NewReader(logoPNG))
		if err != nil {
			logo = image.NewRGBA(image.Rect(0, 0, 1, 1))
			return
		}
		b := img.Bounds()
		logo = image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				logo.Set(x-b.Min.X, y-b.Min.Y, img.At(x, y))
			}
		}
	})
	return logo
}

// scaled is the logo at size x size, each pixel the average of the source
// pixels it covers (premultiplied, so edges blend right).
func scaled(size int) *image.RGBA {
	src := logoImage()
	sw, sh := src.Bounds().Dx(), src.Bounds().Dy()
	dst := image.NewRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		y0, y1 := y*sh/size, max((y+1)*sh/size, y*sh/size+1)
		for x := 0; x < size; x++ {
			x0, x1 := x*sw/size, max((x+1)*sw/size, x*sw/size+1)
			var r, g, b, a, n int
			for sy := y0; sy < y1; sy++ {
				for sx := x0; sx < x1; sx++ {
					i := src.PixOffset(sx, sy)
					p := src.Pix[i : i+4 : i+4]
					r, g, b, a = r+int(p[0]), g+int(p[1]), b+int(p[2]), a+int(p[3])
					n++
				}
			}
			i := dst.PixOffset(x, y)
			dst.Pix[i], dst.Pix[i+1], dst.Pix[i+2], dst.Pix[i+3] = uint8(r/n), uint8(g/n), uint8(b/n), uint8(a/n) // #nosec G115 -- averages of bytes
		}
	}
	return dst
}

// glyphs is a 3 x 5 pixel font for the badge.
var glyphs = map[rune][5]string{
	'0': {"###", "#.#", "#.#", "#.#", "###"},
	'1': {".#.", "##.", ".#.", ".#.", "###"},
	'2': {"###", "..#", "###", "#..", "###"},
	'3': {"###", "..#", "###", "..#", "###"},
	'4': {"#.#", "#.#", "###", "..#", "..#"},
	'5': {"###", "#..", "###", "..#", "###"},
	'6': {"###", "#..", "###", "#.#", "###"},
	'7': {"###", "..#", ".#.", ".#.", ".#."},
	'8': {"###", "#.#", "###", "#.#", "###"},
	'9': {"###", "#.#", "###", "..#", "###"},
	'+': {"...", ".#.", "###", ".#.", "..."},
}

// BadgeText is what the badge shows for count: 1 to 9, then "9+".
func BadgeText(count int) string {
	if count > 9 {
		return "9+"
	}
	return strconv.Itoa(count)
}

var (
	badgeRed   = color.RGBA{0xd9, 0x24, 0x24, 0xff}
	badgeWhite = color.RGBA{0xff, 0xff, 0xff, 0xff}
)

// Icon is the logo at size x size with a red badge showing count in its
// top-right corner; count 0 draws the logo alone.
func Icon(size, count int) *image.RGBA {
	img := scaled(size)
	if count <= 0 {
		return img
	}
	text := BadgeText(count)
	scale := max(size/16, 1)
	textW := (len(text)*4 - 1) * scale
	textH := 5 * scale
	// The badge: a circle (a pill for two characters) with a white rim.
	rad := float64(textH)/2 + float64(scale)*1.5
	pill := float64(textW-textH) / 2
	if pill < 0 {
		pill = 0
	}
	cx := float64(size) - rad - pill
	cy := rad
	in := func(x, y int, r float64) bool {
		px, py := float64(x)+0.5, float64(y)+0.5
		dx := math.Max(math.Abs(px-cx)-pill, 0)
		return math.Hypot(dx, py-cy) <= r
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			switch {
			case in(x, y, rad):
				img.SetRGBA(x, y, badgeRed)
			case in(x, y, rad+float64(scale)):
				img.SetRGBA(x, y, badgeWhite)
			}
		}
	}
	// The text, centred on the badge.
	x0 := int(math.Round(cx)) - textW/2
	y0 := int(math.Round(cy)) - textH/2
	for i, ch := range text {
		g := glyphs[ch]
		for row, line := range g {
			for col, c := range line {
				if c != '#' {
					continue
				}
				for dy := 0; dy < scale; dy++ {
					for dx := 0; dx < scale; dx++ {
						img.SetRGBA(x0+(i*4+col)*scale+dx, y0+row*scale+dy, badgeWhite)
					}
				}
			}
		}
	}
	return img
}
