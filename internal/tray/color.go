package tray

// unpremultiply turns premultiplied RGBA (image.RGBA) into straight alpha,
// which icon formats expect.
func unpremultiply(r, g, b, a uint8) (ur, ug, ub, ua uint8) {
	if a == 0 || a == 0xff {
		return r, g, b, a
	}
	f := func(c uint8) uint8 { return uint8(min(int(c)*0xff/int(a), 0xff)) } // #nosec G115 -- clamped to a byte
	return f(r), f(g), f(b), a
}
