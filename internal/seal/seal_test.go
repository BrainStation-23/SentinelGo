package seal

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	for _, plain := range [][]byte{[]byte(`{"agent_secret":"s3cret"}`), {}, bytes.Repeat([]byte{0, 1, 2}, 4096)} {
		blob, err := Seal(plain)
		if err != nil {
			t.Fatal(err)
		}
		if b, ok := BackendOf(blob); !ok {
			t.Fatalf("BackendOf: not sealed")
		} else if b != Plain && bytes.Contains(blob, []byte("s3cret")) {
			t.Fatalf("a %s blob holds the plaintext", b)
		}
		got, err := Open(blob)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("round trip: got %d bytes, want %d", len(got), len(plain))
		}
	}
}

// A plaintext file from an older agent is returned as it is.
func TestOpenPlaintext(t *testing.T) {
	got, err := Open([]byte(`{"device_id":"x"}`))
	if !errors.Is(err, ErrNotSealed) || string(got) != `{"device_id":"x"}` {
		t.Fatalf("%q %v", got, err)
	}
}

func TestOpenRejectsDamagedHeaders(t *testing.T) {
	for name, blob := range map[string][]byte{
		"truncated":       append([]byte(nil), magic...),
		"future version":  append(append([]byte(nil), magic...), 2, byte(Plain)),
		"unknown backend": append(append([]byte(nil), magic...), formatVersion, 99, 1, 2),
	} {
		if _, err := Open(blob); err == nil || errors.Is(err, ErrNotSealed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlainBackendIsLabelled(t *testing.T) {
	blob := append(append([]byte(nil), magic...), formatVersion, byte(Plain))
	blob = append(blob, "data"...)
	if got, err := Open(blob); err != nil || string(got) != "data" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestSizeLimits(t *testing.T) {
	if headerLen != len(magic)+2 {
		t.Fatalf("headerLen = %d, want %d", headerLen, len(magic)+2)
	}
	if _, err := Seal(make([]byte, MaxPlain+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Seal over MaxPlain: %v, want ErrTooLarge", err)
	}
	big := append(append([]byte(nil), magic...), formatVersion, byte(Plain))
	big = append(big, make([]byte, MaxBlob)...)
	if _, err := Open(big); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Open over MaxBlob: %v, want ErrTooLarge", err)
	}
	// The largest allowed data still round-trips.
	plain := bytes.Repeat([]byte{7}, MaxPlain)
	blob, err := Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(blob) > MaxBlob {
		t.Fatalf("a MaxPlain blob is %d bytes, over MaxBlob", len(blob))
	}
	got, err := Open(blob)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip at MaxPlain: %v", err)
	}
}
