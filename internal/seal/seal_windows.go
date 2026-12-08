//go:build windows

package seal

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// entropy binds DPAPI blobs to this use, so another program's machine-scope
// blob can't be passed off as the agent's, nor the agent's opened by a
// caller that doesn't know it.
var entropy = []byte("SentinelGo agent secret v1")

// sealPlatform uses DPAPI with machine scope: any account on this computer
// may open the blob, the agent's files' DACLs decide who can read it (SYSTEM
// and administrators), and a copy taken off the computer can't be opened.
// User scope would bind it to SYSTEM, and an administrator's CLI (status,
// enroll) couldn't read the agent's state.
func sealPlatform(plain []byte) (Backend, []byte, error) {
	out, err := dpapi(plain, true)
	return DPAPI, out, err
}

func openPlatform(b Backend, payload []byte) ([]byte, error) {
	if b != DPAPI {
		return nil, errOtherOS(b)
	}
	return dpapi(payload, false)
}

func dpapi(in []byte, protect bool) ([]byte, error) {
	// DPAPI takes an empty blob, but not a nil pointer for it.
	var zero [1]byte
	inBlob := windows.DataBlob{Size: uint32(len(in)), Data: &zero[0]}
	if len(in) > 0 {
		inBlob.Data = &in[0]
	}
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&inBlob, nil, &ent, 0, nil,
			windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&inBlob, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) // #nosec G103 -- DPAPI's buffer, freed as it requires
	}()
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil // #nosec G103 -- the Size bytes DPAPI returned
}
