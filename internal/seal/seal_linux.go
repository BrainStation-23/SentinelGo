//go:build linux

package seal

import "fmt"

// credName binds the credential to the agent: systemd-creds refuses to
// decrypt it under another name.
const credName = "sentinelgo"

func systemdCreds() string {
	return firstExisting("/usr/bin/systemd-creds", "/bin/systemd-creds")
}

// sealPlatform uses systemd-creds with the host key
// (/var/lib/systemd/credential.secret, root-only), not the TPM: a
// TPM-bound credential stops opening after a firmware or Secure Boot
// database update, and the agent would lose its identity. systemd-creds
// needs systemd 250 or later, and root.
func sealPlatform(plain []byte) (Backend, []byte, error) {
	tool := systemdCreds()
	if tool == "" {
		return Plain, nil, fmt.Errorf("%w: systemd-creds isn't installed (systemd 250 or later has it)", errUnavailable)
	}
	if !isRoot() {
		return Plain, nil, fmt.Errorf("%w: systemd-creds needs root", errUnavailable)
	}
	out, err := runCmd(plain, tool, "encrypt", "--with-key=host", "--name="+credName, "-", "-")
	if err != nil {
		// A system where it can't work (a container without a writable
		// /var/lib/systemd, say): keep the data, unencrypted, rather
		// than not at all.
		return Plain, nil, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	return SystemdCreds, out, nil
}

func openPlatform(b Backend, payload []byte) ([]byte, error) {
	if b != SystemdCreds {
		return nil, errOtherOS(b)
	}
	tool := systemdCreds()
	if tool == "" {
		return nil, fmt.Errorf("systemd-creds isn't installed")
	}
	return runCmd(payload, tool, "decrypt", "--name="+credName, "-", "-")
}
