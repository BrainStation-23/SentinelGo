package enrollment

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// A token file someone other than SYSTEM or an administrator can write is
// ignored, and doesn't stop the policy key from enrolling the agent (#623
// review). The file WriteToken saves is accepted.
func TestFind_IgnoresTokenFileOthersCanWrite(t *testing.T) {
	cfg := tempConfig(t)
	path, err := WriteToken(cfg, "admin-token", "https://api.example.com", "anon", "")
	if err != nil {
		t.Fatal(err)
	}
	if src, err := readFile(path); err != nil || src.Token != "admin-token" {
		t.Fatalf("the file WriteToken saved: %+v %v", src, err)
	}

	// Everyone (WD) may write it, as a file made in a folder a user
	// created before the install could allow.
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me.User.Sid.String() + ")(A;;FW;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(path); !errors.Is(err, ErrUntrustedFile) {
		t.Fatalf("a file Everyone can write: %v, want ErrUntrustedFile", err)
	}

	stubPlatform(t, Source{Token: "policy-token", ServerURL: "https://api.example.com", AnonKey: "anon", Via: ViaPolicy}, nil)
	if src, err := Find(cfg); err != nil || src.Via != ViaPolicy {
		t.Fatalf("with a policy token: %+v %v, want the policy's", src, err)
	}
	stubPlatform(t, Source{}, ErrNoToken)
	if _, err := Find(cfg); !errors.Is(err, ErrUntrustedFile) {
		t.Fatalf("without one: %v, want ErrUntrustedFile", err)
	}

	// An installer code replaces the untrusted file.
	src := Source{Token: "code", ConsoleURL: "https://console.example.com", Via: ViaCodeEntry, Origin: "test"}
	if _, err := WriteInstallerSource(cfg, src); err != nil {
		t.Fatalf("replacing it: %v", err)
	}
	if got, err := readFile(path); err != nil || got.Token != "code" {
		t.Fatalf("after replacing: %+v %v", got, err)
	}
}
