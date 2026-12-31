package software

import (
	"errors"
	"strings"
	"testing"
)

// getMacApplications falls back to Info.plist for an app Spotlight gives no
// bundle ID.
func TestGetMacApplications_InfoPlistFallback(t *testing.T) {
	orig := runCollectCmd
	t.Cleanup(func() { runCollectCmd = orig })
	runCollectCmd = func(name string, args ...string) ([]byte, error) {
		switch name {
		case "system_profiler":
			return []byte(`{"SPApplicationsDataType":[{"_name":"Tool","version":"1.0","path":"/Volumes/Data/Tool.app"}]}`), nil
		case "mdls":
			return []byte("(null)\x00(null)\x00(null)\x00(null)\x00"), nil
		case "plutil":
			if args[len(args)-1] == "/Volumes/Data/Tool.app/Contents/Info.plist" {
				return []byte("com.example.tool\n"), nil
			}
		}
		return nil, errors.New("unexpected command " + name)
	}
	apps, ok := (&SoftwareService{}).getMacApplications()
	if !ok || len(apps) != 1 || apps[0].BundleID != "com.example.tool" {
		t.Fatalf("apps = %+v, ok = %v; want Tool with bundle ID com.example.tool", apps, ok)
	}
}

// Without Spotlight, plutil and brew the apps are still listed, with the
// metadata left out (#734).
func TestPlatformSoftware_OnlySystemProfilerWorks(t *testing.T) {
	stubCollectCmd(t, func(name string) ([]byte, error) {
		if name == "system_profiler" {
			return []byte(`{"SPApplicationsDataType":[{"_name":"Tool","version":"1.0","path":"/Applications/Tool.app"}]}`), nil
		}
		return nil, errors.New("exit status 1")
	})
	apps, ok := (&SoftwareService{}).getMacApplications()
	if !ok || len(apps) != 1 {
		t.Fatalf("apps = %+v, ok = %v", apps, ok)
	}
	if a := apps[0]; a.BundleID != "" || a.LastOpened != "" || a.InstallDate != "" || a.SizeBytes != 0 {
		t.Errorf("metadata invented for %+v", a)
	}
	if f, c := getHomebrewInfo(); f != nil || c != nil {
		t.Errorf("brew info failed but gave %v, %v", f, c)
	}
}

func TestDarwinExtDirGlobs(t *testing.T) {
	home := "/Users/testuser"

	chrome := chromeExtDirGlobs(home)
	if len(chrome) == 0 {
		t.Error("chromeExtDirGlobs returned empty slice")
	}
	for _, p := range chrome {
		if !strings.HasPrefix(p, home) {
			t.Errorf("chromeExtDirGlobs: path %q does not start with home dir", p)
		}
	}

	edge := edgeExtDirGlobs(home)
	if len(edge) == 0 {
		t.Error("edgeExtDirGlobs returned empty slice")
	}

	brave := braveExtDirGlobs(home)
	if len(brave) == 0 {
		t.Error("braveExtDirGlobs returned empty slice")
	}

	firefox := firefoxProfileGlobs(home)
	if len(firefox) == 0 {
		t.Error("firefoxProfileGlobs returned empty slice")
	}
}
