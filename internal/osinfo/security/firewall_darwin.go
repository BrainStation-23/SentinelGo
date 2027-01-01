package security

import (
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

const (
	socketfilterfw          = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	networkExtensionPrefs   = "/Library/Preferences/com.apple.networkextension.plist"
	maxSignatureChecks      = 64 // per collection; the rest are done in the next ones
	parallelSignatureChecks = 4
)

// readMacFirewall reads the Application Firewall's settings and the pf rules
// once per collection.
func readMacFirewall(profiles []shared.FirewallProfile) macFirewall {
	ifaces, _ := listInterfaces()
	fw := macFirewall{alf: alfState{known: len(profiles) > 0, enabled: anyFirewallEnabled(profiles)}}
	fw.otherFilter = otherContentFilter(readPlist(networkExtensionPrefs))
	fw.pf = readPF(func(args ...string) (string, bool) {
		out, err := darwinRunCommand("pfctl", args...)
		return out, err == nil
	}, newRuleHost(ifaces))
	if !fw.pf.known {
		log.Printf("security: pf rules couldn't be read")
	}
	if !fw.alf.enabled {
		return fw
	}
	blockAll, _ := darwinRunCommand(socketfilterfw, "--getblockall")
	global, _ := darwinRunCommand(socketfilterfw, "--getglobalstate")
	if fw.alf.blockAll = alfBlocksAll(blockAll, global); fw.alf.blockAll {
		return fw
	}
	if out, err := darwinRunCommand(socketfilterfw, "--listapps"); err == nil {
		fw.alf.apps, fw.alf.listed = parseALFApps(out)
	}
	if out, err := darwinRunCommand(socketfilterfw, "--getallowsigned"); err == nil {
		fw.alf.allowBuiltIn, fw.alf.allowDownloaded = parseALFAllowSigned(out)
	}
	return fw
}

// darwinFirewallCheck rates the listening ports against the firewall. The
// signatures of the programs without an entry are checked up front.
func darwinFirewallCheck(fw macFirewall, ports []shared.ListeningPort) firewallCheck {
	if fw.alf.enabled && !fw.alf.blockAll && (fw.alf.allowBuiltIn || fw.alf.allowDownloaded) {
		var programs []string
		for _, p := range ports {
			if bindScope(p.Address) == scopeLoopback || p.ProcessPath == "" || p.ProcessPath == launchd {
				continue
			}
			if _, found := fw.alf.entry(p.ProcessPath); !found {
				programs = appendUnique(programs, p.ProcessPath)
			}
		}
		signers := signatures.check(programs)
		fw.alf.signedBy = func(program string) codeSigner { return signers[program] }
	}
	return byFamily(v4WildcardPorts(ports), fw.check)
}

// signatureCache remembers who signed a program until its file changes.
type signatureCache struct {
	mu    sync.Mutex
	known map[string]signedFile
}

type signedFile struct {
	size    int64
	changed time.Time
	signer  codeSigner
}

var signatures = signatureCache{known: map[string]signedFile{}}

// check returns who signed each program, running codesign for the new ones.
func (c *signatureCache) check(programs []string) map[string]codeSigner {
	c.mu.Lock()
	defer c.mu.Unlock()
	known := make(map[string]signedFile, len(programs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallelSignatureChecks)
	checks := 0
	for _, program := range programs {
		info, err := os.Stat(program) // #nosec G304 -- a running program's path
		if err != nil {
			continue
		}
		file := signedFile{size: info.Size(), changed: info.ModTime()}
		if old, ok := c.known[program]; ok && old.size == file.size && old.changed.Equal(file.changed) {
			mu.Lock()
			known[program] = old
			mu.Unlock()
			continue
		}
		if checks++; checks > maxSignatureChecks {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			file.signer = codeSignerOf(program)
			mu.Lock()
			defer mu.Unlock()
			known[program] = file
		})
	}
	wg.Wait()
	c.known = known // programs that stopped listening are forgotten
	out := make(map[string]codeSigner, len(known))
	for program, f := range known {
		out[program] = f.signer
	}
	return out
}

// The signatures the firewall's automatic allows are for: software that is
// part of macOS, and software signed with a Developer ID or from the App
// Store.
const (
	appleSignature      = "-R=anchor apple"
	downloadedSignature = "-R=anchor apple generic and (certificate 1[field.1.2.840.113635.100.6.2.6] exists or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"
)

func codeSignerOf(program string) codeSigner {
	verify := func(requirement string) bool {
		_, err := darwinRunCommand("codesign", "--verify", "--ignore-resources", requirement, program)
		return err == nil
	}
	switch {
	case verify(appleSignature):
		return signerApple
	case verify(downloadedSignature):
		return signerDownloaded
	}
	return signerOther
}

// otherContentFilter reports whether another vendor's content filter is
// turned on in com.apple.networkextension.plist, an archive of objects that
// refer to each other by number. The Application Firewall is a content
// filter there too, and a VPN is none.
func otherContentFilter(plist any) bool {
	root, _ := plist.(map[string]any)
	objects, _ := root["$objects"].([]any)
	object := func(ref any) any {
		m, _ := ref.(map[string]any)
		i, ok := plistInt(m["CF$UID"])
		if !ok || i < 0 || i >= len(objects) {
			return nil
		}
		return objects[i]
	}
	for _, o := range objects {
		filter, _ := o.(map[string]any)
		if on, _ := filter["Enabled"].(bool); !on {
			continue
		}
		provider, _ := object(filter["Provider"]).(map[string]any)
		sockets, _ := provider["FilterSockets"].(bool)
		packets, _ := provider["FilterPackets"].(bool)
		if !sockets && !packets {
			continue
		}
		if kind, _ := object(provider["PluginType"]).(string); !strings.HasPrefix(kind, "com.apple.") {
			return true
		}
	}
	return false
}

func plistInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), n < 1<<31
	case float64:
		return int(n), true
	}
	return 0, false
}
