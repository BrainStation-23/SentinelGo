package macbundle

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinelgo/internal/binpath"
)

// ErrUnsupported means the check needs macOS's codesign or security tool.
var ErrUnsupported = errors.New("only macOS can check an app bundle's signature")

// ErrInvalid means codesign ran and rejected the bundle's signature. Any
// other error from Verify or VerifyWithBinary means the check itself
// couldn't run, which says nothing about the bundle.
var ErrInvalid = errors.New("the app bundle's signature doesn't verify")

// toolTimeout bounds one codesign or security run.
const toolTimeout = 2 * time.Minute

// Seams for tests.
var (
	goos = runtime.GOOS
	// runTool runs a macOS tool and returns its combined output.
	runTool = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, toolTimeout)
		defer cancel()
		// #nosec G204 - binpath.Resolve returns a fixed, verified absolute path; the arguments are our own paths
		return exec.CommandContext(ctx, binpath.Resolve(name), args...).CombinedOutput()
	}
)

// Verify checks the bundle's signature: the executable, Info.plist and the
// sealed resources (the profile), strictly.
func Verify(ctx context.Context, bundle string) error {
	if goos != "darwin" {
		return ErrUnsupported
	}
	out, err := runTool(ctx, "codesign", "--verify", "--strict", "--deep", bundle)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exit) && exit.ExitCode() > 0: // ran and said no (a kill is -1)
		return fmt.Errorf("%w: codesign --verify %s: %s", ErrInvalid, bundle, firstLine(out))
	default:
		return fmt.Errorf("codesign --verify %s: %w: %s", bundle, err, firstLine(out))
	}
}

// VerifyWithBinary checks that binary, dropped into bundle in place of its
// executable, leaves a bundle whose signature holds: the binary was signed
// for this exact frame (Info.plist and profile). The updater asks before it
// replaces anything (#693). The check runs on a copy in a temporary folder
// next to the bundle; the bundle itself is never touched.
func VerifyWithBinary(ctx context.Context, bundle, binary string) error {
	if goos != "darwin" {
		return ErrUnsupported
	}
	tmp, err := os.MkdirTemp(filepath.Dir(bundle), ".bundle-check-")
	if err != nil {
		return fmt.Errorf("bundle check: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	trial := filepath.Join(tmp, filepath.Base(bundle))
	if err := os.Mkdir(trial, 0o700); err != nil {
		return fmt.Errorf("bundle check: %w", err)
	}
	if err := copyTree(bundle, trial); err != nil {
		return fmt.Errorf("bundle check: copying %s: %w", bundle, err)
	}
	macOS := filepath.Join(trial, "Contents", "MacOS")
	if err := keepOnly(macOS, "sentinelgo"); err != nil {
		return fmt.Errorf("bundle check: %w", err)
	}
	if err := copyFile(binary, filepath.Join(macOS, "sentinelgo"), 0o755); err != nil {
		return fmt.Errorf("bundle check: %w", err)
	}
	return Verify(ctx, trial)
}

// keepOnly removes everything in dir but name: the updater's backup and
// watchdog copy sit next to the executable while an update is checked
// (internal/updater), and they aren't part of the frame being checked.
func keepOnly(dir, name string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != name {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProfileExpiry is when the bundle's provisioning profile expires. After
// that macOS no longer honours the Endpoint Security entitlement, so the
// agent reports the date for the console to warn about.
func ProfileExpiry(ctx context.Context, profile string) (time.Time, error) {
	if goos != "darwin" {
		return time.Time{}, ErrUnsupported
	}
	out, err := runTool(ctx, "security", "cms", "-D", "-i", profile)
	if err != nil {
		return time.Time{}, fmt.Errorf("security cms -D %s: %w", profile, err)
	}
	return parseProfileExpiry(out)
}

// parseProfileExpiry reads ExpirationDate from a decoded provisioning
// profile, an XML property list:
//
//	<key>ExpirationDate</key><date>2027-12-01T10:00:00Z</date>
//
// Only the profile's top-level dict is searched, so a nested key of the same
// name can't stand in for it.
func parseProfileExpiry(plist []byte) (time.Time, error) {
	dec := xml.NewDecoder(bytes.NewReader(plist))
	dec.Strict = false // Apple's DOCTYPE
	depth, nextIsExpiry := 0, false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return time.Time{}, errors.New("the profile has no ExpirationDate")
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("reading the profile: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth != 3 { // plist > dict > entries
				nextIsExpiry = false
				continue
			}
			var text string
			if err := dec.DecodeElement(&text, &t); err != nil {
				return time.Time{}, fmt.Errorf("reading the profile: %w", err)
			}
			depth-- // DecodeElement consumed the end element
			switch {
			case nextIsExpiry && t.Name.Local == "date":
				exp, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
				if err != nil {
					return time.Time{}, fmt.Errorf("the profile's ExpirationDate: %w", err)
				}
				return exp.UTC(), nil
			case t.Name.Local == "key":
				nextIsExpiry = strings.TrimSpace(text) == "ExpirationDate"
			default:
				nextIsExpiry = false
			}
		case xml.EndElement:
			depth--
		}
	}
}

// copyTree copies the directory src to dst (which must exist): folders,
// regular files with their modes, and symlinks as symlinks. An app bundle
// holds nothing else. Both sides go through os.Root, so a symlink swapped in
// while the copy runs can't lead it outside either folder.
func copyTree(src, dst string) error {
	from, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	to, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer func() { _ = to.Close() }()
	return fs.WalkDir(from.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := from.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return to.MkdirAll(p, info.Mode().Perm()|0o700)
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := from.Readlink(p)
			if err != nil {
				return err
			}
			return to.Symlink(link, p)
		case info.Mode().IsRegular():
			return copyRootFile(from, to, p, info.Mode().Perm())
		default:
			return fmt.Errorf("%s isn't a file, folder or symlink", filepath.Join(src, p))
		}
	})
}

// copyRootFile copies the regular file name from one root to the other.
func copyRootFile(from, to *os.Root, name string, mode fs.FileMode) error {
	in, err := from.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := to.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func copyFile(src, dst string, mode fs.FileMode) error {
	// #nosec G304 - src is the agent's own bundle or a verified download
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	// #nosec G304 - dst is inside the temporary check folder
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// firstLine is the first line of a tool's output, for an error.
func firstLine(out []byte) string {
	s := strings.TrimSpace(string(out))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
