// broker manages the keys of a SentinelGo broker (#632, Compliance-OS#1392):
// the root that agents pin, and the intermediate the broker signs console
// attestations with.
//
//	go run ./scripts/broker gen-root -out root.key
//	    Makes a root key pair. Writes the private key (PKCS#8, base64) to
//	    -out, readable only by you: keep it offline. Prints the public key,
//	    the value for the SentinelGo repository variable
//	    SENTINELGO_BROKER_ROOTS (comma-separated when there are two).
//
//	go run ./scripts/broker gen-intermediate -root root.key -days 365 -key-id 2027-1
//	    Makes an intermediate key pair and has the root sign its statement.
//	    Prints the broker's two secrets: BROKER_INTERMEDIATE_KEY and
//	    BROKER_INTERMEDIATE. Rotate it before it expires.
//
//	go run ./scripts/broker roots -keys "$SENTINELGO_BROKER_ROOTS" -out internal/enrollment/brokerroots.go
//	    Writes the roots a build trusts. The release workflow runs it before
//	    building; it fails on an empty or invalid list, so an official
//	    release never ships without a broker.
//
// The statement and signature formats are internal/enrollment/attestation.go's.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

const sigContext = "SentinelGo broker v1\x00"

var b64 = base64.RawURLEncoding

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gen-root":
		err = genRoot(os.Args[2:])
	case "gen-intermediate":
		err = genIntermediate(os.Args[2:])
	case "roots":
		err = writeRoots(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "broker: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: broker gen-root -out FILE | gen-intermediate -root FILE -days N -key-id ID | roots -keys LIST -out FILE")
	os.Exit(2)
}

func genRoot(args []string) error {
	fs := flag.NewFlagSet("gen-root", flag.ExitOnError)
	out := fs.String("out", "", "file for the root private key (kept offline)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- an operator-chosen path
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(der) + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("Root private key written to %s. Keep it offline; it signs intermediates only.\n\n", *out)
	fmt.Println("Root public key (SENTINELGO_BROKER_ROOTS repository variable):")
	fmt.Println(b64.EncodeToString(pub))
	return nil
}

func readKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- an operator-chosen path
	if err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s isn't base64: %w", path, err)
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s isn't an Ed25519 key", path)
	}
	return priv, nil
}

type signed struct {
	Statement string `json:"statement"`
	Sig       string `json:"sig"`
}

func sign(k ed25519.PrivateKey, stmt []byte) signed {
	return signed{Statement: b64.EncodeToString(stmt), Sig: b64.EncodeToString(ed25519.Sign(k, append([]byte(sigContext), stmt...)))}
}

func genIntermediate(args []string) error {
	fs := flag.NewFlagSet("gen-intermediate", flag.ExitOnError)
	rootPath := fs.String("root", "", "the root private key file")
	days := fs.Int("days", 365, "validity in days (at most 400)")
	keyID := fs.String("key-id", "", "a name for this intermediate, e.g. 2027-1")
	_ = fs.Parse(args)
	if *rootPath == "" || *keyID == "" {
		return errors.New("-root and -key-id are required")
	}
	if *days < 1 || *days > 400 {
		return errors.New("-days must be 1 to 400")
	}
	root, err := readKey(*rootPath)
	if err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	stmt, err := json.Marshal(struct {
		V         int    `json:"v"`
		Kind      string `json:"kind"`
		Key       string `json:"key"`
		KeyID     string `json:"key_id"`
		NotBefore int64  `json:"not_before"`
		NotAfter  int64  `json:"not_after"`
	}{1, "intermediate", b64.EncodeToString(pub), *keyID, now - 300, now + int64(*days)*86400})
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	inter, err := json.Marshal(sign(root, stmt))
	if err != nil {
		return err
	}
	fmt.Println("Set these as the broker's Supabase function secrets (never commit them):")
	fmt.Println()
	fmt.Println("BROKER_INTERMEDIATE_KEY=" + base64.StdEncoding.EncodeToString(der))
	fmt.Println("BROKER_INTERMEDIATE=" + string(inter))
	fmt.Printf("\nThe intermediate %s expires %s.\n", *keyID, time.Unix(now+int64(*days)*86400, 0).UTC().Format(time.RFC3339))
	return nil
}

const rootsTemplate = `package enrollment

// brokerRootKeys are the broker root public keys this build trusts (#632).
// Written by scripts/broker for this build; the source tree has none. See
// the comment in git for this file.
const brokerRootKeys = %q
`

func writeRoots(args []string) error {
	fs := flag.NewFlagSet("roots", flag.ExitOnError)
	keys := fs.String("keys", "", "comma-separated base64url root public keys")
	out := fs.String("out", "", "the Go file to write")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	var valid []string
	for _, k := range strings.FieldsFunc(*keys, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		b, err := b64.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return fmt.Errorf("%q isn't a base64url Ed25519 public key", k)
		}
		valid = append(valid, k)
	}
	if len(valid) == 0 || len(valid) > 2 {
		return fmt.Errorf("want 1 or 2 root keys, got %d (is SENTINELGO_BROKER_ROOTS set?)", len(valid))
	}
	if err := os.WriteFile(*out, []byte(fmt.Sprintf(rootsTemplate, strings.Join(valid, ","))), 0o644); err != nil { // #nosec G306 -- a source file
		return err
	}
	fmt.Printf("%s: %d broker root(s)\n", *out, len(valid))
	return nil
}
