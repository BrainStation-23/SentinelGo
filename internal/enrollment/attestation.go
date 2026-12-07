package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Broker attestation (#632). The installer of a self-service download (its
// file name or tag, or a typed code) names its console, and nothing signs
// that. So the agent enrolls with such a console only when the console's
// discovery document carries an attestation for exactly that console,
// signed by an intermediate key that a pinned broker root signed. TLS
// proves the document came from the console; the attestation proves the
// broker approved that console. A copied attestation names its own origin,
// so it is useless on any other host.
//
// The contract (Compliance-OS#1392):
//
//	signed statement: {"statement": b64url(JSON bytes), "sig": b64url(Ed25519)}
//	signature over:   "SentinelGo broker v1\x00" || JSON bytes (as sent)
//	intermediate:     {"v":1,"kind":"intermediate","key":b64url,"key_id","not_before","not_after"}
//	attestation:      {"v":1,"kind":"console","origin","org","trust","not_before","not_after"}
//
// Checked at enrollment only: a later expiry, suspension or broker outage
// never affects an enrolled device.

// SignedStatement is a statement and its signature, as the discovery
// document carries them.
type SignedStatement struct {
	Statement string `json:"statement"`
	Sig       string `json:"sig"`
}

// brokerSigContext prefixes every signed statement, so no other Ed25519
// signature can be passed off as a broker's.
const brokerSigContext = "SentinelGo broker v1\x00"

// clockSkew is how far the device clock may be off.
const clockSkew = 5 * time.Minute

// ErrNotAttested means a self-service source's console has no valid broker
// attestation, so the agent doesn't enroll with it. It retries: the
// console may be approved, or its document fixed, later.
var ErrNotAttested = errors.New("the console isn't verified by a broker this agent trusts")

var b64 = base64.RawURLEncoding

// trustedRoots are the pinned broker roots; a var for tests.
var trustedRoots = parseRoots(brokerRootKeys)

// parseRoots reads a comma-separated list of base64url Ed25519 public keys.
// An entry that isn't one is skipped (scripts/broker validates the list
// before a release writes it, and a test checks the committed value).
func parseRoots(s string) []ed25519.PublicKey {
	var roots []ed25519.PublicKey
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if k, err := b64.DecodeString(f); err == nil && len(k) == ed25519.PublicKeySize {
			roots = append(roots, ed25519.PublicKey(k))
		}
	}
	return roots
}

type statementTimes struct {
	NotBefore int64 `json:"not_before"`
	NotAfter  int64 `json:"not_after"`
}

func (st statementTimes) validAt(now time.Time) error {
	if st.NotBefore == 0 || st.NotAfter == 0 || st.NotAfter <= st.NotBefore {
		return errors.New("no validity period")
	}
	if now.Add(clockSkew).Before(time.Unix(st.NotBefore, 0)) {
		return errors.New("not valid yet (check the device clock)")
	}
	if now.Add(-clockSkew).After(time.Unix(st.NotAfter, 0)) {
		return errors.New("expired")
	}
	return nil
}

type intermediateStatement struct {
	V     int    `json:"v"`
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	KeyID string `json:"key_id"`
	statementTimes
}

type consoleStatement struct {
	V      int    `json:"v"`
	Kind   string `json:"kind"`
	Origin string `json:"origin"`
	Org    string `json:"org"`
	Trust  string `json:"trust"`
	statementTimes
}

// open checks s's signature against one of keys and decodes its JSON into
// v. Unknown fields are allowed, so the broker can add some later.
func open(s *SignedStatement, keys []ed25519.PublicKey, v any) error {
	if s == nil || s.Statement == "" || s.Sig == "" {
		return errors.New("missing")
	}
	stmt, err := b64.DecodeString(s.Statement)
	if err != nil {
		return errors.New("statement isn't base64url")
	}
	sig, err := b64.DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("bad signature encoding")
	}
	msg := append([]byte(brokerSigContext), stmt...)
	verified := false
	for _, k := range keys {
		if ed25519.Verify(k, msg, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return errors.New("signature doesn't verify")
	}
	dec := json.NewDecoder(bytes.NewReader(stmt))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("statement isn't JSON: %w", err)
	}
	return nil
}

// verifyAttestation checks a console's attestation chain against roots and
// returns the organization the broker attested. console is the normalized
// console address the installer named.
func verifyAttestation(roots []ed25519.PublicKey, attestation, intermediate *SignedStatement, console string, now time.Time) (string, error) {
	if len(roots) == 0 {
		return "", fmt.Errorf("%w: this build trusts no broker; enroll it with an admin channel (MSI properties, the policy key, managed preferences)", ErrNotAttested)
	}
	if attestation == nil {
		return "", fmt.Errorf("%w: %s has no attestation", ErrNotAttested, console)
	}
	fail := func(what string, err error) (string, error) {
		return "", fmt.Errorf("%w: %s: %s: %v", ErrNotAttested, console, what, err)
	}

	var in intermediateStatement
	if err := open(intermediate, roots, &in); err != nil {
		return fail("intermediate", err)
	}
	if in.V != 1 || in.Kind != "intermediate" {
		return fail("intermediate", errors.New("not an intermediate statement"))
	}
	if err := in.validAt(now); err != nil {
		return fail("intermediate", err)
	}
	key, err := b64.DecodeString(in.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return fail("intermediate", errors.New("bad key"))
	}

	var cs consoleStatement
	if err := open(attestation, []ed25519.PublicKey{key}, &cs); err != nil {
		return fail("attestation", err)
	}
	if cs.V != 1 || cs.Kind != "console" {
		return fail("attestation", errors.New("not a console attestation"))
	}
	if err := cs.validAt(now); err != nil {
		return fail("attestation", err)
	}
	// The host compares case-insensitively, the path exactly (sameConsole).
	if !strings.HasPrefix(cs.Origin, "https://") || !sameConsole(cs.Origin, console) {
		return fail("attestation", fmt.Errorf("it is for %q", cs.Origin))
	}
	if cs.Trust != "managed" {
		return fail("attestation", fmt.Errorf("trust %q isn't supported", cs.Trust))
	}
	return strings.TrimSpace(cs.Org), nil
}
