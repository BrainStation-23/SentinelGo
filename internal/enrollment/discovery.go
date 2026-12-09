package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sentinelgo/internal/httpx"
)

// DiscoveryPath is the console's discovery document for generic installers
// (contract version 1, sentinel-ops#1378): unauthenticated JSON with the API
// URL and its public key, so a token needs only the console's address.
const DiscoveryPath = "/.well-known/sentinelgo-enroll"

// discoveryVersion is the document version this agent understands.
const discoveryVersion = 1

// maxDiscoveryBody caps the document; it is a few hundred bytes.
const maxDiscoveryBody = 64 << 10

// discoveryClient fetches the document; a var for tests.
var discoveryClient = newDiscoveryClient()

// newDiscoveryClient follows redirects only to https.
func newDiscoveryClient() *http.Client {
	c := httpx.NewClient(30 * time.Second)
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("the console redirected to a non-https address")
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return c
}

// normalizeConsoleURL checks a console address: https, a host, nothing
// that isn't part of an address (credentials, query, fragment). The path
// is kept, without a trailing slash, for a console served under one.
func normalizeConsoleURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", errors.New("the console address must be an https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the console address must be a plain https URL")
	}
	host := u.Host
	if u.Port() == "443" {
		// The default port is the same console; the broker attests the
		// origin without it, so keeping it would fail attestation.
		host = strings.TrimSuffix(host, ":443")
	}
	return "https://" + host + strings.TrimSuffix(u.EscapedPath(), "/"), nil
}

// Discovery is what a console's discovery document says.
type Discovery struct {
	ServerURL, AnonKey string
	// Attestation and Intermediate are the broker's attestation of the
	// console (#632), nil when the document has none.
	Attestation, Intermediate *SignedStatement
}

// Discover reads console's discovery document: the API URL and key, which
// must be https, and the console's broker attestation if it has one.
func Discover(ctx context.Context, console string) (Discovery, error) {
	console, err := normalizeConsoleURL(console)
	if err != nil {
		return Discovery{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, console+DiscoveryPath, nil)
	if err != nil {
		return Discovery{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := discoveryClient.Do(req)
	if err != nil {
		return Discovery{}, fmt.Errorf("asking %s for its API: %w", console, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Discovery{}, fmt.Errorf("asking %s for its API: HTTP %d", console, resp.StatusCode)
	}
	var doc struct {
		Version      int              `json:"version"`
		SupabaseURL  string           `json:"supabase_url"`
		AnonKey      string           `json:"anon_key"`
		Attestation  *SignedStatement `json:"attestation"`
		Intermediate *SignedStatement `json:"intermediate"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDiscoveryBody)).Decode(&doc); err != nil {
		return Discovery{}, fmt.Errorf("%s%s isn't a discovery document: %w", console, DiscoveryPath, err)
	}
	if doc.Version != discoveryVersion {
		return Discovery{}, fmt.Errorf("%s%s has version %d; this agent reads version %d", console, DiscoveryPath, doc.Version, discoveryVersion)
	}
	src, err := validate(Source{Token: "-", ServerURL: doc.SupabaseURL, AnonKey: doc.AnonKey, Origin: console + DiscoveryPath})
	if err != nil {
		return Discovery{}, err
	}
	return Discovery{ServerURL: src.ServerURL, AnonKey: src.AnonKey, Attestation: doc.Attestation, Intermediate: doc.Intermediate}, nil
}

// timeNow is time.Now; a var for tests.
var timeNow = time.Now

// Resolve fills a source that names only a console with the API URL and
// key from the console's discovery document. Other sources are returned
// as they are. A self-service source (an installer's file name or tag, a
// typed code) needs the console's broker attestation too (#632): without
// a valid one, ErrNotAttested, and nothing is sent to the console's API.
// An admin channel that names a console (the policy key, a Linux
// package's environment) needs none: the device's admin chose it.
//
// A self-service source never names the API itself: it reaches one only
// through an attested console. One that does is refused here, rather than
// relying on every reader to leave ServerURL empty for it (#623 review).
func Resolve(ctx context.Context, src Source) (Source, error) {
	if src.fromInstaller() && src.ServerURL != "" {
		return Source{}, fmt.Errorf("the code from %s: %w: it names an API address, which only an administrator's token may", src.Origin, ErrNotAttested)
	}
	if src.ServerURL != "" || src.ConsoleURL == "" {
		return src, nil
	}
	d, err := Discover(ctx, src.ConsoleURL)
	if err != nil {
		return Source{}, fmt.Errorf("the token from %s: %w", src.Origin, err)
	}
	if src.fromInstaller() {
		org, err := verifyAttestation(trustedRoots, d.Attestation, d.Intermediate, src.ConsoleURL, timeNow())
		if err != nil {
			return Source{}, fmt.Errorf("the code from %s: %w", src.Origin, err)
		}
		src.ConsoleOrg = org
	}
	src.ServerURL, src.AnonKey = d.ServerURL, d.AnonKey
	return src, nil
}
