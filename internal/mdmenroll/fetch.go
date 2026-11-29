package mdmenroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"sentinelgo/internal/httpx"
	"sentinelgo/internal/supabase"
)

// rpcEnrollmentProfile returns this agent's single-use enrollment profile
// (contract v1, Compliance-OS#538), as {"profile_base64": "..."}.
const rpcEnrollmentProfile = "agent_get_mdm_enrollment_profile"

// maxProfileBytes bounds a profile; a signed enrollment profile is a few KB.
const maxProfileBytes = 1 << 20

// Retrier runs fn, recovering the session once on a 401
// (auth.Service.DoWithAuthRetry bound to the config).
type Retrier func(ctx context.Context, fn func() error) error

// signedProfileTimeout bounds the download of the signed profile from the
// MDM host; past it the unsigned copy is used.
const signedProfileTimeout = 30 * time.Second

// ProfileFetcher returns a Deps.FetchProfile that calls the backend through
// client. The server takes the device from the token's agent.
//
// A server with Compliance-OS#1164 also returns profile_url and a one-time
// profile_token: the same profile signed (CMS) on the MDM host, so macOS
// names who it is from (#569). The agent prefers it and falls back to the
// unsigned profile_base64. Trading the token gives the enrollment a new SCEP
// challenge, so that unsigned copy only works while the token is unused:
// when the trade may have happened (no answer, a server error, an answer
// that isn't a signed profile) the agent asks the RPC once more for a fresh
// enrollment and uses its unsigned copy.
func ProfileFetcher(client func() *supabase.Client, retry Retrier) func(ctx context.Context) ([]byte, error) {
	return profileFetcher(client, retry, httpx.NewClient(signedProfileTimeout))
}

// enrollmentProfile is the RPC's answer.
type enrollmentProfile struct {
	ProfileBase64 string `json:"profile_base64"`
	ProfileURL    string `json:"profile_url"`
	ProfileToken  string `json:"profile_token"`
}

func profileFetcher(client func() *supabase.Client, retry Retrier, web *http.Client) func(ctx context.Context) ([]byte, error) {
	fetch := func(ctx context.Context) (enrollmentProfile, error) {
		var resp enrollmentProfile
		call := func() error {
			return client().RPC(ctx, rpcEnrollmentProfile, map[string]any{}, &resp)
		}
		var err error
		if retry != nil {
			err = retry(ctx, call)
		} else {
			err = call()
		}
		if supabase.IsNotFound(err) {
			return resp, errors.New("the server doesn't offer MDM enrollment yet")
		}
		return resp, err
	}
	return func(ctx context.Context) ([]byte, error) {
		resp, err := fetch(ctx)
		if err != nil {
			return nil, err
		}
		unsigned, uerr := decodeProfile(resp.ProfileBase64)
		if resp.ProfileURL == "" || resp.ProfileToken == "" {
			return unsigned, uerr
		}
		// the token goes only to the MDM host the profile itself names
		mdmHost := ""
		if uerr == nil {
			mdmHost = profileServerHost(unsigned)
		}
		signed, spent, serr := fetchSignedProfile(ctx, web, resp.ProfileURL, resp.ProfileToken, mdmHost)
		if serr == nil {
			return signed, nil
		}
		// never the token: it is a one-time credential
		if !spent {
			log.Printf("mdm-enroll: using the unsigned enrollment profile: %v", serr)
			return unsigned, uerr
		}
		// the token may have been traded, which voids this unsigned copy
		log.Printf("mdm-enroll: using a new unsigned enrollment profile: %v", serr)
		again, err := fetch(ctx)
		if err != nil {
			return nil, fmt.Errorf("the signed profile failed (%v) and a new enrollment profile couldn't be fetched: %w", serr, err)
		}
		return decodeProfile(again.ProfileBase64)
	}
}

// serverURLRe finds the MDM payload's ServerURL in an unsigned profile.
var serverURLRe = regexp.MustCompile(`<key>ServerURL</key>\s*<string>([^<]+)</string>`)

// profileServerHost is the host of the profile's MDM ServerURL, or "".
func profileServerHost(profile []byte) string {
	m := serverURLRe.FindSubmatch(profile)
	if m == nil {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(string(m[1])))
	if err != nil || u.Scheme != "https" {
		return ""
	}
	return u.Hostname()
}

// fetchSignedProfile trades the one-time token for the signed profile:
// POST {"token": …} to the https URL the server gave (on the MDM host the
// unsigned profile's ServerURL names, so the token can't be sent elsewhere;
// redirects aren't followed, as a 307/308 would resend the token), answer
// 200 with the CMS-signed .mobileconfig. Anything else is an error. The
// token is used once, so this isn't retried.
//
// spent reports whether the server may have traded the token. The route
// answers 4xx and 503 before trading it (Compliance-OS#1164), and a
// redirect never reached it; no answer, any other 5xx or a 200 that isn't
// a signed profile may come after the trade.
func fetchSignedProfile(ctx context.Context, web *http.Client, rawURL, token, mdmHost string) (_ []byte, spent bool, _ error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, false, errors.New("the signed profile's URL isn't https")
	}
	if mdmHost == "" || !strings.EqualFold(u.Hostname(), mdmHost) {
		return nil, false, errors.New("the signed profile's URL isn't on the profile's MDM host")
	}
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/x-apple-aspen-config")
	noRedirect := *web // a copy: the shared client is left as it is
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := noRedirect.Do(req)
	if err != nil {
		// a url.Error carries the URL, not the token (it is in the body)
		return nil, true, fmt.Errorf("downloading the signed profile: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		spent := res.StatusCode >= 500 && res.StatusCode != http.StatusServiceUnavailable
		return nil, spent, fmt.Errorf("the MDM host answered %d for the signed profile", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxProfileBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("reading the signed profile: %w", err)
	}
	if len(data) > maxProfileBytes {
		return nil, true, fmt.Errorf("the signed profile is over %d bytes", maxProfileBytes)
	}
	if len(data) == 0 || data[0] != 0x30 {
		return nil, true, errors.New("the MDM host's answer isn't a signed profile")
	}
	return data, false, nil
}

// decodeProfile checks that what the server sent is a configuration profile:
// a signed one (CMS, DER: starts with a SEQUENCE) or an unsigned XML plist.
func decodeProfile(b64 string) ([]byte, error) {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return nil, errors.New("the server sent no enrollment profile")
	}
	if base64.StdEncoding.DecodedLen(len(b64)) > maxProfileBytes {
		return nil, fmt.Errorf("the enrollment profile is over %d bytes", maxProfileBytes)
	}
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("the enrollment profile isn't valid base64: %w", err)
	}
	head := bytes.TrimSpace(data[:min(len(data), 64)])
	signed := len(data) > 0 && data[0] == 0x30
	plist := bytes.HasPrefix(head, []byte("<?xml")) || bytes.HasPrefix(head, []byte("<plist"))
	if !signed && !plist {
		return nil, errors.New("the server sent something that isn't a configuration profile")
	}
	return data, nil
}

// rpcWindowsEnrollment returns what RegisterDeviceWithManagement needs for
// this agent's device (contract v1, Compliance-OS#551).
const rpcWindowsEnrollment = "agent_get_windows_enrollment"

// WindowsEnrollment is the backend's answer: a single-use token, bound to
// this agent, that the enrollment server accepts as the security token.
type WindowsEnrollment struct {
	DiscoveryURL string `json:"discovery_url"`
	UPN          string `json:"upn"`
	AccessToken  string `json:"access_token"`
}

// WindowsEnrollmentFetcher returns a Deps.FetchWindowsEnrollment. The token
// is never logged.
func WindowsEnrollmentFetcher(client func() *supabase.Client, retry Retrier) func(ctx context.Context) (WindowsEnrollment, error) {
	return func(ctx context.Context) (WindowsEnrollment, error) {
		var resp WindowsEnrollment
		call := func() error {
			return client().RPC(ctx, rpcWindowsEnrollment, map[string]any{}, &resp)
		}
		var err error
		if retry != nil {
			err = retry(ctx, call)
		} else {
			err = call()
		}
		if supabase.IsNotFound(err) {
			return WindowsEnrollment{}, errors.New("the server doesn't offer Windows MDM enrollment yet")
		}
		if err != nil {
			return WindowsEnrollment{}, err
		}
		u, perr := url.Parse(resp.DiscoveryURL)
		if perr != nil || u.Scheme != "https" || u.Host == "" {
			return WindowsEnrollment{}, errors.New("the server's discovery URL isn't https")
		}
		if strings.TrimSpace(resp.UPN) == "" || strings.TrimSpace(resp.AccessToken) == "" {
			return WindowsEnrollment{}, errors.New("the server's answer lacks the UPN or access token")
		}
		return resp, nil
	}
}
