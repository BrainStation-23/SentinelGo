package uploadproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/dlp/events"
	"sentinelgo/internal/dlp/filedlp"
	"sentinelgo/internal/dlp/filescan"
	"sentinelgo/internal/dlp/policy"
)

type recordingSink struct {
	mu  sync.Mutex
	evs []events.Event
}

func (r *recordingSink) Emit(ev events.Event) { r.mu.Lock(); r.evs = append(r.evs, ev); r.mu.Unlock() }

func (r *recordingSink) events() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]events.Event(nil), r.evs...)
}

// inProcess scans in the test process; the service uses the sandboxed pool.
type inProcess struct{ s *filescan.Scanner }

func (p inProcess) Scan(ctx context.Context, f *os.File, size int64, _ time.Duration) filescan.Result {
	return p.s.Scan(ctx, filescan.Source{Size: size}, f)
}

func bundle(auditOnly bool, onUnscannable string) string {
	return bundleMax(auditOnly, onUnscannable, 0)
}

func bundleMax(auditOnly bool, onUnscannable string, maxFileBytes int64) string {
	return fmt.Sprintf(`{"schema_version": 1, "version": "v1", "enabled": true, "evidence_mode": "masked",
	  "modules": {"files": {"enabled": true, "channels": {"file.upload": true}, "audit_only": %v, "on_unscannable": %q, "max_file_bytes": %d,
	    "block_message": "Blocked: {{detector}}"}},
	  "policies": [{"id": "p1", "name": "Secrets", "severity": "high", "channels": ["file.upload"], "action": "block",
	    "detectors": [{"id": "custom.keywords", "rule_id": "kw", "min_count": 1, "keywords": ["TOPSECRET"]}]}]}`, auditOnly, onUnscannable, maxFileBytes)
}

// upstream is the "upload site": it records what reached it.
type upstream struct {
	srv   *httptest.Server
	mu    sync.Mutex
	got   [][]byte
	proto []string
}

func newUpstream(t *testing.T, tlsOn bool) *upstream {
	t.Helper()
	u := &upstream{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.got, u.proto = append(u.got, b), append(u.proto, r.Proto)
		u.mu.Unlock()
		_, _ = io.WriteString(w, "stored")
	})
	if tlsOn {
		u.srv = httptest.NewUnstartedServer(h)
		u.srv.EnableHTTP2 = true
		u.srv.StartTLS()
	} else {
		u.srv = httptest.NewServer(h)
	}
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) received() [][]byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([][]byte(nil), u.got...)
}

type fixture struct {
	ca      *CA
	proxy   *Proxy
	sink    *recordingSink
	client  *http.Client
	proxyAt string
	spill   string
}

// newFixture runs a proxy that intercepts everything on 127.0.0.1 and trusts
// up for upstream; the client trusts both the device CA and up's certificate.
func newFixture(t *testing.T, up *upstream, bundleJSON string, upstreamRoots *x509.CertPool) *fixture {
	t.Helper()
	dir, spill := t.TempDir(), t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.Decode([]byte(bundleJSON))
	if err != nil {
		t.Fatal(err)
	}
	c := policy.Compile(b)
	eng, _ := c.FilesEngine()
	sink := &recordingSink{}
	d := filedlp.NewDecider(inProcess{filescan.New(eng, filescan.LimitsFrom(b.Modules.Files), spill)}, sink)
	d.Apply(c)
	if upstreamRoots == nil && up != nil && up.srv.TLS != nil {
		upstreamRoots = x509.NewCertPool()
		upstreamRoots.AddCert(up.srv.Certificate())
	}
	p := New(Options{
		CA:            ca,
		InScope:       func(host, _ string) bool { return host == "127.0.0.1" },
		Inspector:     NewInspector(d, spill),
		UpstreamRoots: upstreamRoots,
		// The test sites run on 127.0.0.1.
		AllowLocalTargets: true,
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = p.Serve(l) }()

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	if up != nil && up.srv.TLS != nil {
		roots.AddCert(up.srv.Certificate())
	}
	proxyURL := &url.URL{Scheme: "http", Host: l.Addr().String()}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
	}}
	return &fixture{ca: ca, proxy: p, sink: sink, client: client, proxyAt: l.Addr().String(), spill: spill}
}

func multipartBody(t *testing.T, files map[string]string, fields map[string]string) (*bytes.Buffer, string) {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, v := range fields {
		_ = w.WriteField(k, v)
	}
	for name, content := range files {
		fw, err := w.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(fw, content)
	}
	_ = w.Close()
	return &b, w.FormDataContentType()
}

func post(t *testing.T, f *fixture, target string, body io.Reader, contentType string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func noSpillLeft(t *testing.T, dir string) {
	t.Helper()
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("spill files left: %v", left)
	}
}

// A file with sensitive data uploaded over HTTPS is refused; the site never
// sees the request; the event names the host and the file.
func TestProxy_BlocksSensitiveUpload(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	body, ct := multipartBody(t, map[string]string{"q3.txt": "numbers TOPSECRET numbers"}, map[string]string{"note": "hi"})
	resp, text := post(t, f, up.srv.URL+"/upload", body, ct)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(text, "Blocked: custom.keywords") || strings.Contains(text, "TOPSECRET") {
		t.Fatalf("status %d body %q", resp.StatusCode, text)
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("client to proxy spoke %s, want HTTP/2", resp.Proto)
	}
	if got := up.received(); len(got) != 0 {
		t.Errorf("the site received %d requests", len(got))
	}
	evs := f.sink.events()
	if len(evs) != 1 {
		t.Fatalf("events %+v", evs)
	}
	ev := evs[0]
	if ev.Action != events.ActionBlocked || ev.Channel != policy.ChannelFileUpload || ev.Destination.Type != "upload" ||
		ev.Destination.Host != "127.0.0.1" || ev.File.Name == nil || *ev.File.Name != "q3.txt" {
		t.Errorf("event %+v dest %+v file %+v", ev, ev.Destination, ev.File)
	}
	if st := f.proxy.Stats(); st.Intercepted != 1 || st.Blocked != 1 || st.Inspected != 1 {
		t.Errorf("stats %+v", st)
	}
	noSpillLeft(t, f.spill)
}

// Audit-only records but forwards, byte for byte; a clean upload passes
// without an event.
func TestProxy_AuditOnlyAndClean(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(true, "allow"), nil)
	body, ct := multipartBody(t, map[string]string{"a.txt": "TOPSECRET"}, nil)
	want := body.String()
	resp, text := post(t, f, up.srv.URL+"/upload", body, ct)
	if resp.StatusCode != http.StatusOK || text != "stored" {
		t.Fatalf("status %d %q", resp.StatusCode, text)
	}
	if got := up.received(); len(got) != 1 || string(got[0]) != want {
		t.Errorf("the site got a different body")
	}
	if up.proto[0] != "HTTP/2.0" {
		t.Errorf("proxy to site spoke %s, want HTTP/2", up.proto[0])
	}
	evs := f.sink.events()
	if len(evs) != 1 || evs[0].Action != events.ActionMonitored {
		t.Errorf("events %+v", evs)
	}
	// Clean: forwarded, no event.
	resp, _ = post(t, f, up.srv.URL+"/upload", strings.NewReader("hello"), "application/octet-stream")
	if resp.StatusCode != http.StatusOK || len(f.sink.events()) != 1 {
		t.Errorf("clean upload: status %d, %d events", resp.StatusCode, len(f.sink.events()))
	}
	noSpillLeft(t, f.spill)
}

// A raw (non-multipart) file body is inspected as a whole; plain HTTP too.
func TestProxy_RawBodyAndPlainHTTP(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	if resp, _ := post(t, f, up.srv.URL+"/blob", strings.NewReader("TOPSECRET"), "application/octet-stream"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("raw body: %d", resp.StatusCode)
	}
	plain := newUpstream(t, false)
	if resp, _ := post(t, f, plain.srv.URL+"/blob", strings.NewReader("TOPSECRET"), "text/csv"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("plain HTTP: %d", resp.StatusCode)
	}
	if len(plain.received()) != 0 {
		t.Error("plain HTTP upload reached the site")
	}
}

// A web app's API calls (a chat message, telemetry) and plain form fields
// aren't files: forwarded without a decision, even when they match.
func TestProxy_APIBodiesNotFiles(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "text/plain;charset=UTF-8",
		"application/x-www-form-urlencoded", "application/vnd.api+json", "application/grpc-web+proto"} {
		if resp, _ := post(t, f, up.srv.URL+"/backend-api/conversation", strings.NewReader(`{"parts":["TOPSECRET"]}`), ct); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", ct, resp.StatusCode)
		}
	}
	body, ct := multipartBody(t, nil, map[string]string{"prompt": "TOPSECRET"})
	if resp, _ := post(t, f, up.srv.URL+"/form", body, ct); resp.StatusCode != http.StatusOK {
		t.Errorf("multipart fields only: %d", resp.StatusCode)
	}
	if evs := f.sink.events(); len(evs) != 0 {
		t.Errorf("events %+v", evs)
	}
	if st := f.proxy.Stats(); st.Inspected != 1 { // only the multipart body
		t.Errorf("stats %+v", st)
	}
	noSpillLeft(t, f.spill)
}

// A file sent with an API-like type (a .json file stored in Azure Blob, or a
// named attachment) is still a file, and its name reaches the event.
func TestProxy_UploadSignals(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	for i, h := range []http.Header{
		{"Content-Type": {"application/json"}, "X-Ms-Blob-Type": {"BlockBlob"}},
		{"Content-Type": {"text/plain"}, "Content-Disposition": {`attachment; filename="q3.txt"`}},
		{"Content-Type": {"application/x-www-form-urlencoded"}, "X-Goog-Upload-Command": {"upload, finalize"}},
	} {
		req, err := http.NewRequest(http.MethodPut, up.srv.URL+"/files/x", strings.NewReader(`{"TOPSECRET": 1}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header = h
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("case %d: %d", i, resp.StatusCode)
		}
	}
	evs := f.sink.events()
	if len(evs) != 3 || evs[1].File.Name == nil || *evs[1].File.Name != "q3.txt" {
		t.Errorf("events %+v", evs)
	}
	noSpillLeft(t, f.spill)
}

func TestCarriesFile(t *testing.T) {
	for _, c := range []struct {
		target, ct string
		h          map[string]string
		want       bool
	}{
		{"https://chatgpt.com/backend-api/conversation", "application/json", nil, false},
		{"https://chatgpt.com/ces/v1/t", "text/plain;charset=UTF-8", nil, false},
		{"https://x.test/upload", "application/octet-stream", nil, true},
		{"https://x.test/upload", "application/pdf", nil, true},
		{"https://x.test/upload", "image/png", nil, true},
		{"https://x.test/upload", "", nil, true},
		{"https://x.test/upload", "not a type;;", nil, true},
		{"https://bucket.s3.amazonaws.com/k?X-Amz-Signature=abc", "application/json", nil, true},
		{"https://x.test/files", "application/json", map[string]string{"Tus-Resumable": "1.0.0"}, true},
		{"https://x.test/files", "application/json", map[string]string{"Content-Disposition": "inline"}, false},
	} {
		r := httptest.NewRequest(http.MethodPost, c.target, strings.NewReader("x"))
		if c.ct != "" {
			r.Header.Set("Content-Type", c.ct)
		}
		for k, v := range c.h {
			r.Header.Set(k, v)
		}
		if got := CarriesFile(r); got != c.want {
			t.Errorf("%s %q %v: %v, want %v", c.target, c.ct, c.h, got, c.want)
		}
	}
}

// A body over max_file_bytes is decided as too large (allowed by default)
// and forwarded in full, the rest streaming past the inspected part.
func TestProxy_OversizedBody(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundleMax(false, "allow", 100), nil)
	payload := "TOPSECRET" + strings.Repeat("x", 5000)
	resp, _ := post(t, f, up.srv.URL+"/big", strings.NewReader(payload), "application/octet-stream")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := up.received(); len(got) != 1 || string(got[0]) != payload {
		t.Errorf("the site got %d bytes, want %d", len(got[0]), len(payload))
	}
	// With on_unscannable block it's refused instead.
	f = newFixture(t, up, bundleMax(false, "block", 100), nil)
	if resp, _ := post(t, f, up.srv.URL+"/big", strings.NewReader(payload), "application/octet-stream"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("on_unscannable block: %d", resp.StatusCode)
	}
}

// Hosts out of scope are tunnelled: the client talks TLS with the real site.
func TestProxy_TunnelsOutOfScope(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	f.proxy.opts.InScope = func(string, string) bool { return false }
	body, ct := multipartBody(t, map[string]string{"a.txt": "TOPSECRET"}, nil)
	req, _ := http.NewRequest(http.MethodPost, up.srv.URL+"/upload", body)
	req.Header.Set("Content-Type", ct)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !resp.TLS.PeerCertificates[0].Equal(up.srv.Certificate()) {
		t.Errorf("status %d, peer %s", resp.StatusCode, resp.TLS.PeerCertificates[0].Subject)
	}
	if len(f.sink.events()) != 0 || f.proxy.Stats().Tunnelled != 1 {
		t.Errorf("events %d stats %+v", len(f.sink.events()), f.proxy.Stats())
	}
}

// A site whose certificate isn't trusted gets nothing: the proxy never
// weakens TLS on the client's behalf.
func TestProxy_UntrustedUpstream(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), x509.NewCertPool()) // trusts nothing
	resp, _ := post(t, f, up.srv.URL+"/upload", strings.NewReader("hello"), "text/plain")
	if resp.StatusCode != http.StatusBadGateway || len(up.received()) != 0 {
		t.Errorf("status %d, site got %d", resp.StatusCode, len(up.received()))
	}
}

// A request on an intercepted connection can't be steered to another host.
func TestProxy_HostMismatch(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	target := strings.TrimPrefix(up.srv.URL, "https://")
	conn, err := net.Dial("tcp", f.proxyAt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatalf("CONNECT: %q", line)
	}
	_, _ = br.ReadString('\n')
	roots := x509.NewCertPool()
	roots.AddCert(f.ca.Certificate())
	tc := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"http/1.1"}})
	_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestHostScope(t *testing.T) {
	s := HostScope([]string{"drive.example.com", "*.uploads.example", " ", "API.Example.org"})
	for _, tc := range []struct {
		host, port string
		want       bool
	}{
		{"drive.example.com", "443", true},
		{"drive.example.com.", "443", true},
		{"api.example.org", "443", true},
		{"a.uploads.example", "443", true},
		{"uploads.example", "443", false},
		{"drive.example.com", "8443", false},
		{"drive.example.com", "80", true},
		{"example.com", "443", false},
	} {
		if got := s(tc.host, tc.port); got != tc.want {
			t.Errorf("%s:%s = %v", tc.host, tc.port, got)
		}
	}
}

func TestCA(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, CAKeyFile))
	if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows: an ACL (winsec)
		t.Errorf("key mode %v %v", fi.Mode(), err)
	}
	if c := ca.Certificate(); !c.IsCA || !c.MaxPathLenZero || c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Errorf("CA cert %+v", c)
	}
	// Reloaded, not regenerated.
	again, err := LoadOrCreateCA(dir)
	if err != nil || again.Certificate().SerialNumber.Cmp(ca.Certificate().SerialNumber) != 0 {
		t.Errorf("reload: %v", err)
	}
	// Renewed when about to expire.
	later := func() time.Time { return time.Now().Add(caLifetime - caRenewAhead/2) }
	renewed, err := loadOrCreateCA(dir, later)
	if err != nil || renewed.Certificate().SerialNumber.Cmp(ca.Certificate().SerialNumber) == 0 {
		t.Errorf("not renewed: %v", err)
	}
	// Leaves verify for their host, are cached, and IPs get an IP SAN.
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	for _, host := range []string{"drive.example.com", "10.1.2.3"} {
		leaf, err := ca.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
			t.Errorf("%s: %v", host, err)
		}
		if leaf.Leaf.NotAfter.Sub(leaf.Leaf.NotBefore) > leafLifetime+2*time.Hour {
			t.Errorf("%s: lives %v", host, leaf.Leaf.NotAfter.Sub(leaf.Leaf.NotBefore))
		}
		if again, _ := ca.Leaf(host); again != leaf {
			t.Errorf("%s: not cached", host)
		}
	}
	// With a CRL URL, new leaves carry it, and changing it drops the cache.
	before, _ := ca.Leaf("drive.example.com")
	if len(before.Leaf.CRLDistributionPoints) != 0 {
		t.Errorf("CDP before a URL was set: %v", before.Leaf.CRLDistributionPoints)
	}
	ca.SetCRLURL(CRLURL("127.0.0.1:3129"))
	withCDP, _ := ca.Leaf("drive.example.com")
	if withCDP == before || len(withCDP.Leaf.CRLDistributionPoints) != 1 || withCDP.Leaf.CRLDistributionPoints[0] != "http://127.0.0.1:3129/ca.crl" {
		t.Errorf("CDP %v (reused stale leaf: %v)", withCDP.Leaf.CRLDistributionPoints, withCDP == before)
	}
	ca.SetCRLURL(CRLURL("127.0.0.1:4000"))
	if moved, _ := ca.Leaf("drive.example.com"); moved.Leaf.CRLDistributionPoints[0] != "http://127.0.0.1:4000/ca.crl" {
		t.Errorf("CDP after the address changed: %v", moved.Leaf.CRLDistributionPoints)
	}
	checkCRL(t, ca)
	// The CRL is reused, then reissued with a higher number before nextUpdate.
	first, _ := ca.CRL()
	if again, _ := ca.CRL(); string(again) != string(first) {
		t.Error("CRL not reused")
	}
	ca.now = func() time.Time { return time.Now().Add(crlLifetime - crlRenewAhead/2) }
	reissued := checkCRL(t, ca)
	if old, _ := x509.ParseRevocationList(first); reissued.Number.Cmp(old.Number) <= 0 {
		t.Errorf("CRL number %v not above %v", reissued.Number, old.Number)
	}
	ca.now = time.Now

	// A CA that can't be used (a corrupt file, or a sealed key the OS can
	// no longer open) is replaced by a new one, which the service then
	// trusts as at renewal; it doesn't turn inspection off for good
	// (#623 review).
	if err := os.WriteFile(filepath.Join(dir, CACertFile), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("a corrupt CA wasn't replaced: %v", err)
	}
	if fresh.cert.Equal(ca.cert) {
		t.Error("the corrupt CA's replacement is the old certificate")
	}
	if again, err := LoadOrCreateCA(dir); err != nil || !again.cert.Equal(fresh.cert) {
		t.Errorf("the replacement wasn't saved: %v", err)
	}
}

// checkCRL fetches ca's CRL and checks it: signed by the CA, empty, and
// valid well past a leaf's lifetime.
func checkCRL(t *testing.T, ca *CA) *x509.RevocationList {
	t.Helper()
	der, err := ca.CRL()
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(ca.Certificate()); err != nil {
		t.Errorf("CRL signature: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 {
		t.Errorf("CRL revokes %d certificates", len(crl.RevokedCertificateEntries))
	}
	if crl.NextUpdate.Sub(ca.now()) <= leafLifetime {
		t.Errorf("CRL nextUpdate %v too soon", crl.NextUpdate)
	}
	return crl
}

// Upstream TLS verification is never skipped anywhere in this package.
func TestNoInsecureSkipVerify(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name) // #nosec G304 -- this package's own sources
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("InsecureSkipVerify")) {
			t.Errorf("%s mentions InsecureSkipVerify", name)
		}
	}
}

// By default the proxy refuses to connect a client to loopback, link-local
// (cloud metadata) or unspecified addresses, by name or by number, both for
// tunnels and for inspected requests.
func TestProxy_RefusesLocalTargets(t *testing.T) {
	up := newUpstream(t, true)
	f := newFixture(t, up, bundle(false, "allow"), nil)
	f.proxy = New(Options{CA: f.ca, InScope: f.proxy.opts.InScope, Inspector: f.proxy.opts.Inspector, UpstreamRoots: f.proxy.opts.UpstreamRoots})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = f.proxy.Serve(l) }()
	f.client.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: l.Addr().String()})

	// Inspected (in scope): the request is refused, nothing reaches the site.
	if resp, _ := post(t, f, up.srv.URL+"/upload", strings.NewReader("hello"), "text/plain"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("in scope: %d", resp.StatusCode)
	}
	// Tunnelled (out of scope), by name: CONNECT itself is refused.
	f.proxy.opts.InScope = func(string, string) bool { return false }
	port := up.srv.Listener.Addr().(*net.TCPAddr).Port
	if _, err := f.client.Get(fmt.Sprintf("https://localhost:%d/", port)); err == nil {
		t.Error("tunnel to localhost allowed")
	}
	if len(up.received()) != 0 {
		t.Errorf("the local site was reached %d times", len(up.received()))
	}
	for _, addr := range []string{"127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "0.0.0.0:443", "[fe80::1]:443", "224.0.0.1:80"} {
		if err := guardDial("tcp", addr, nil); err == nil {
			t.Errorf("%s allowed", addr)
		}
	}
	for _, addr := range []string{"10.1.2.3:443", "192.168.1.10:443", "93.184.215.14:443", "[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443"} {
		if err := guardDial("tcp", addr, nil); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
}

// Tunnel targets are vetted before dialling: the port is a number in range
// and the host resolves to an allowed address, which is what gets dialled.
func TestVetTarget(t *testing.T) {
	p := New(Options{})
	ctx := context.Background()
	for _, tc := range []struct {
		host, port, want string
		ok               bool
	}{
		{"93.184.215.14", "443", "93.184.215.14:443", true},
		{"[2606:2800:21f:cb07:6820:80da:af6b:8b2c]", "443", "[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443", true},
		{"10.1.2.3", "8443", "10.1.2.3:8443", true},
		{"127.0.0.1", "443", "", false},
		{"::1", "443", "", false},
		{"169.254.169.254", "80", "", false},
		{"0.0.0.0", "443", "", false},
		{"::ffff:127.0.0.1", "443", "", false}, // IPv4-mapped loopback
		{"localhost", "443", "", false},        // by name
		{"93.184.215.14", "0", "", false},
		{"93.184.215.14", "70000", "", false},
		{"93.184.215.14", "https", "", false},
	} {
		got, err := p.vetTarget(ctx, tc.host, tc.port)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("vetTarget(%s, %s) = %q, %v", tc.host, tc.port, got, err)
		}
	}
	local := New(Options{AllowLocalTargets: true})
	if got, err := local.vetTarget(ctx, "127.0.0.1", "8080"); err != nil || got != "127.0.0.1:8080" {
		t.Errorf("tests may allow local targets: %q %v", got, err)
	}
}
