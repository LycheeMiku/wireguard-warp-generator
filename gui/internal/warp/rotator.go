package warp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"
)

// MaxUsesPerFingerprint is the number of consecutive generations allowed
// before automatically rotating the device fingerprint and network connection.
const MaxUsesPerFingerprint = 3

// DefaultAPIVersion is the Cloudflare WARP client API version path.
const DefaultAPIVersion = "v0a4471"

// FingerprintProfile describes the randomized TLS and device identity for a session window.
type FingerprintProfile struct {
	ID             int
	TLSProfileName string
	TLSHelloID     utls.ClientHelloID
	Model          string
	OSVersion      string
	Locale         string
	UserAgent      string
	ClientVersion  string
	APIVersion     string
	ProxyRaw       string
	PreferIPv6     bool
}

type tlsCandidate struct {
	name string
	id   utls.ClientHelloID
}

type uaCandidate struct {
	userAgent     string
	clientVersion string
}

// Concrete browser/mobile profiles are rewritten to HTTP/1.1 ALPN only so TLS
// fingerprints never mismatch Go's HTTP/2 SETTINGS frame.
var tlsPool = []tlsCandidate{
	{name: "Android-OkHttp", id: utls.HelloAndroid_11_OkHttp},
	{name: "iOS-Auto", id: utls.HelloIOS_Auto},
	{name: "Chrome-Auto", id: utls.HelloChrome_Auto},
	{name: "Firefox-Auto", id: utls.HelloFirefox_Auto},
	{name: "Safari-Auto", id: utls.HelloSafari_Auto},
	{name: "Edge-Auto", id: utls.HelloEdge_Auto},
	{name: "Randomized-NoALPN", id: utls.HelloRandomizedNoALPN},
}

var modelPool = []string{
	"Pixel 9",
	"Pixel 8 Pro",
	"SM-S928B",
	"SM-S918B",
	"SM-A556B",
	"OnePlus 12",
	"Xiaomi 14",
	"PC",
	"ThinkPad X1",
	"Moto G84",
}

var osVersionPool = []string{"15", "14", "13", "12", ""}

var localePool = []string{"en-US", "en_US", "en-GB", "zh-CN", "ja-JP", "de-DE", "fr-FR", "ko-KR"}

var uaPool = []uaCandidate{
	{userAgent: "WARP for Android", clientVersion: "a-6.35-4471"},
	{userAgent: "WARP for Android", clientVersion: "a-6.34-4390"},
	{userAgent: "okhttp/3.12.1", clientVersion: "a-6.35-4471"},
	{userAgent: "okhttp/4.12.0", clientVersion: "a-6.35-4471"},
}

type closerRoundTripper interface {
	http.RoundTripper
	CloseIdleConnections()
}

// bufferedConn ensures any bytes prefetched while parsing an HTTP CONNECT response
// are preserved for the subsequent TLS handshake.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// ParseProxyURL normalizes and validates an optional proxy address string.
// Bare host:port inputs default to http://. Supported schemes: http, https, socks5, socks5h.
func ParseProxyURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("proxy URL missing host")
	}
	return u, nil
}

func resolveProxyForTarget(proxyRaw string) (*url.URL, error) {
	if strings.TrimSpace(proxyRaw) != "" {
		return ParseProxyURL(proxyRaw)
	}
	// Fallback to standard environment variables (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY).
	target, err := url.Parse(DefaultBaseURL)
	if err != nil {
		return nil, nil
	}
	req := &http.Request{URL: target}
	return http.ProxyFromEnvironment(req)
}

func dialViaProxy(ctx context.Context, proxyURL *url.URL, dialer *net.Dialer, targetAddr string) (net.Conn, error) {
	scheme := strings.ToLower(proxyURL.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		pd, err := proxy.FromURL(proxyURL, dialer)
		if err != nil {
			return nil, fmt.Errorf("socks5 proxy error: %w", err)
		}
		if cd, ok := pd.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", targetAddr)
		}
		type dialResult struct {
			conn net.Conn
			err  error
		}
		ch := make(chan dialResult, 1)
		go func() {
			c, e := pd.Dial("tcp", targetAddr)
			ch <- dialResult{conn: c, err: e}
		}()
		select {
		case <-ctx.Done():
			go func() {
				res := <-ch
				if res.conn != nil {
					_ = res.conn.Close()
				}
			}()
			return nil, ctx.Err()
		case res := <-ch:
			return res.conn, res.err
		}

	case "http", "https":
		pAddr := proxyURL.Host
		if _, _, err := net.SplitHostPort(pAddr); err != nil {
			defaultPort := "80"
			if scheme == "https" {
				defaultPort = "443"
			}
			pAddr = net.JoinHostPort(pAddr, defaultPort)
		}
		rawConn, err := dialer.DialContext(ctx, "tcp", pAddr)
		if err != nil {
			return nil, fmt.Errorf("proxy connect failed: %w", err)
		}
		conn := rawConn
		if scheme == "https" {
			pHost, _, _ := net.SplitHostPort(pAddr)
			tConn := tls.Client(rawConn, &tls.Config{
				ServerName:         pHost,
				ClientSessionCache: nil,
				MinVersion:         tls.VersionTLS12,
			})
			if err := tConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("proxy TLS handshake failed: %w", err)
			}
			conn = tConn
		}

		// Bound the CONNECT handshake to context deadline if present.
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		} else {
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		}
		defer func() { _ = conn.SetDeadline(time.Time{}) }()

		var reqBuf strings.Builder
		fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
		if proxyURL.User != nil {
			user := proxyURL.User.Username()
			pass, _ := proxyURL.User.Password()
			auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
			fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", auth)
		}
		reqBuf.WriteString("\r\n")

		if _, err := conn.Write([]byte(reqBuf.String())); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT write failed: %w", err)
		}
		br := bufio.NewReader(conn)
		connectReq := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: targetAddr}}
		resp, err := http.ReadResponse(br, connectReq)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT read failed: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT rejected: HTTP %d", resp.StatusCode)
		}
		return &bufferedConn{Conn: conn, r: br}, nil

	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
	}
}

// buildHTTP1Spec converts a concrete uTLS ClientHelloID to a ClientHelloSpec
// advertising only "http/1.1" ALPN so TLS and HTTP/1.1 match cleanly.
func buildHTTP1Spec(id utls.ClientHelloID) (*utls.ClientHelloSpec, error) {
	if id == utls.HelloRandomizedNoALPN || id == utls.HelloRandomized || id == utls.HelloRandomizedALPN {
		return nil, errors.New("randomized profile does not use UTLSIdToSpec")
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return nil, err
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	return &spec, nil
}

type utlsTransport struct {
	profile FingerprintProfile
	dialer  *net.Dialer
	rotator *SessionRotator
	h1Trans *http.Transport
}

func newUTLSTransport(profile FingerprintProfile, rotator *SessionRotator) closerRoundTripper {
	d := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	t := &utlsTransport{
		profile: profile,
		dialer:  d,
		rotator: rotator,
	}
	t.h1Trans = &http.Transport{
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialTLSContext:        t.dialTLS,
	}
	return t
}

func (t *utlsTransport) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyURL, err := resolveProxyForTarget(t.profile.ProxyRaw)
	if err != nil {
		return nil, err
	}
	if proxyURL != nil {
		return dialViaProxy(ctx, proxyURL, t.dialer, addr)
	}

	// Direct connection: optionally prefer IPv6 on dual-stack hosts with fast fallback.
	if t.profile.PreferIPv6 && t.rotator != nil && t.rotator.canTryIPv6() {
		v6Ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := t.dialer.DialContext(v6Ctx, "tcp6", addr)
		cancel()
		if err == nil {
			t.rotator.setIPv6Available(true)
			return conn, nil
		}
		t.rotator.setIPv6Available(false)
	}
	if network == "tcp" {
		network = "tcp4"
	}
	return t.dialer.DialContext(ctx, network, addr)
}

func (t *utlsTransport) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}

	rawConn, err := t.dialRaw(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	uCfg := &utls.Config{
		ServerName:         host,
		ClientSessionCache: nil,
		MinVersion:         tls.VersionTLS12,
	}

	var uconn *utls.UConn
	if t.profile.TLSHelloID == utls.HelloRandomizedNoALPN {
		uconn = utls.UClient(rawConn, uCfg, utls.HelloRandomizedNoALPN)
	} else if spec, specErr := buildHTTP1Spec(t.profile.TLSHelloID); specErr == nil {
		uconn = utls.UClient(rawConn, uCfg, utls.HelloCustom)
		if applyErr := uconn.ApplyPreset(spec); applyErr != nil {
			uconn = utls.UClient(rawConn, uCfg, utls.HelloRandomizedNoALPN)
		}
	} else {
		uconn = utls.UClient(rawConn, uCfg, utls.HelloRandomizedNoALPN)
	}

	if err := uconn.HandshakeContext(ctx); err == nil {
		return uconn, nil
	}
	_ = rawConn.Close()

	// Fallback: fresh connection + stdlib TLS forced to http/1.1 without session cache.
	rawConn2, err := t.dialRaw(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	stdConn := tls.Client(rawConn2, &tls.Config{
		ServerName:         host,
		ClientSessionCache: nil,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	})
	if err := stdConn.HandshakeContext(ctx); err != nil {
		_ = rawConn2.Close()
		return nil, err
	}
	return stdConn, nil
}

func (t *utlsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.h1Trans.RoundTrip(req)
}

func (t *utlsTransport) CloseIdleConnections() {
	if t.h1Trans != nil {
		t.h1Trans.CloseIdleConnections()
	}
}

// SessionRotator rotates both the HTTP/TLS connection and device fingerprint
// automatically after every MaxUsesPerFingerprint (3) consecutive generations.
type SessionRotator struct {
	mu               sync.Mutex
	rotationID       int
	usedCount        int
	activeProxy      string
	client           *http.Client
	transport        closerRoundTripper
	profile          FingerprintProfile
	rng              *mathrand.Rand
	ipv6Checked      bool
	ipv6Available    bool
	preferIPv6       bool
	transportFactory func(FingerprintProfile) closerRoundTripper
}

// NewSessionRotator creates a new SessionRotator seeded from crypto/rand.
func NewSessionRotator() *SessionRotator {
	var seed int64
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		seed = int64(binary.LittleEndian.Uint64(buf[:]))
	} else {
		seed = time.Now().UnixNano()
	}
	r := &SessionRotator{
		rng: mathrand.New(mathrand.NewSource(seed)),
	}
	r.transportFactory = func(p FingerprintProfile) closerRoundTripper {
		return newUTLSTransport(p, r)
	}
	return r
}

func (r *SessionRotator) canTryIPv6() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ipv6Checked {
		return true
	}
	return r.ipv6Available
}

func (r *SessionRotator) setIPv6Available(ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ipv6Checked = true
	r.ipv6Available = ok
	if !ok {
		r.preferIPv6 = false
	}
}

// HasDualStack reports whether IPv6 connectivity is confirmed available for alternating IP families.
func (r *SessionRotator) HasDualStack() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ipv6Checked {
		return r.ipv6Available
	}
	// Quick probe (cached so we never pay this cost twice).
	r.mu.Unlock()
	conn, err := net.DialTimeout("tcp6", "api.cloudflareclient.com:443", 1500*time.Millisecond)
	ok := err == nil
	if conn != nil {
		_ = conn.Close()
	}
	r.mu.Lock()
	r.ipv6Checked = true
	r.ipv6Available = ok
	if !ok {
		r.preferIPv6 = false
	}
	return ok
}

func (r *SessionRotator) newProfileLocked(id int, prevTLS, proxyRaw string) FingerprintProfile {
	cand := tlsPool[r.rng.Intn(len(tlsPool))]
	if len(tlsPool) > 1 {
		for cand.name == prevTLS {
			cand = tlsPool[r.rng.Intn(len(tlsPool))]
		}
	}
	ua := uaPool[r.rng.Intn(len(uaPool))]
	return FingerprintProfile{
		ID:             id,
		TLSProfileName: cand.name,
		TLSHelloID:     cand.id,
		Model:          modelPool[r.rng.Intn(len(modelPool))],
		OSVersion:      osVersionPool[r.rng.Intn(len(osVersionPool))],
		Locale:         localePool[r.rng.Intn(len(localePool))],
		UserAgent:      ua.userAgent,
		ClientVersion:  ua.clientVersion,
		APIVersion:     DefaultAPIVersion,
		ProxyRaw:       proxyRaw,
		PreferIPv6:     r.preferIPv6,
	}
}

func (r *SessionRotator) rotateLocked(proxyRaw string, flipIP bool) {
	if r.transport != nil {
		r.transport.CloseIdleConnections()
	}
	if flipIP && proxyRaw == "" && (!r.ipv6Checked || r.ipv6Available) {
		r.preferIPv6 = !r.preferIPv6
	}
	prevTLS := r.profile.TLSProfileName
	r.rotationID++
	r.activeProxy = proxyRaw
	r.profile = r.newProfileLocked(r.rotationID, prevTLS, proxyRaw)
	r.transport = r.transportFactory(r.profile)
	r.client = &http.Client{
		Timeout:   30 * time.Second,
		Transport: r.transport,
		Jar:       nil, // Never carry __cf_bm cookies across registrations.
	}
	r.usedCount = 0
}

// Acquire returns the active client and fingerprint using no custom proxy override.
func (r *SessionRotator) Acquire() (client *http.Client, profile FingerprintProfile, rotationID, useCount int) {
	return r.AcquireFor("")
}

// AcquireFor returns the active client and fingerprint for the given optional proxy.
// Automatically rotates after 3 consecutive uses or whenever proxyRaw changes.
func (r *SessionRotator) AcquireFor(proxyRaw string) (client *http.Client, profile FingerprintProfile, rotationID, useCount int) {
	normProxy := strings.TrimSpace(proxyRaw)
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.client == nil || r.usedCount >= MaxUsesPerFingerprint || r.activeProxy != normProxy {
		r.rotateLocked(normProxy, false)
	}
	r.usedCount++
	return r.client, r.profile, r.rotationID, r.usedCount
}

// ForceRotate immediately tears down the current connection, builds a fresh randomized fingerprint,
// and marks it as use #1 for the retry attempt.
func (r *SessionRotator) ForceRotate() (client *http.Client, profile FingerprintProfile, rotationID, useCount int) {
	return r.ForceRotateFor("", false)
}

// ForceRotateFor immediately rotates connection & fingerprint, optionally flipping IPv4/IPv6.
func (r *SessionRotator) ForceRotateFor(proxyRaw string, flipIP bool) (client *http.Client, profile FingerprintProfile, rotationID, useCount int) {
	normProxy := strings.TrimSpace(proxyRaw)
	r.mu.Lock()
	defer r.mu.Unlock()

	r.rotateLocked(normProxy, flipIP)
	r.usedCount = 1
	return r.client, r.profile, r.rotationID, r.usedCount
}

// Stats returns the current rotation ID and consecutive use count (0..3).
func (r *SessionRotator) Stats() (rotationID, useCount int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotationID, r.usedCount
}

// String formats a short summary of the fingerprint profile for diagnostics.
func (p FingerprintProfile) String() string {
	return fmt.Sprintf("FP#%d[%s/%s]", p.ID, p.TLSProfileName, p.Model)
}
