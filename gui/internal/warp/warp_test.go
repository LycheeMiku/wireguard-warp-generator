package warp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestGenerateWGKeyPair(t *testing.T) {
	priv, pub, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("GenerateWGKeyPair: %v", err)
	}
	pb, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(pb) != 32 {
		t.Fatalf("invalid WG private key: len=%d err=%v", len(pb), err)
	}
	ub, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(ub) != 32 {
		t.Fatalf("invalid WG public key: len=%d err=%v", len(ub), err)
	}
}

func TestGenerateMasqueKeyPair(t *testing.T) {
	privSEC1B64, pubSPKIDER, err := GenerateMasqueKeyPair()
	if err != nil {
		t.Fatalf("GenerateMasqueKeyPair: %v", err)
	}
	privDER, err := base64.StdEncoding.DecodeString(privSEC1B64)
	if err != nil {
		t.Fatalf("decode SEC1 base64: %v", err)
	}
	if _, err := x509.ParseECPrivateKey(privDER); err != nil {
		t.Fatalf("ParseECPrivateKey failed: %v", err)
	}
	if _, err := x509.ParsePKIXPublicKey(pubSPKIDER); err != nil {
		t.Fatalf("ParsePKIXPublicKey failed: %v", err)
	}
}

func TestDecodeReserved(t *testing.T) {
	got, err := DecodeReserved("u5do")
	if err != nil {
		t.Fatalf("DecodeReserved: %v", err)
	}
	if len(got) != 3 || got[0] != 187 || got[1] != 151 || got[2] != 104 {
		t.Fatalf("got %v, want [187 151 104]", got)
	}
}

func TestParseExpiryAndNaming(t *testing.T) {
	if got := ParseExpiryDate("2027-03-26T23:17:27.68243714Z", ""); got != "2027-03-26" {
		t.Fatalf("got %q, want 2027-03-26", got)
	}
	if got := ParseExpiryDate("", "2026-12-26T00:00:00Z"); got != "2027-03-26" {
		t.Fatalf("fallback created+90d got %q, want 2027-03-26", got)
	}
	if got := BuildConfigName(ProtocolWireGuard, "2027-03-26", 1); got != "WARP-WG-2027-03-26-01" {
		t.Fatalf("got %q", got)
	}
	if got := BuildConfigName(ProtocolMasque, "2027-03-26", 12); got != "WARP-MASQUE-2027-03-26-12" {
		t.Fatalf("got %q", got)
	}
}

func TestUTLSSpecHTTP1Only(t *testing.T) {
	for _, cand := range tlsPool {
		if cand.id == utls.HelloRandomizedNoALPN {
			continue
		}
		spec, err := buildHTTP1Spec(cand.id)
		if err != nil {
			t.Fatalf("buildHTTP1Spec(%s) failed: %v", cand.name, err)
		}
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				if len(alpn.AlpnProtocols) != 1 || alpn.AlpnProtocols[0] != "http/1.1" {
					t.Errorf("%s ALPN = %v, want [http/1.1]", cand.name, alpn.AlpnProtocols)
				}
			}
		}
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	if d, ok := ParseRetryAfter("47", now); !ok || d != 47*time.Second {
		t.Fatalf("delta-seconds: got (%v, %v), want (47s, true)", d, ok)
	}
	httpDate := now.Add(30 * time.Second).Format(http.TimeFormat)
	if d, ok := ParseRetryAfter(httpDate, now); !ok || d != 30*time.Second {
		t.Fatalf("HTTP-date: got (%v, %v), want (30s, true)", d, ok)
	}
	if _, ok := ParseRetryAfter("", now); ok {
		t.Fatal("empty header should return ok=false")
	}
	if _, ok := ParseRetryAfter("invalid", now); ok {
		t.Fatal("invalid header should return ok=false")
	}
}

func TestProxyURLParsing(t *testing.T) {
	if u, err := ParseProxyURL(""); err != nil || u != nil {
		t.Fatalf("empty proxy: got (%v, %v)", u, err)
	}
	u, err := ParseProxyURL("127.0.0.1:7890")
	if err != nil || u.Scheme != "http" || u.Host != "127.0.0.1:7890" {
		t.Fatalf("bare host:port proxy: got (%v, %v)", u, err)
	}
	u2, err := ParseProxyURL("socks5://127.0.0.1:1080")
	if err != nil || u2.Scheme != "socks5" || u2.Host != "127.0.0.1:1080" {
		t.Fatalf("socks5 proxy: got (%v, %v)", u2, err)
	}
	if _, err := ParseProxyURL("ftp://127.0.0.1:21"); err == nil {
		t.Fatal("unsupported scheme should error")
	}
}

func TestFormattersAndCustomOptions(t *testing.T) {
	customOpts := Options{
		DNS:        "9.9.9.9, 1.1.1.1",
		MTU:        1380,
		AllowedIPs: "1.1.1.1/32, 1.0.0.1/32",
		Keepalive:  25,
		DeviceType: "Linux",
		Locale:     "zh_CN",
	}
	wgCfg := &GeneratedConfig{
		Seq:              1,
		Protocol:         ProtocolWireGuard,
		Name:             "WARP-WG-2027-03-26-01",
		Expires:          "2027-03-26",
		PrivateKey:       "priv+key/==",
		PeerPublicKey:    "peer+pub/==",
		PeerPublicKeyRaw: "peer+pub/==",
		IPv4:             "172.16.0.2",
		IPv6:             "2606:4700:110::2",
		EndpointHost:     "engage.cloudflareclient.com:2408",
		Reserved:         []byte{187, 151, 104},
		Opts:             customOpts,
	}

	conf := FormatConfig(wgCfg, FormatWGConf)
	for _, want := range []string{
		"# WARP-WG-2027-03-26-01",
		"DNS = 9.9.9.9, 1.1.1.1",
		"MTU = 1380",
		"AllowedIPs = 1.1.1.1/32, 1.0.0.1/32",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("WG conf missing %q:\n%s", want, conf)
		}
	}

	wgURI := FormatConfig(wgCfg, FormatWGShadowrocket)
	for _, want := range []string{
		"wg://engage.cloudflareclient.com:2408?",
		"publicKey=peer%2Bpub/%3D%3D",
		"privateKey=priv%2Bkey/%3D%3D",
		"ip=172.16.0.2,2606:4700:110::2",
		"dns=9.9.9.9,1.1.1.1",
		"mtu=1380",
		"keepalive=25",
		"reserved=187,151,104",
		"udp=1",
		"#WARP-WG-2027-03-26-01",
	} {
		if !strings.Contains(wgURI, want) {
			t.Errorf("WG URI missing %q: %s", want, wgURI)
		}
	}

	mCfg := &GeneratedConfig{
		Seq:              2,
		Protocol:         ProtocolMasque,
		Name:             "WARP-MASQUE-2027-03-26-02",
		Expires:          "2027-03-26",
		DeviceID:         "dev-id",
		AccessToken:      "tok",
		License:          "lic-123",
		PrivateKey:       "SEC1+PRIV==",
		PeerPublicKey:    "-----BEGIN PUBLIC KEY-----\nRAW+PUB==\n-----END PUBLIC KEY-----\n",
		PeerPublicKeyRaw: "RAW+PUB==",
		IPv4:             "172.16.0.2",
		IPv6:             "2606:4700:110::3",
		EndpointV4:       "162.159.198.1",
		EndpointV6:       "2606:4700:103::1",
		EndpointPort:     443,
		Opts:             customOpts,
	}

	mURI := FormatConfig(mCfg, FormatMasqueShadowrocket)
	for _, want := range []string{"masque://162.159.198.1:443?", "dns=9.9.9.9,1.1.1.1", "mtu=1380", "udp=1", "#WARP-MASQUE-2027-03-26-02"} {
		if !strings.Contains(mURI, want) {
			t.Errorf("MASQUE URI missing %q: %s", want, mURI)
		}
	}

	yamlCfg := FormatConfig(mCfg, FormatMasqueMihomo)
	for _, want := range []string{"mtu: 1380", "dns: [9.9.9.9, 1.1.1.1]", "type: masque", "server: 162.159.198.1", "port: 443"} {
		if !strings.Contains(yamlCfg, want) {
			t.Errorf("Mihomo YAML missing %q:\n%s", want, yamlCfg)
		}
	}

	jsonCfg := FormatConfig(mCfg, FormatMasqueUsque)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonCfg), &parsed); err != nil {
		t.Fatalf("usque JSON invalid: %v\n%s", err, jsonCfg)
	}
	if parsed["name"] != mCfg.Name || parsed["expires"] != mCfg.Expires {
		t.Fatalf("unexpected usque JSON: %v", parsed)
	}

	// Verify QRPayload matches the selected format for both WireGuard and MASQUE,
	// and produces distinct payloads when switching formats.
	wgSeen := make(map[string]FormatMode)
	for _, mode := range FormatsFor(ProtocolWireGuard) {
		want := FormatConfig(wgCfg, mode)
		got := QRPayload(wgCfg, mode)
		if got != want {
			t.Errorf("QRPayload(WG, %v) = %q, want %q", mode, got, want)
		}
		if prev, dup := wgSeen[got]; dup {
			t.Errorf("QRPayload(WG, %v) duplicates format %v", mode, prev)
		}
		wgSeen[got] = mode
	}

	mSeen := make(map[string]FormatMode)
	for _, mode := range FormatsFor(ProtocolMasque) {
		want := FormatConfig(mCfg, mode)
		got := QRPayload(mCfg, mode)
		if got != want {
			t.Errorf("QRPayload(MASQUE, %v) = %q, want %q", mode, got, want)
		}
		if prev, dup := mSeen[got]; dup {
			t.Errorf("QRPayload(MASQUE, %v) duplicates format %v", mode, prev)
		}
		mSeen[got] = mode
	}

	if f, ext := ExportFilename(wgCfg, FormatWGConf); f != "WARP-WG-2027-03-26-01.conf" || ext != "conf" {
		t.Errorf("ExportFilename WG conf = (%q, %q)", f, ext)
	}
	if f, ext := ExportFilename(mCfg, FormatMasqueMihomo); f != "WARP-MASQUE-2027-03-26-02.yaml" || ext != "yaml" {
		t.Errorf("ExportFilename Mihomo = (%q, %q)", f, ext)
	}
	if f, ext := ExportFilename(mCfg, FormatMasqueUsque); f != "WARP-MASQUE-2027-03-26-02.json" || ext != "json" {
		t.Errorf("ExportFilename usque = (%q, %q)", f, ext)
	}

	// Mismatched (protocol, format) pairs safely fall back to the protocol's default format.
	if got := FormatConfig(wgCfg, FormatMasqueMihomo); got != conf {
		t.Errorf("WG with MASQUE format did not fall back to WG conf:\n%s", got)
	}
	if got := FormatConfig(mCfg, FormatWGConf); got != mURI {
		t.Errorf("MASQUE with WG format did not fall back to MASQUE URI:\n%s", got)
	}
}

type fakeTransport struct {
	closed atomic.Bool
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return http.DefaultTransport.RoundTrip(req)
}

func (f *fakeTransport) CloseIdleConnections() {
	f.closed.Store(true)
}

func TestSessionRotatorEveryThreeGenerationsAndProxySwitch(t *testing.T) {
	var created []*fakeTransport
	rot := NewSessionRotator()
	rot.transportFactory = func(p FingerprintProfile) closerRoundTripper {
		ft := &fakeTransport{}
		created = append(created, ft)
		return ft
	}

	var clients []*http.Client
	var fps []FingerprintProfile

	for i := 1; i <= 7; i++ {
		c, fp, fpID, use := rot.Acquire()
		clients = append(clients, c)
		fps = append(fps, fp)
		wantID := (i-1)/3 + 1
		wantUse := (i-1)%3 + 1
		if fpID != wantID || use != wantUse {
			t.Fatalf("call %d: got (fpID=%d, use=%d), want (%d, %d)", i, fpID, use, wantID, wantUse)
		}
	}

	if len(created) != 3 {
		t.Fatalf("created %d transports, want 3", len(created))
	}
	if clients[0] != clients[1] || clients[1] != clients[2] {
		t.Fatal("calls 1..3 should share same client/connection")
	}
	if clients[2] == clients[3] || clients[5] == clients[6] {
		t.Fatal("call 4 and call 7 must rotate to a new client/connection")
	}
	if !created[0].closed.Load() || !created[1].closed.Load() || created[2].closed.Load() {
		t.Fatal("old transports must be closed on rotation while current remains open")
	}
	if fps[0].TLSProfileName == fps[3].TLSProfileName || fps[3].TLSProfileName == fps[6].TLSProfileName {
		t.Fatal("consecutive rotated fingerprints must use different TLS profiles")
	}

	// Changing proxy must immediately rotate transport even before 3 uses.
	_, _, fpID, use := rot.AcquireFor("http://127.0.0.1:7890")
	if fpID != 4 || use != 1 {
		t.Fatalf("proxy change expected FP#4 (1/3), got FP#%d (%d/3)", fpID, use)
	}
}

func TestClient429CountdownCustomOptsAndMasqueStep2Preservation(t *testing.T) {
	var postCount, patchCount atomic.Int32
	var gotType, gotLocale string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reg") {
			var body regRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotType = body.Type
			gotLocale = body.Locale
			n := postCount.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`error code: 1015`))
				return
			}
			_, _ = w.Write([]byte(`{
				"id":"dev-1","token":"tok-1","created":"2026-12-26T00:00:00Z",
				"account":{"id":"acc-1","account_type":"free","license":"LIC-1","ttl":"2027-03-26T00:00:00Z"},
				"config":{"client_id":"u5do","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}},
				"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.8:0","v6":"[2606:4700:d0::a29f:c008]:0","host":"engage.cloudflareclient.com:2408"}}]}
			}`))
			return
		}
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/reg/dev-1") {
			pn := patchCount.Add(1)
			if pn == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`error code: 1015`))
				return
			}
			if r.Header.Get("Authorization") != "Bearer tok-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{
				"id":"dev-1","created":"2026-12-26T00:00:00Z",
				"account":{"id":"acc-1","account_type":"free","license":"LIC-1","ttl":"2027-04-01T00:00:00Z"},
				"config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::3"}},
				"peers":[{"public_key":"-----BEGIN PUBLIC KEY-----\nMFkwEw==\n-----END PUBLIC KEY-----\n","endpoint":{"v4":"162.159.198.1:0","v6":"[2606:4700:103::1]:0"}}]}
			}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	rot := NewSessionRotator()
	rot.ipv6Checked = true
	rot.ipv6Available = false
	rot.transportFactory = func(p FingerprintProfile) closerRoundTripper {
		return &fakeTransport{}
	}

	client := &Client{
		BaseURL:    srv.URL,
		Rotator:    rot,
		WaitTick:   5 * time.Millisecond,
		RetryDelay: func(int) time.Duration { return 30 * time.Millisecond },
	}

	var waits int
	opts := Options{
		DNS:        "9.9.9.9",
		MTU:        1360,
		AllowedIPs: "0.0.0.0/0",
		Keepalive:  20,
		DeviceType: "Linux",
		Locale:     "en_US",
	}
	wgCfg, err := client.GenerateWithOptions(context.Background(), ProtocolWireGuard, 1, opts, func(sec int) {
		waits++
	})
	if err != nil {
		t.Fatalf("WG GenerateWithOptions failed: %v", err)
	}
	if waits == 0 {
		t.Fatal("expected onWait countdown callback on HTTP 429")
	}
	if gotType != "Linux" || gotLocale != "en_US" {
		t.Fatalf("custom registration fields not sent: type=%q locale=%q", gotType, gotLocale)
	}
	if wgCfg.FingerprintID != 2 || wgCfg.FingerprintUse != 1 {
		t.Fatalf("expected forced rotation to FP#2 (1/3), got FP#%d (%d/3)", wgCfg.FingerprintID, wgCfg.FingerprintUse)
	}

	// MASQUE: Step 1 succeeds once (postCount: 2 -> 3), Step 2 hits 429 then succeeds (patchCount: 2).
	// Verify postCount only increased by 1 (Step 1 NOT repeated after Step 2 429!).
	beforePosts := postCount.Load()
	mCfg, err := client.GenerateWithOptions(context.Background(), ProtocolMasque, 2, DefaultOptions(), nil)
	if err != nil {
		t.Fatalf("MASQUE GenerateWithOptions failed: %v", err)
	}
	if got := postCount.Load() - beforePosts; got != 1 {
		t.Fatalf("expected exactly 1 POST /reg for MASQUE (Step 1 preserved), got %d", got)
	}
	if patchCount.Load() != 2 {
		t.Fatalf("expected 2 PATCH calls (429 then 200), got %d", patchCount.Load())
	}
	if mCfg.Name != "WARP-MASQUE-2027-04-01-02" {
		t.Fatalf("unexpected MASQUE name: %s", mCfg.Name)
	}

	// Verify cancellation during cooldown exits promptly.
	ctx, cancel := context.WithCancel(context.Background())
	client.RetryDelay = func(int) time.Duration { return 5 * time.Second }
	client.setCooldown("", time.Now().Add(5*time.Second))
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err = client.GenerateWithOptions(ctx, ProtocolWireGuard, 3, DefaultOptions(), nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cancel took too long: %v", time.Since(start))
	}
}

func TestMasqueEndpointPresetsAndSubnets(t *testing.T) {
	// All 8 fixed presets parse to exact IPs.
	wantFixed := []string{
		"162.159.198.1", "162.159.198.2",
		"2606:4700:103::1", "2606:4700:103::2",
		"162.159.199.1", "162.159.199.2",
		"2606:4700:104::1", "2606:4700:104::2",
	}
	if len(MasqueFixedPresets) != len(wantFixed) {
		t.Fatalf("got %d fixed presets, want %d", len(MasqueFixedPresets), len(wantFixed))
	}
	for i, p := range MasqueFixedPresets {
		got, err := ParseMasqueEndpointInput(p.Label, "")
		if err != nil || got != wantFixed[i] {
			t.Fatalf("preset %q -> (%q, %v), want (%q, nil)", p.Label, got, err, wantFixed[i])
		}
	}

	// Auto inputs return empty string.
	for _, auto := range []string{"", "Auto (API Default)", "自动 (162.159.198.2)"} {
		if got, err := ParseMasqueEndpointInput(auto, "5"); err != nil || got != "" {
			t.Fatalf("auto %q -> (%q, %v), want (\"\", nil)", auto, got, err)
		}
	}

	// Valid subnet resolutions.
	validSubnets := []struct {
		raw    string
		suffix string
		want   string
	}{
		{"162.159.198.0/24 (WARP)", "", "162.159.198.2"},
		{"162.159.198.0/24 (WARP)", "1", "162.159.198.1"},
		{"162.159.198.0/24 (WARP)", ".254", "162.159.198.254"},
		{"162.159.199.0/24 (WARP+)", "12", "162.159.199.12"},
		{"2606:4700:103::/64 (WARP)", "", "2606:4700:103::2"},
		{"2606:4700:103::/64 (WARP)", "abcd", "2606:4700:103::abcd"},
		{"2606:4700:103::/64 (WARP)", "1::2", "2606:4700:103:1::2"},
		{"2606:4700:103::/48", "::5", "2606:4700:103::5"},
		{"2606:4700:104::/48 (WARP+)", "2", "2606:4700:104::2"},
		{"2606:4700:104::/48 (WARP+)", "10::3", "2606:4700:104:10::3"},
	}
	for _, tc := range validSubnets {
		got, err := ParseMasqueEndpointInput(tc.raw, tc.suffix)
		if err != nil || got != tc.want {
			t.Errorf("ParseMasqueEndpointInput(%q, %q) = (%q, %v), want (%q, nil)", tc.raw, tc.suffix, got, err, tc.want)
		}
	}

	// Invalid subnet suffixes (including base .0, broadcast .255, and zero IPv6 ::0).
	invalidSubnets := []struct {
		raw    string
		suffix string
	}{
		{"162.159.198.0/24 (WARP)", "0"},
		{"162.159.198.0/24 (WARP)", "255"},
		{"162.159.199.0/24 (WARP+)", "256"},
		{"162.159.199.0/24 (WARP+)", "abc"},
		{"2606:4700:103::/64 (WARP)", "0"},
		{"2606:4700:103::/64 (WARP)", "::0"},
		{"2606:4700:104::/48 (WARP+)", "1::2::3"},
		{"2606:4700:104::/48 (WARP+)", "zzzz"},
	}
	for _, tc := range invalidSubnets {
		if got, err := ParseMasqueEndpointInput(tc.raw, tc.suffix); err == nil {
			t.Errorf("ParseMasqueEndpointInput(%q, %q) succeeded with %q, want error", tc.raw, tc.suffix, got)
		}
	}

	// Port parsing.
	if p, err := ParseMasquePort(""); err != nil || p != 443 {
		t.Fatalf("empty port = (%d, %v), want (443, nil)", p, err)
	}
	if p, err := ParseMasquePort("8443"); err != nil || p != 8443 {
		t.Fatalf("8443 port = (%d, %v), want (8443, nil)", p, err)
	}
	for _, bad := range []string{"0", "65536", "-1", "abc"} {
		if _, err := ParseMasquePort(bad); err == nil {
			t.Errorf("ParseMasquePort(%q) expected error", bad)
		}
	}
}

func TestMasqueFormatEndpointPortAndH2Fallback(t *testing.T) {
	base := GeneratedConfig{
		Seq:              1,
		Protocol:         ProtocolMasque,
		Name:             "WARP-MASQUE-2027-03-26-01",
		Expires:          "2027-03-26",
		DeviceID:         "dev-1",
		AccessToken:      "tok-1",
		PrivateKey:       "SEC1+PRIV==",
		PeerPublicKey:    "-----BEGIN PUBLIC KEY-----\nRAW+PUB==\n-----END PUBLIC KEY-----\n",
		PeerPublicKeyRaw: "RAW+PUB==",
		IPv4:             "172.16.0.2",
		IPv6:             "2606:4700:110::3",
		EndpointV4:       "162.159.198.1",
		EndpointV6:       "2606:4700:103::1",
		EndpointPort:     443,
	}

	// 1) IPv4 + custom port + H3 (must NOT contain h2=1 or network=h2).
	c1 := base
	c1.Opts = Options{MasqueEndpoint: "162.159.199.1", MasquePort: 8443, MasqueNetwork: MasqueNetworkH3}
	uri1 := FormatConfig(&c1, FormatMasqueShadowrocket)
	if !strings.HasPrefix(uri1, "masque://162.159.199.1:8443?") || !strings.Contains(uri1, "udp=1&flag=CDN") || strings.Contains(uri1, "h2=1") || strings.Contains(uri1, "network=h2") {
		t.Errorf("unexpected H3 IPv4 masque URI: %s", uri1)
	}
	if got := FormatConfig(&c1, FormatMasqueMihomo); !strings.Contains(got, "server: 162.159.199.1") || !strings.Contains(got, "port: 8443") || strings.Contains(got, "network: h2") {
		t.Errorf("unexpected H3 IPv4 Mihomo YAML:\n%s", got)
	}
	var j1 map[string]any
	if err := json.Unmarshal([]byte(FormatConfig(&c1, FormatMasqueUsque)), &j1); err != nil {
		t.Fatalf("usque JSON invalid: %v", err)
	}
	if j1["endpoint_v4"] != "162.159.199.1" || j1["endpoint_port"] != float64(8443) {
		t.Errorf("unexpected H3 IPv4 usque JSON: %v", j1)
	}

	// 2) IPv6 + custom port + H2 fallback (Shadowrocket uses h2=1, NOT network=h2).
	c2 := base
	c2.Opts = Options{MasqueEndpoint: "2606:4700:104::2", MasquePort: 4443, MasqueNetwork: MasqueNetworkH2}
	uri2 := FormatConfig(&c2, FormatMasqueShadowrocket)
	if !strings.HasPrefix(uri2, "masque://[2606:4700:104::2]:4443?") || !strings.Contains(uri2, "udp=1&h2=1&flag=CDN") || strings.Contains(uri2, "network=h2") {
		t.Errorf("unexpected H2 IPv6 masque URI: %s", uri2)
	}
	if QRPayload(&c2, FormatMasqueShadowrocket) != uri2 {
		t.Error("QRPayload should match H2 IPv6 masque URI")
	}
	yaml2 := FormatConfig(&c2, FormatMasqueMihomo)
	for _, want := range []string{`server: "2606:4700:104::2"`, "port: 4443", "network: h2", "udp: true"} {
		if !strings.Contains(yaml2, want) {
			t.Errorf("H2 IPv6 Mihomo YAML missing %q:\n%s", want, yaml2)
		}
	}
	var j2 map[string]any
	if err := json.Unmarshal([]byte(FormatConfig(&c2, FormatMasqueUsque)), &j2); err != nil {
		t.Fatalf("usque JSON invalid: %v", err)
	}
	if j2["endpoint_v4"] != "162.159.198.1" || j2["endpoint_v6"] != "2606:4700:104::2" || j2["endpoint_h2_v6"] != "2606:4700:104::2" || j2["network"] != "h2" || j2["endpoint_port"] != float64(4443) {
		t.Errorf("unexpected H2 IPv6 usque JSON: %v", j2)
	}

	// 3) Auto + H2 defaults to 162.159.198.2 and emits h2=1 / network: h2.
	c3 := base
	c3.Opts = Options{MasqueNetwork: MasqueNetworkH2}
	uri3 := FormatConfig(&c3, FormatMasqueShadowrocket)
	if !strings.HasPrefix(uri3, "masque://162.159.198.2:443?") || !strings.Contains(uri3, "udp=1&h2=1&flag=CDN") || strings.Contains(uri3, "network=h2") {
		t.Errorf("unexpected H2 Auto masque URI: %s", uri3)
	}
	if got := FormatConfig(&c3, FormatMasqueMihomo); !strings.Contains(got, "server: 162.159.198.2") || !strings.Contains(got, "network: h2") {
		t.Errorf("unexpected H2 Auto Mihomo YAML:\n%s", got)
	}
}
