package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is Cloudflare's WARP client registration API origin.
const DefaultBaseURL = "https://api.cloudflareclient.com"

// Default user-configurable advanced options matching the web generator.
const (
	DefaultDNS         = "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001"
	DefaultMTU         = 1280
	DefaultAllowedIPs  = "0.0.0.0/0, ::/0"
	DefaultMasquePort  = 443
	DefaultMasqueH2V4  = "162.159.198.2"
	MasqueNetworkH3    = "h3"
	MasqueNetworkH2    = "h2"
)

// MasquePorts lists verified Cloudflare MASQUE ports.
var MasquePorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}

// MasqueEndpointPreset describes a fixed WARP/WARP+ address or customizable CIDR subnet.
type MasqueEndpointPreset struct {
	Label      string
	Address    string
	IsSubnet   bool
	SubnetCIDR string
}

// MasqueFixedPresets lists the common WARP / WARP+ IPv4 and IPv6 MASQUE endpoints.
var MasqueFixedPresets = []MasqueEndpointPreset{
	{Label: "162.159.198.1 (WARP)", Address: "162.159.198.1"},
	{Label: "162.159.198.2 (WARP)", Address: "162.159.198.2"},
	{Label: "2606:4700:103::1 (WARP)", Address: "2606:4700:103::1"},
	{Label: "2606:4700:103::2 (WARP)", Address: "2606:4700:103::2"},
	{Label: "162.159.199.1 (WARP+)", Address: "162.159.199.1"},
	{Label: "162.159.199.2 (WARP+)", Address: "162.159.199.2"},
	{Label: "2606:4700:104::1 (WARP+)", Address: "2606:4700:104::1"},
	{Label: "2606:4700:104::2 (WARP+)", Address: "2606:4700:104::2"},
}

// MasqueSubnetPresets lists the WARP / WARP+ CIDR ranges supporting customizable host suffix.
var MasqueSubnetPresets = []MasqueEndpointPreset{
	{Label: "162.159.198.0/24 (WARP)", IsSubnet: true, SubnetCIDR: "162.159.198.0/24"},
	{Label: "162.159.199.0/24 (WARP+)", IsSubnet: true, SubnetCIDR: "162.159.199.0/24"},
	{Label: "2606:4700:103::/64 (WARP)", IsSubnet: true, SubnetCIDR: "2606:4700:103::/64"},
	{Label: "2606:4700:104::/48 (WARP+)", IsSubnet: true, SubnetCIDR: "2606:4700:104::/48"},
}

// IsMasqueSubnetChoice checks whether text starts with one of the supported MASQUE CIDR ranges.
func IsMasqueSubnetChoice(text string) (cidr string, ok bool) {
	s := strings.TrimSpace(text)
	for _, p := range MasqueSubnetPresets {
		if strings.HasPrefix(s, p.SubnetCIDR) {
			return p.SubnetCIDR, true
		}
	}
	// Also accept /48 notation for 2606:4700:103::
	if strings.HasPrefix(s, "2606:4700:103::/48") {
		return "2606:4700:103::/48", true
	}
	return "", false
}

// ResolveMasqueSubnet combines a supported WARP/WARP+ CIDR prefix with a user-supplied host suffix.
// For IPv4 /24 ranges, hostSuffix must be 1..254 (excluding .0 and .255).
// For IPv6 /64 or /48 ranges, hostSuffix must resolve inside the parent /48 and not equal the base address.
func ResolveMasqueSubnet(cidr, hostSuffix string) (string, error) {
	suffix := strings.TrimSpace(hostSuffix)
	if suffix == "" {
		suffix = "2"
	}

	switch cidr {
	case "162.159.198.0/24", "162.159.199.0/24":
		prefix := strings.TrimSuffix(cidr, "0/24")
		s := strings.TrimPrefix(suffix, ".")
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 254 {
			return "", fmt.Errorf("invalid IPv4 host %q for %s (1-254)", hostSuffix, cidr)
		}
		return fmt.Sprintf("%s%d", prefix, n), nil

	case "2606:4700:103::/64", "2606:4700:103::/48", "2606:4700:104::/48":
		basePrefix := "2606:4700:103"
		parentCIDR := "2606:4700:103::/48"
		if strings.HasPrefix(cidr, "2606:4700:104") {
			basePrefix = "2606:4700:104"
			parentCIDR = "2606:4700:104::/48"
		}
		_, parentNet, _ := net.ParseCIDR(parentCIDR)
		baseIP := net.ParseIP(basePrefix + "::")

		s := suffix
		if !strings.Contains(s, "::") {
			s = strings.TrimLeft(s, ":")
		} else {
			s = strings.TrimPrefix(s, "::")
		}
		if s == "" {
			return "", fmt.Errorf("invalid IPv6 suffix %q for %s", hostSuffix, cidr)
		}

		var candidate string
		if strings.Contains(s, "::") {
			candidate = basePrefix + ":" + s
		} else {
			candidate = basePrefix + "::" + s
		}
		ip := net.ParseIP(candidate)
		if ip == nil || ip.To4() != nil || !parentNet.Contains(ip) || ip.Equal(baseIP) {
			return "", fmt.Errorf("invalid IPv6 suffix %q for %s", hostSuffix, cidr)
		}
		return ip.String(), nil

	default:
		return "", fmt.Errorf("unsupported MASQUE subnet %q", cidr)
	}
}

// ParseMasqueEndpointInput parses an endpoint dropdown or custom input string.
// Returns ("", nil) for empty or Auto selections.
func ParseMasqueEndpointInput(raw, hostSuffix string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "Auto") || strings.HasPrefix(s, "自动") {
		return "", nil
	}
	if cidr, ok := IsMasqueSubnetChoice(s); ok {
		return ResolveMasqueSubnet(cidr, hostSuffix)
	}
	tok := s
	if fields := strings.Fields(s); len(fields) > 0 {
		tok = fields[0]
	}
	tok = strings.Trim(tok, "[]")
	ip := net.ParseIP(tok)
	if ip == nil {
		return "", fmt.Errorf("invalid MASQUE endpoint %q", raw)
	}
	return ip.String(), nil
}

// ParseMasquePort parses a MASQUE port string, defaulting to 443 when empty.
func ParseMasquePort(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultMasquePort, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q (1-65535)", raw)
	}
	return p, nil
}

const (
	defaultWGEndpoint    = "engage.cloudflareclient.com:2408"
	defaultWGPort        = 2408
	defaultMasqueV4      = "162.159.198.1"
	defaultMasqueV6      = "2606:4700:103::1"
	defaultMasquePort    = DefaultMasquePort
	defaultMaxRLRetries  = 3
	maxCooldownDuration  = 120 * time.Second
	maxResponseBodyBytes = 1 << 20
)

// Options holds optional advanced settings for registration and config generation.
type Options struct {
	DNS            string
	MTU            int
	AllowedIPs     string
	Keepalive      int
	DeviceType     string // empty = auto-rotate (omitted from /reg unless set)
	Locale         string // empty = auto-rotate from fingerprint profile
	Proxy          string // empty = direct or environment proxy
	MasqueEndpoint string // empty = auto (API default or H2 default)
	MasquePort     int    // 1..65535, default 443
	MasqueNetwork  string // "h3" (default) or "h2"
}

// DefaultOptions returns the default advanced options.
func DefaultOptions() Options {
	return Options{
		DNS:           DefaultDNS,
		MTU:           DefaultMTU,
		AllowedIPs:    DefaultAllowedIPs,
		Keepalive:     0,
		MasquePort:    DefaultMasquePort,
		MasqueNetwork: MasqueNetworkH3,
	}
}

// Normalize trims strings and fills safe defaults for empty/invalid numeric values.
func (o Options) Normalize() Options {
	o.DNS = strings.TrimSpace(o.DNS)
	if o.DNS == "" {
		o.DNS = DefaultDNS
	}
	if o.MTU <= 0 {
		o.MTU = DefaultMTU
	}
	o.AllowedIPs = strings.TrimSpace(o.AllowedIPs)
	if o.AllowedIPs == "" {
		o.AllowedIPs = DefaultAllowedIPs
	}
	if o.Keepalive < 0 {
		o.Keepalive = 0
	}
	o.DeviceType = strings.TrimSpace(o.DeviceType)
	o.Locale = strings.TrimSpace(o.Locale)
	o.Proxy = strings.TrimSpace(o.Proxy)
	o.MasqueEndpoint = strings.Trim(strings.TrimSpace(o.MasqueEndpoint), "[]")
	if o.MasquePort < 1 || o.MasquePort > 65535 {
		o.MasquePort = DefaultMasquePort
	}
	if strings.EqualFold(strings.TrimSpace(o.MasqueNetwork), MasqueNetworkH2) {
		o.MasqueNetwork = MasqueNetworkH2
	} else {
		o.MasqueNetwork = MasqueNetworkH3
	}
	return o
}

// Protocol identifies the WARP tunnel protocol to generate.
type Protocol int

const (
	ProtocolWireGuard Protocol = iota
	ProtocolMasque
)

// ShortName returns a concise protocol identifier.
func (p Protocol) ShortName() string {
	if p == ProtocolMasque {
		return "MASQUE"
	}
	return "WG"
}

// FormatMode identifies how a generated config is formatted for display/export.
type FormatMode int

const (
	FormatWGConf FormatMode = iota
	FormatWGShadowrocket
	FormatMasqueShadowrocket
	FormatMasqueMihomo
	FormatMasqueUsque
)

// GeneratedConfig holds a complete generated WARP device configuration.
type GeneratedConfig struct {
	Seq              int
	Protocol         Protocol
	Name             string
	Expires          string // YYYY-MM-DD
	Created          string
	DeviceID         string
	AccountID        string
	AccessToken      string
	License          string
	PrivateKey       string // WG X25519 Base64 OR MASQUE ECDSA P-256 SEC1 Base64
	PublicKey        string // Local public key Base64
	PeerPublicKey    string // WG Base64 OR MASQUE PEM
	PeerPublicKeyRaw string // Bare Base64 DER (same as PeerPublicKey for WG)
	IPv4             string
	IPv6             string
	EndpointHost     string
	EndpointV4       string
	EndpointV6       string
	EndpointH2V4     string
	EndpointH2V6     string
	EndpointPort     int
	ClientID         string
	Reserved         []byte
	FingerprintID    int
	FingerprintUse   int
	Opts             Options
}

type regRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FcmToken  string `json:"fcm_token"`
	Tos       string `json:"tos"`
	Type      string `json:"type,omitempty"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OSVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type enrollRequest struct {
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
	Name    string `json:"name,omitempty"`
}

type accountResponse struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Created string `json:"created"`
	Account struct {
		ID          string `json:"id"`
		AccountType string `json:"account_type"`
		License     string `json:"license"`
		TTL         string `json:"ttl"`
	} `json:"account"`
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Host  string `json:"host"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

type rateLimitError struct {
	retryAfter time.Duration
	hasHeader  bool
	body       string
}

func (e *rateLimitError) Error() string {
	if e.hasHeader && e.retryAfter > 0 {
		return fmt.Sprintf("HTTP 429 rate limited (retry after %ds)", int(e.retryAfter.Seconds()))
	}
	return "HTTP 429 rate limited"
}

// ParseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date).
func ParseRetryAfter(val string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs < 0 {
			return 0, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// Client registers WARP WireGuard and MASQUE devices with automatic fingerprint/connection rotation
// and exact Retry-After cooldown handling.
type Client struct {
	BaseURL             string
	Rotator             *SessionRotator
	RetryDelay          func(attempt int) time.Duration // Optional override (used by tests or when Retry-After is absent)
	WaitTick            time.Duration                   // Countdown callback interval (defaults to 1s)
	MaxRateLimitRetries int                             // Defaults to defaultMaxRLRetries (3)

	cooldownMu    sync.Mutex
	cooldownUntil time.Time
	cooldownProxy string
}

// NewClient creates a Client targeting Cloudflare's official WARP registration API.
func NewClient() *Client {
	return &Client{
		BaseURL:             DefaultBaseURL,
		Rotator:             NewSessionRotator(),
		WaitTick:            time.Second,
		MaxRateLimitRetries: defaultMaxRLRetries,
	}
}

func jitterMS(maxMS int) time.Duration {
	if maxMS <= 0 {
		return 0
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	return time.Duration(int(binary.LittleEndian.Uint16(b[:]))%maxMS) * time.Millisecond
}

func fallbackBackoff(attempt int) time.Duration {
	switch attempt {
	case 0:
		return 15*time.Second + jitterMS(1500)
	case 1:
		return 30*time.Second + jitterMS(2000)
	default:
		return 60*time.Second + jitterMS(2000)
	}
}

func cfTimeNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00")
}

func stripEndpointPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return strings.Trim(s, "[]")
}

func (c *Client) baseURL() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

func (c *Client) maxRetries() int {
	if c.MaxRateLimitRetries > 0 {
		return c.MaxRateLimitRetries
	}
	return defaultMaxRLRetries
}

func (c *Client) waitTick() time.Duration {
	if c.WaitTick > 0 {
		return c.WaitTick
	}
	return time.Second
}

func (c *Client) getCooldown(proxyRaw string) time.Duration {
	c.cooldownMu.Lock()
	defer c.cooldownMu.Unlock()
	if c.cooldownProxy != proxyRaw {
		// Switching egress proxy clears previous IP's cooldown.
		c.cooldownUntil = time.Time{}
		c.cooldownProxy = proxyRaw
		return 0
	}
	rem := time.Until(c.cooldownUntil)
	if rem <= 0 {
		return 0
	}
	return rem
}

func (c *Client) setCooldown(proxyRaw string, until time.Time) {
	c.cooldownMu.Lock()
	defer c.cooldownMu.Unlock()
	c.cooldownProxy = proxyRaw
	c.cooldownUntil = until
}

func (c *Client) computeRateLimitWait(rl *rateLimitError, attempt int) time.Duration {
	if c.RetryDelay != nil {
		d := c.RetryDelay(attempt)
		if d > maxCooldownDuration {
			return maxCooldownDuration
		}
		return d
	}
	var wait time.Duration
	if rl.hasHeader && rl.retryAfter > 0 {
		wait = rl.retryAfter + time.Second + jitterMS(1000)
	} else {
		wait = fallbackBackoff(attempt)
	}
	if wait > maxCooldownDuration {
		wait = maxCooldownDuration
	}
	return wait
}

func (c *Client) waitCooldown(ctx context.Context, dur time.Duration, onWait func(remainSec int)) error {
	if dur <= 0 {
		return nil
	}
	deadline := time.Now().Add(dur)
	tick := c.waitTick()
	timer := time.NewTimer(tick)
	defer timer.Stop()

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil
		}
		if onWait != nil {
			secs := int((rem + time.Second - 1) / time.Second)
			if secs < 1 {
				secs = 1
			}
			onWait(secs)
		}
		sleep := tick
		if rem < sleep {
			sleep = rem
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(sleep)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) doJSON(ctx context.Context, httpClient *http.Client, fp FingerprintProfile, method, url, bearer string, payload any) (*accountResponse, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", fp.UserAgent)
	req.Header.Set("CF-Client-Version", fp.ClientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		ra, hasRA := ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return nil, &rateLimitError{
			retryAfter: ra,
			hasHeader:  hasRA,
			body:       string(respBody),
		}
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(respBody))
		if len(msg) > 160 {
			msg = msg[:160]
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}

	var parsed accountResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("invalid API JSON: %w", err)
	}
	return &parsed, nil
}

// Generate registers a new WARP configuration using default options.
func (c *Client) Generate(ctx context.Context, proto Protocol, seq int) (*GeneratedConfig, error) {
	return c.GenerateWithOptions(ctx, proto, seq, DefaultOptions(), nil)
}

// GenerateWithOptions registers a new WARP WireGuard or MASQUE configuration with custom options.
// It rotates fingerprint & connection every 3 consecutive generations, honors Retry-After cooldowns
// (reporting remaining seconds via onWait), alternates IPv4/IPv6 when dual-stack is available,
// and preserves MASQUE Step 1 registration tokens if Step 2 hits HTTP 429.
func (c *Client) GenerateWithOptions(ctx context.Context, proto Protocol, seq int, opts Options, onWait func(remainSec int)) (*GeneratedConfig, error) {
	opts = opts.Normalize()
	if opts.Proxy != "" {
		if _, err := ParseProxyURL(opts.Proxy); err != nil {
			return nil, err
		}
	}
	if c.Rotator == nil {
		c.Rotator = NewSessionRotator()
	}

	// If this egress IP is already in a Cloudflare 1015 cooldown window, wait first
	// instead of sending a doomed request that could extend the penalty window.
	if rem := c.getCooldown(opts.Proxy); rem > 0 {
		if err := c.waitCooldown(ctx, rem, onWait); err != nil {
			return nil, err
		}
	}

	httpClient, fp, fpID, fpUse := c.Rotator.AcquireFor(opts.Proxy)
	maxRetries := c.maxRetries()
	flippedIP := false

	// Preserved across retries for MASQUE so a 429 on Step 2 (PATCH) never wastes Step 1 (/reg).
	var step1Acc *accountResponse
	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		var (
			cfg *GeneratedConfig
			err error
		)
		if proto == ProtocolMasque {
			cfg, step1Acc, err = c.generateMasque(ctx, httpClient, fp, fpID, fpUse, seq, opts, step1Acc)
		} else {
			cfg, err = c.generateWireGuard(ctx, httpClient, fp, fpID, fpUse, seq, opts)
		}
		if err == nil {
			return cfg, nil
		}
		lastErr = err
		var rlErr *rateLimitError
		if !errors.As(err, &rlErr) || attempt == maxRetries {
			return nil, err
		}

		// Dual-stack fast path: try alternating IPv4/IPv6 once before waiting out Retry-After.
		if opts.Proxy == "" && !flippedIP && c.Rotator.HasDualStack() {
			flippedIP = true
			httpClient, fp, fpID, fpUse = c.Rotator.ForceRotateFor(opts.Proxy, true)
			continue
		}

		waitDur := c.computeRateLimitWait(rlErr, attempt)
		c.setCooldown(opts.Proxy, time.Now().Add(waitDur))
		if err := c.waitCooldown(ctx, waitDur, onWait); err != nil {
			return nil, err
		}
		httpClient, fp, fpID, fpUse = c.Rotator.ForceRotateFor(opts.Proxy, false)
	}
	return nil, lastErr
}

func buildRegPayload(pubKey, serial string, fp FingerprintProfile, opts Options) regRequest {
	locale := opts.Locale
	if locale == "" {
		locale = fp.Locale
	}
	return regRequest{
		Key:       pubKey,
		Tos:       cfTimeNow(),
		Type:      opts.DeviceType,
		Model:     fp.Model,
		Serial:    serial,
		OSVersion: fp.OSVersion,
		KeyType:   "curve25519",
		TunType:   "wireguard",
		Locale:    locale,
	}
}

func (c *Client) generateWireGuard(ctx context.Context, httpClient *http.Client, fp FingerprintProfile, fpID, fpUse, seq int, opts Options) (*GeneratedConfig, error) {
	privB64, pubB64, err := GenerateWGKeyPair()
	if err != nil {
		return nil, err
	}
	serial, err := GenerateSerialHex()
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("%s/%s/reg", c.baseURL(), fp.APIVersion)
	payload := buildRegPayload(pubB64, serial, fp, opts)

	acc, err := c.doJSON(ctx, httpClient, fp, http.MethodPost, url, "", payload)
	if err != nil {
		return nil, err
	}
	if len(acc.Config.Peers) == 0 || acc.Config.Peers[0].PublicKey == "" {
		return nil, errors.New("missing peer public key")
	}
	ipv4 := acc.Config.Interface.Addresses.V4
	if ipv4 == "" {
		return nil, errors.New("missing interface IPv4 address")
	}

	peer := acc.Config.Peers[0]
	endpointHost := strings.TrimSpace(peer.Endpoint.Host)
	if endpointHost == "" {
		endpointHost = defaultWGEndpoint
	}
	expires := ParseExpiryDate(acc.Account.TTL, acc.Created)
	reserved, _ := DecodeReserved(acc.Config.ClientID)

	return &GeneratedConfig{
		Seq:              seq,
		Protocol:         ProtocolWireGuard,
		Name:             BuildConfigName(ProtocolWireGuard, expires, seq),
		Expires:          expires,
		Created:          acc.Created,
		DeviceID:         acc.ID,
		AccountID:        acc.Account.ID,
		AccessToken:      acc.Token,
		License:          acc.Account.License,
		PrivateKey:       privB64,
		PublicKey:        pubB64,
		PeerPublicKey:    peer.PublicKey,
		PeerPublicKeyRaw: peer.PublicKey,
		IPv4:             ipv4,
		IPv6:             acc.Config.Interface.Addresses.V6,
		EndpointHost:     endpointHost,
		EndpointV4:       stripEndpointPort(peer.Endpoint.V4),
		EndpointV6:       stripEndpointPort(peer.Endpoint.V6),
		EndpointPort:     defaultWGPort,
		ClientID:         acc.Config.ClientID,
		Reserved:         reserved,
		FingerprintID:    fpID,
		FingerprintUse:   fpUse,
		Opts:             opts,
	}, nil
}

func (c *Client) generateMasque(ctx context.Context, httpClient *http.Client, fp FingerprintProfile, fpID, fpUse, seq int, opts Options, existing *accountResponse) (*GeneratedConfig, *accountResponse, error) {
	acc := existing
	if acc == nil {
		// Step 1: initial Curve25519 registration to obtain device ID and bearer token.
		_, placeholderPub, err := GenerateWGKeyPair()
		if err != nil {
			return nil, nil, err
		}
		serial, err := GenerateSerialHex()
		if err != nil {
			return nil, nil, err
		}

		regURL := fmt.Sprintf("%s/%s/reg", c.baseURL(), fp.APIVersion)
		regPayload := buildRegPayload(placeholderPub, serial, fp, opts)

		acc, err = c.doJSON(ctx, httpClient, fp, http.MethodPost, regURL, "", regPayload)
		if err != nil {
			return nil, nil, err
		}
		if acc.ID == "" || acc.Token == "" {
			return nil, nil, errors.New("missing device id or token")
		}
	}

	// Step 2: enroll ECDSA P-256 key and switch tunnel_type to masque.
	privSEC1B64, pubSPKIDER, err := GenerateMasqueKeyPair()
	if err != nil {
		return nil, acc, err
	}
	step1Expiry := ParseExpiryDate(acc.Account.TTL, acc.Created)
	deviceName := BuildConfigName(ProtocolMasque, step1Expiry, seq)

	enrollURL := fmt.Sprintf("%s/%s/reg/%s", c.baseURL(), fp.APIVersion, acc.ID)
	enrollPayload := enrollRequest{
		Key:     base64.StdEncoding.EncodeToString(pubSPKIDER),
		KeyType: "secp256r1",
		TunType: "masque",
		Name:    deviceName,
	}

	up, err := c.doJSON(ctx, httpClient, fp, http.MethodPatch, enrollURL, acc.Token, enrollPayload)
	if err != nil {
		return nil, acc, err
	}
	if len(up.Config.Peers) == 0 || up.Config.Peers[0].PublicKey == "" {
		return nil, acc, errors.New("missing MASQUE peer public key")
	}

	ttl := up.Account.TTL
	if ttl == "" {
		ttl = acc.Account.TTL
	}
	created := up.Created
	if created == "" {
		created = acc.Created
	}
	license := up.Account.License
	if license == "" {
		license = acc.Account.License
	}
	accountID := up.Account.ID
	if accountID == "" {
		accountID = acc.Account.ID
	}
	ipv4 := up.Config.Interface.Addresses.V4
	if ipv4 == "" {
		ipv4 = acc.Config.Interface.Addresses.V4
	}
	ipv6 := up.Config.Interface.Addresses.V6
	if ipv6 == "" {
		ipv6 = acc.Config.Interface.Addresses.V6
	}
	if ipv4 == "" {
		return nil, acc, errors.New("missing MASQUE interface IPv4 address")
	}

	peer := up.Config.Peers[0]
	epV4 := stripEndpointPort(peer.Endpoint.V4)
	if epV4 == "" {
		epV4 = defaultMasqueV4
	}
	epV6 := stripEndpointPort(peer.Endpoint.V6)
	if epV6 == "" {
		epV6 = defaultMasqueV6
	}
	epH2V4 := DefaultMasqueH2V4
	epH2V6 := ""
	port := opts.MasquePort
	if port < 1 || port > 65535 {
		port = defaultMasquePort
	}
	if opts.MasqueEndpoint != "" {
		if strings.Contains(opts.MasqueEndpoint, ":") {
			epV6 = opts.MasqueEndpoint
			if opts.MasqueNetwork == MasqueNetworkH2 {
				epH2V6 = opts.MasqueEndpoint
			}
		} else {
			epV4 = opts.MasqueEndpoint
			if opts.MasqueNetwork == MasqueNetworkH2 {
				epH2V4 = opts.MasqueEndpoint
			}
		}
	}
	activeHost := epV4
	if opts.MasqueEndpoint != "" {
		activeHost = opts.MasqueEndpoint
	} else if opts.MasqueNetwork == MasqueNetworkH2 {
		activeHost = epH2V4
	}

	expires := ParseExpiryDate(ttl, created)
	name := BuildConfigName(ProtocolMasque, expires, seq)

	return &GeneratedConfig{
		Seq:              seq,
		Protocol:         ProtocolMasque,
		Name:             name,
		Expires:          expires,
		Created:          created,
		DeviceID:         acc.ID,
		AccountID:        accountID,
		AccessToken:      acc.Token,
		License:          license,
		PrivateKey:       privSEC1B64,
		PublicKey:        base64.StdEncoding.EncodeToString(pubSPKIDER),
		PeerPublicKey:    peer.PublicKey,
		PeerPublicKeyRaw: StripPEMHeaders(peer.PublicKey),
		IPv4:             ipv4,
		IPv6:             ipv6,
		EndpointHost:     net.JoinHostPort(activeHost, strconv.Itoa(port)),
		EndpointV4:       epV4,
		EndpointV6:       epV6,
		EndpointH2V4:     epH2V4,
		EndpointH2V6:     epH2V6,
		EndpointPort:     port,
		FingerprintID:    fpID,
		FingerprintUse:   fpUse,
		Opts:             opts,
	}, acc, nil
}
