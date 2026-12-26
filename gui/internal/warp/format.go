package warp

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const defaultSimpleDNS = "1.1.1.1,1.0.0.1"

// ParseExpiryDate parses Cloudflare's ISO 8601 account.ttl into YYYY-MM-DD.
// Falls back to created + 90 days, and finally now + 90 days.
func ParseExpiryDate(ttl, created string) string {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ttl != "" {
			if t, err := time.Parse(layout, strings.TrimSpace(ttl)); err == nil {
				return t.UTC().Format("2006-01-02")
			}
		}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if created != "" {
			if t, err := time.Parse(layout, strings.TrimSpace(created)); err == nil {
				return t.UTC().AddDate(0, 0, 90).Format("2006-01-02")
			}
		}
	}
	return time.Now().UTC().AddDate(0, 0, 90).Format("2006-01-02")
}

// BuildConfigName builds a unique config name containing the protocol and expiry date.
func BuildConfigName(proto Protocol, expiryDate string, seq int) string {
	return fmt.Sprintf("WARP-%s-%s-%02d", proto.ShortName(), expiryDate, seq)
}

func effectiveOptions(cfg *GeneratedConfig) Options {
	if cfg == nil {
		return DefaultOptions()
	}
	return cfg.Opts.Normalize()
}

func splitDNSList(dns string) []string {
	parts := strings.Split(dns, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return []string{"1.1.1.1", "1.0.0.1"}
	}
	return out
}

func shadowrocketDNS(opts Options) string {
	if opts.DNS == DefaultDNS {
		return defaultSimpleDNS
	}
	return strings.Join(splitDNSList(opts.DNS), ",")
}

// uriEncode percent-encodes per RFC 3986 (spaces as %20, not +).
// If keepComma is true, literal ',' is left unescaped for Shadowrocket list params.
func uriEncode(s string, keepComma bool) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) * 3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (keepComma && c == ',') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0F])
		}
	}
	return b.String()
}

// FormatsFor returns the supported output formats for the given protocol in UI order.
func FormatsFor(proto Protocol) []FormatMode {
	if proto == ProtocolMasque {
		return []FormatMode{
			FormatMasqueShadowrocket,
			FormatMasqueMihomo,
			FormatMasqueUsque,
		}
	}
	return []FormatMode{
		FormatWGConf,
		FormatWGShadowrocket,
	}
}

// DefaultFormat returns the default format mode for the given protocol.
func DefaultFormat(proto Protocol) FormatMode {
	if proto == ProtocolMasque {
		return FormatMasqueShadowrocket
	}
	return FormatWGConf
}

// FormatConfig renders cfg according to mode. Always uses '\n' line endings.
func FormatConfig(cfg *GeneratedConfig, mode FormatMode) string {
	if cfg == nil {
		return ""
	}
	switch mode {
	case FormatWGConf:
		return formatWGConf(cfg)
	case FormatWGShadowrocket:
		return formatWGShadowrocket(cfg)
	case FormatMasqueShadowrocket:
		return formatMasqueShadowrocket(cfg)
	case FormatMasqueMihomo:
		return formatMasqueMihomo(cfg)
	case FormatMasqueUsque:
		return formatMasqueUsque(cfg)
	default:
		if cfg.Protocol == ProtocolMasque {
			return formatMasqueShadowrocket(cfg)
		}
		return formatWGConf(cfg)
	}
}

func formatWGConf(cfg *GeneratedConfig) string {
	opts := effectiveOptions(cfg)
	addr := cfg.IPv4 + "/32"
	if cfg.IPv6 != "" {
		addr += ", " + cfg.IPv6 + "/128"
	}
	endpoint := cfg.EndpointHost
	if endpoint == "" {
		endpoint = defaultWGEndpoint
	}
	out := fmt.Sprintf(
		"# %s\n[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\nMTU = %d\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s",
		cfg.Name,
		cfg.PrivateKey,
		addr,
		opts.DNS,
		opts.MTU,
		cfg.PeerPublicKey,
		opts.AllowedIPs,
		endpoint,
	)
	if opts.Keepalive > 0 {
		out += fmt.Sprintf("\nPersistentKeepalive = %d", opts.Keepalive)
	}
	return out
}

func formatWGShadowrocket(cfg *GeneratedConfig) string {
	opts := effectiveOptions(cfg)
	endpoint := cfg.EndpointHost
	if endpoint == "" {
		endpoint = defaultWGEndpoint
	}
	ipList := cfg.IPv4
	if cfg.IPv6 != "" {
		ipList += "," + cfg.IPv6
	}
	params := []string{
		"publicKey=" + uriEncode(cfg.PeerPublicKey, false),
		"privateKey=" + uriEncode(cfg.PrivateKey, false),
		"ip=" + uriEncode(ipList, true),
		"dns=" + uriEncode(shadowrocketDNS(opts), true),
		fmt.Sprintf("mtu=%d", opts.MTU),
	}
	if opts.Keepalive > 0 {
		params = append(params, fmt.Sprintf("keepalive=%d", opts.Keepalive))
	}
	if len(cfg.Reserved) == 3 {
		params = append(params, fmt.Sprintf("reserved=%d,%d,%d", cfg.Reserved[0], cfg.Reserved[1], cfg.Reserved[2]))
	}
	params = append(params, "udp=1", "flag=CDN")
	return fmt.Sprintf("wg://%s?%s#%s", endpoint, strings.Join(params, "&"), uriEncode(cfg.Name, false))
}

func formatMasqueShadowrocket(cfg *GeneratedConfig) string {
	opts := effectiveOptions(cfg)
	host := cfg.EndpointV4
	if host == "" {
		host = defaultMasqueV4
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	port := cfg.EndpointPort
	if port == 0 {
		port = defaultMasquePort
	}
	pub := cfg.PeerPublicKeyRaw
	if pub == "" {
		pub = StripPEMHeaders(cfg.PeerPublicKey)
	}
	params := []string{
		"publicKey=" + uriEncode(pub, false),
		"privateKey=" + uriEncode(cfg.PrivateKey, false),
		"ip=" + uriEncode(cfg.IPv4, true),
		"dns=" + uriEncode(shadowrocketDNS(opts), true),
	}
	if opts.MTU != DefaultMTU {
		params = append(params, fmt.Sprintf("mtu=%d", opts.MTU))
	}
	params = append(params, "udp=1", "flag=CDN")
	return fmt.Sprintf("masque://%s:%d?%s#%s", host, port, strings.Join(params, "&"), uriEncode(cfg.Name, false))
}

func formatMasqueMihomo(cfg *GeneratedConfig) string {
	opts := effectiveOptions(cfg)
	server := cfg.EndpointV4
	if server == "" {
		server = defaultMasqueV4
	}
	if strings.Contains(server, ":") {
		server = `"` + strings.Trim(server, "[]") + `"`
	}
	port := cfg.EndpointPort
	if port == 0 {
		port = defaultMasquePort
	}
	pub := cfg.PeerPublicKeyRaw
	if pub == "" {
		pub = StripPEMHeaders(cfg.PeerPublicKey)
	}
	dnsList := strings.Join(splitDNSList(opts.DNS), ", ")
	var b strings.Builder
	b.WriteString("proxies:\n")
	fmt.Fprintf(&b, "  - name: %s\n", cfg.Name)
	b.WriteString("    type: masque\n")
	fmt.Fprintf(&b, "    server: %s\n", server)
	fmt.Fprintf(&b, "    port: %d\n", port)
	fmt.Fprintf(&b, "    private-key: %s\n", cfg.PrivateKey)
	fmt.Fprintf(&b, "    public-key: %s\n", pub)
	fmt.Fprintf(&b, "    ip: %s\n", cfg.IPv4)
	if cfg.IPv6 != "" {
		fmt.Fprintf(&b, "    ipv6: %s\n", cfg.IPv6)
	}
	fmt.Fprintf(&b, "    mtu: %d\n", opts.MTU)
	b.WriteString("    udp: true\n")
	b.WriteString("    remote-dns-resolve: true\n")
	fmt.Fprintf(&b, "    dns: [%s]", dnsList)
	return b.String()
}

type usqueJSON struct {
	Name           string `json:"name"`
	Expires        string `json:"expires"`
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointV6     string `json:"endpoint_v6"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	License        string `json:"license,omitempty"`
	ID             string `json:"id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
}

func formatMasqueUsque(cfg *GeneratedConfig) string {
	epV4 := cfg.EndpointV4
	if epV4 == "" {
		epV4 = defaultMasqueV4
	}
	epV6 := cfg.EndpointV6
	if epV6 == "" {
		epV6 = defaultMasqueV6
	}
	doc := usqueJSON{
		Name:           cfg.Name,
		Expires:        cfg.Expires,
		PrivateKey:     cfg.PrivateKey,
		EndpointV4:     epV4,
		EndpointV6:     epV6,
		EndpointPubKey: cfg.PeerPublicKey,
		License:        cfg.License,
		ID:             cfg.DeviceID,
		AccessToken:    cfg.AccessToken,
		IPv4:           cfg.IPv4,
		IPv6:           cfg.IPv6,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return ""
	}
	return string(data)
}

// QRPayload returns the string encoded into the QR code.
// For WireGuard, it matches the selected format (raw .conf for official app or wg:// for Shadowrocket).
// For MASQUE, it always returns the scannable masque:// URI regardless of the displayed text format.
func QRPayload(cfg *GeneratedConfig, mode FormatMode) string {
	if cfg == nil {
		return ""
	}
	if cfg.Protocol == ProtocolMasque {
		return formatMasqueShadowrocket(cfg)
	}
	if mode == FormatWGShadowrocket {
		return formatWGShadowrocket(cfg)
	}
	return formatWGConf(cfg)
}

// ExportFilename returns the suggested filename and default extension for Save dialogs.
func ExportFilename(cfg *GeneratedConfig, mode FormatMode) (filename, defExt string) {
	base := "warp"
	if cfg != nil && cfg.Name != "" {
		base = cfg.Name
	}
	switch mode {
	case FormatWGConf:
		return base + ".conf", "conf"
	case FormatMasqueMihomo:
		return base + ".yaml", "yaml"
	case FormatMasqueUsque:
		return base + ".json", "json"
	default:
		return base + ".txt", "txt"
	}
}
