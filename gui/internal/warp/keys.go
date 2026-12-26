package warp

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// GenerateWGKeyPair generates a WireGuard X25519 keypair encoded in standard Base64.
func GenerateWGKeyPair() (privB64, pubB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// GenerateMasqueKeyPair generates an ECDSA P-256 (secp256r1) keypair.
// privSEC1B64 is Base64-encoded SEC1 ASN.1 DER (RFC 5915) suitable for usque, mihomo, and Shadowrocket.
// pubSPKIDER is PKIX/SPKI ASN.1 DER bytes sent (Base64-encoded) during MASQUE key enrollment.
func GenerateMasqueKeyPair() (privSEC1B64 string, pubSPKIDER []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(privDER), pubDER, nil
}

// GenerateSerialHex returns a random 8-byte lowercase hexadecimal device serial number.
func GenerateSerialHex() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// DecodeReserved decodes Cloudflare's base64 client_id into the 3-byte WireGuard reserved field.
func DecodeReserved(clientIDB64 string) ([]byte, error) {
	s := strings.TrimSpace(clientIDB64)
	if s == "" {
		return nil, errors.New("empty client_id")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil, err
		}
	}
	if len(b) != 3 {
		return nil, errors.New("client_id must decode to 3 bytes")
	}
	return b, nil
}

// StripPEMHeaders removes PEM BEGIN/END lines and all whitespace, returning bare Base64 DER.
func StripPEMHeaders(pemStr string) string {
	var b strings.Builder
	for _, line := range strings.Split(pemStr, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "-----") {
			continue
		}
		b.WriteString(l)
	}
	return b.String()
}
