package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
)

// marshalPrivateKey returns the DER bytes and PEM block type for either
// key type this daemon generates. Using the specific EC/PKCS1 marshalers
// (not PKCS8) matches what scripts/rotate_certs.sh's openssl invocations
// already produce, so ngx.ssl.parse_pem_priv_key (which lua/cloaker/
// cert_pool.lua already relies on) sees the same shapes it always has.
func marshalPrivateKey(priv any) (der []byte, pemType string, err error) {
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		der, err = x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, "", fmt.Errorf("marshaling EC key: %w", err)
		}
		return der, "EC PRIVATE KEY", nil
	case *rsa.PrivateKey:
		return x509.MarshalPKCS1PrivateKey(k), "RSA PRIVATE KEY", nil
	default:
		return nil, "", fmt.Errorf("unsupported private key type %T", priv)
	}
}

// pemEncodeBase64 base64-encodes der and wraps it at 64 columns, as the
// PEM format requires, ending with a trailing newline before the closer.
func pemEncodeBase64(der []byte) string {
	encoded := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	for i := 0; i < len(encoded); i += 64 {
		end := i + 64
		if end > len(encoded) {
			end = len(encoded)
		}
		b.WriteString(encoded[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}
