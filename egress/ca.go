package main

// Local CA + per-host leaf certificate generation for the egress gateway's
// CONNECT-handling path.
//
// Why this exists: to rotate the outbound JA4 fingerprint we have to be
// the ones doing the real TLS handshake to the destination (see the
// package doc comment in main.go for the full reasoning). That means
// terminating the *client's* side of a CONNECT tunnel ourselves too,
// which means presenting the client a certificate for whatever host it
// asked to CONNECT to. We sign those on the fly from a local CA that
// whatever uses this gateway must be configured to trust -- this is the
// same "MITM for your own outbound traffic" pattern transparent egress
// proxies and corporate TLS-inspection gateways use, applied here to
// rotate a fingerprint instead of inspecting content.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"sync"
	"time"
)

type certAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func loadOrCreateCA(certPath, keyPath string) (*certAuthority, error) {
	ca := &certAuthority{cache: make(map[string]*tls.Certificate)}

	if certBytes, err := os.ReadFile(certPath); err == nil {
		if keyBytes, err2 := os.ReadFile(keyPath); err2 == nil {
			cert, key, perr := parseCAPEM(certBytes, keyBytes)
			if perr == nil {
				ca.cert, ca.key = cert, key
				return ca, nil
			}
		}
	}

	cert, key, err := generateCA()
	if err != nil {
		return nil, fmt.Errorf("generating CA: %w", err)
	}
	ca.cert, ca.key = cert, key

	if err := writeCAPEM(certPath, keyPath, cert, key); err != nil {
		return nil, fmt.Errorf("persisting CA: %w", err)
	}
	return ca, nil
}

func generateCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Cloaker Egress Gateway (local, for egress-TLS camouflage only)",
			Organization: []string{"Cloaker"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// leafFor returns a cached (or freshly signed) leaf certificate for the
// given SNI host, signed by our CA.
func (ca *certAuthority) leafFor(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	if c, ok := ca.cache[host]; ok {
		return c, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 7),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
	}
	ca.cache[host] = tlsCert
	return tlsCert, nil
}
