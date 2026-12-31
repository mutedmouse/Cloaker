package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
		"net"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A local issuing CA, so the rotating pool certs can chain to ONE root that
// a test client / enterprise fleet trusts.
//
// Why this exists (found auditing a real app in Chromium): with self-signed
// per-connection certs a browser can never be "clicked through" -- Chrome
// and Firefox remember the exact certificate the user accepted and reject
// the reconnection because the server then presents a different one
// (ERR_TOO_MANY_RETRIES). Rotation and click-through exceptions are
// fundamentally incompatible; trust in a CA is the only way a browser can
// use a rotating-cert server. Set CLOAKER_CERT_SELF_SIGNED=1 for the old
// behaviour.
//
// The CA certificate (public) is written to <certRoot>/ca/ca.pem for
// distribution; its key stays in <certRoot>/ca/ca.key (0600, certgen only).
type intermediate struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

var (
	issuerCert    *x509.Certificate // the one root clients trust
	issuerKey     *ecdsa.PrivateKey
	intermediates []*intermediate // leaves are signed by a random one of these
	extraSANs     []string        // CLOAKER_CERT_HOSTNAMES: real names/IPs clients connect to
)

func pickIntermediate() *intermediate {
	if len(intermediates) == 0 {
		return nil
	}
	return intermediates[mrand.Intn(len(intermediates))]
}

func newIntermediate(dir string, i int) (*intermediate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               randomCAName("Intermediate"),
		NotBefore:             time.Now().Add(-time.Duration(30+mrand.Intn(400)) * 24 * time.Hour),
		NotAfter:              time.Now().Add(time.Duration(2*365+mrand.Intn(900)) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, &k.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	kder, _ := x509.MarshalECPrivateKey(k)
	base := filepath.Join(dir, fmt.Sprintf("inter-%02d", i))
	if err := os.WriteFile(base+".pem", pemBlock("CERTIFICATE", der), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(base+".key", pemBlock("EC PRIVATE KEY", kder), 0o600); err != nil {
		return nil, err
	}
	c, _ := x509.ParseCertificate(der)
	return &intermediate{cert: c, key: k, der: der}, nil
}

func loadIntermediates(dir string, n int) error {
	for i := 0; i < n; i++ {
		base := filepath.Join(dir, fmt.Sprintf("inter-%02d", i))
		cb, err1 := os.ReadFile(base + ".pem")
		kb, err2 := os.ReadFile(base + ".key")
		if err1 == nil && err2 == nil {
			cblk, _ := pem.Decode(cb)
			kblk, _ := pem.Decode(kb)
			if cblk != nil && kblk != nil {
				c, e1 := x509.ParseCertificate(cblk.Bytes)
				k, e2 := x509.ParseECPrivateKey(kblk.Bytes)
				if e1 == nil && e2 == nil {
					intermediates = append(intermediates, &intermediate{cert: c, key: k, der: cblk.Bytes})
					continue
				}
			}
		}
		im, err := newIntermediate(dir, i)
		if err != nil {
			return err
		}
		intermediates = append(intermediates, im)
	}
	return nil
}

func loadOrCreateCA(certRoot string) error {
	if getenv("CLOAKER_CERT_SELF_SIGNED", "") != "" {
		return nil
	}
	dir := filepath.Join(certRoot, "ca")
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if cb, err := os.ReadFile(certPath); err == nil {
		if kb, err := os.ReadFile(keyPath); err == nil {
			cblk, _ := pem.Decode(cb)
			kblk, _ := pem.Decode(kb)
			if cblk != nil && kblk != nil {
				c, err1 := x509.ParseCertificate(cblk.Bytes)
				k, err2 := x509.ParseECPrivateKey(kblk.Bytes)
				if err1 == nil && err2 == nil {
					issuerCert, issuerKey = c, k
					log.Printf("certgen: using existing CA %s", certPath)
					return loadIntermediates(dir, getenvInt("CLOAKER_CERT_INTERMEDIATES", 48))
				}
			}
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial := randomSerial()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               randomCAName("Root CA"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1, // root -> one intermediate -> leaf
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kder, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(certPath, pemBlock("CERTIFICATE", der), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pemBlock("EC PRIVATE KEY", kder), 0o600); err != nil {
		return err
	}
	c, _ := x509.ParseCertificate(der)
	issuerCert, issuerKey = c, k
	log.Printf("certgen: created CA %s (distribute this file to clients that should trust the pool)", certPath)
	return loadIntermediates(dir, getenvInt("CLOAKER_CERT_INTERMEDIATES", 48))
}

func loadExtraSANs() {
	for _, h := range strings.Split(getenv("CLOAKER_CERT_HOSTNAMES", "127.0.0.1,localhost"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			extraSANs = append(extraSANs, h)
		}
	}
}

// sanLists splits the configured names into DNS and IP SANs.
func sanLists(cn string) ([]string, []net.IP) {
	dns := []string{cn, "localhost"}
	var ips []net.IP
	for _, h := range extraSANs {
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, h)
		}
	}
	return dns, ips
}

func describeCA() string {
	if issuerCert == nil {
		return "self-signed leaves"
	}
	return fmt.Sprintf("leaves signed via %d intermediates under root %q", len(intermediates), issuerCert.Subject.CommonName)
}
