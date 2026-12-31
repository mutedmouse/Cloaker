// Cloaker certgen: a live-churning replacement for scripts/rotate_certs.sh's
// one-shot batch model.
//
// The old model: run a script, it generates a fixed pool of N certs on
// disk, lua/cloaker/cert_pool.lua picks among them at every handshake,
// and the pool stays static until someone reruns the script and restarts
// the profile containers. That's "static pools" in the literal sense --
// Andrew's framing for why this needed to change.
//
// This daemon instead treats the pool like a capped-size room (Andrew's
// framing): a fixed number of slots, each holding one cert that can be
// used up to CLOAKER_CERT_MAX_USES times (see
// lua/cloaker/cert_pool.lua, which tracks that via an nginx shared dict
// and deletes a slot's files once it's "retired") before it needs
// replacing. certgen's only job is to notice a slot's files are
// missing -- retired, or never issued yet -- and "hire" a replacement by
// minting a fresh cert into it. Nothing ever needs a restart, and the
// pool is never regenerated as one batch.
//
// "More mutable" was the other ask: byte-editing an issued certificate
// directly isn't actually viable -- every field that matters (serial,
// validity, SAN, public key) lives inside the single blob X.509 signs,
// so touching any of those bytes after the fact invalidates the existing
// signature and a client that checks it would reject the cert. The actual
// expensive step is key generation, not signing, so that's what's reused:
// a small fixed set of keypairs (one per key type/curve) is generated
// once at startup, and every new pool slot gets a brand new, independently
// self-signed certificate (fresh serial, CN, SAN, validity window) built
// around one of those reused keys. Signing with an already-generated key
// costs microseconds, so this is what actually makes refilling slots
// cheap and continuous, without producing a certificate that fails
// signature verification.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type keyType struct {
	name string // matches scripts/rotate_certs.sh's KEY_TYPES naming, for continuity
	bits int    // RSA only
	ec   elliptic.Curve
}

var keyTypes = []keyType{
	{name: "ec-prime256v1", ec: elliptic.P256()},
	{name: "rsa-2048", bits: 2048},
	{name: "ec-secp384r1", ec: elliptic.P384()},
	{name: "rsa-3072", bits: 3072},
	{name: "ec-secp521r1", ec: elliptic.P521()},
}

type reusableKey struct {
	kind keyType
	priv any // *ecdsa.PrivateKey or *rsa.PrivateKey
	pub  any
}

func generateReusableKeys() ([]reusableKey, error) {
	keys := make([]reusableKey, len(keyTypes))
	for i, kt := range keyTypes {
		if kt.ec != nil {
			priv, err := ecdsa.GenerateKey(kt.ec, rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generating %s key: %w", kt.name, err)
			}
			keys[i] = reusableKey{kind: kt, priv: priv, pub: &priv.PublicKey}
		} else {
			priv, err := rsa.GenerateKey(rand.Reader, kt.bits)
			if err != nil {
				return nil, fmt.Errorf("generating %s key: %w", kt.name, err)
			}
			keys[i] = reusableKey{kind: kt, priv: priv, pub: &priv.PublicKey}
		}
	}
	return keys, nil
}

// issueCert mints a brand new, independently self-signed certificate
// around a reused keypair: fresh serial, CN, SAN, and a short validity
// window. This is the "resign, don't byte-edit" step -- cheap because the
// key already exists, but still a fully valid, independently verifiable
// certificate (self-signed, same as scripts/rotate_certs.sh's model).
func issueCert(rk reusableKey, cn string, validFor time.Duration) (certPEM, keyPEM []byte, err error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, err
	}
	notBefore := time.Now().Add(-time.Minute)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn, "localhost"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, rk.pub, rk.priv)
	if err != nil {
		return nil, nil, fmt.Errorf("signing: %w", err)
	}
	certPEM = pemBlock("CERTIFICATE", der)

	keyDER, keyType, err := marshalPrivateKey(rk.priv)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pemBlock(keyType, keyDER)
	return certPEM, keyPEM, nil
}

// profilePool is deliberately stateless (holds no in-memory record of
// which slots are "live"): retirement is driven by the consumer, not a
// timer. lua/cloaker/cert_pool.lua tracks how many times each slot's
// cert has actually been handed out (via an nginx shared dict, visible
// across all its worker processes) and deletes that slot's files once it
// crosses CLOAKER_CERT_MAX_USES -- "retiring" it, in Andrew's framing.
// certgen's only job per tick is: find any slot whose files are missing
// (retired, or never issued yet) and "hire" a replacement. Scanning disk
// state fresh every tick instead of keeping our own bookkeeping also
// means a certgen restart loses nothing -- there's no state to lose.
type profilePool struct {
	profile string
	poolDir string
	size    int
	// maxAge is a fallback safety net, not the primary retirement path:
	// a slot nobody happens to ever select would otherwise live forever
	// under pure use-count retirement, since nothing would ever delete
	// it. Keep it generous -- long enough that it almost never fires
	// under normal traffic, short enough that a genuinely cold slot still
	// eventually rotates.
	maxAge time.Duration
}

func newProfilePool(profile, certRoot string, size int, maxAge time.Duration) *profilePool {
	return &profilePool{
		profile: profile,
		poolDir: filepath.Join(certRoot, profile, "pool"),
		size:    size,
		maxAge:  maxAge,
	}
}

// refill (re)issues any slot whose cert file is missing (deleted by
// cert_pool.lua on retirement, or never created yet) or has aged past
// maxAge, writing atomically so a worker process reading the pool
// mid-write never sees a half-written cert/key pair.
func (p *profilePool) refill(keys []reusableKey) (issued int, err error) {
	now := time.Now()
	for i := 0; i < p.size; i++ {
		slotDir := filepath.Join(p.poolDir, fmt.Sprintf("%03d", i+1))
		certPath := filepath.Join(slotDir, "fullchain.pem")

		info, statErr := os.Stat(certPath)
		if statErr == nil && now.Sub(info.ModTime()) < p.maxAge {
			continue // still live, nothing to do
		}

		rk := keys[mrand.Intn(len(keys))]
		cn := fmt.Sprintf("cloaker-%s-slot%03d-%d.test", p.profile, i+1, now.UnixNano())

		// Issued certs are long-lived relative to how long they'll
		// actually live in the pool: real retirement happens by use
		// count (files deleted out from under a perfectly valid,
		// unexpired cert), not by the cert's own NotAfter. maxAge is
		// only a backstop, so give the cert itself plenty of headroom.
		certPEM, keyPEM, genErr := issueCert(rk, cn, p.maxAge*3)
		if genErr != nil {
			return issued, fmt.Errorf("profile %s slot %d: %w", p.profile, i+1, genErr)
		}
		if writeErr := atomicWritePair(slotDir, certPEM, keyPEM); writeErr != nil {
			return issued, fmt.Errorf("profile %s slot %d: %w", p.profile, i+1, writeErr)
		}
		issued++
	}
	return issued, nil
}

// atomicWritePair replaces dir's cert+key pair as a single atomic
// operation. Writing the two files separately (even each via its own
// temp-file-then-rename) would leave a window where a reader -- i.e.
// lua/cloaker/cert_pool.lua, running concurrently in another process --
// could read the new cert alongside the still-old key, or vice versa, a
// certificate that doesn't correspond to its own private key. Writing
// into a fresh staging directory and renaming the *directory* in place
// sidesteps that: a single directory rename is atomic on the same
// filesystem, so a reader always sees either the fully-old or the
// fully-new pair, never a mix.
func atomicWritePair(dir string, certPEM, keyPEM []byte) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	staging := dir + ".tmp"
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	// 0o777, not the usual 0o755: lua/cloaker/cert_pool.lua retires a
	// slot by deleting its files from inside an unprivileged ("nobody")
	// nginx worker process, and unlink() needs *write* permission on the
	// containing directory, not just on the files themselves -- 0o755
	// (no "other" write bit) silently prevented every retirement attempt
	// from actually removing anything, the first time this was tested
	// live. Same ephemeral-test-cert tradeoff as the 0o644 private keys
	// below.
	//
	// MkdirAll's mode argument is itself subject to this process's
	// umask (a plain mkdir() syscall behavior, not a Go quirk) -- under
	// the common default umask of 022, asking for 0o777 here silently
	// produced 0o755 anyway, reintroducing the exact bug above. Chmod
	// afterward sets the exact mode regardless of umask, since umask
	// only applies at creation time.
	if err := os.MkdirAll(staging, 0o777); err != nil {
		return err
	}
	if err := os.Chmod(staging, 0o777); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "fullchain.pem"), certPEM, 0o644); err != nil {
		return err
	}
	// 0644, not the usual 0600: OpenResty worker processes run
	// unprivileged (commonly "nobody") and read this file at request time
	// via ssl_certificate_by_lua_block, not the privileged master --
	// same reasoning scripts/rotate_certs.sh documents.
	if err := os.WriteFile(filepath.Join(staging, "privkey.pem"), keyPEM, 0o644); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(staging, dir)
}

func pemBlock(typ string, der []byte) []byte {
	b := &strings.Builder{}
	fmt.Fprintf(b, "-----BEGIN %s-----\n", typ)
	encoded := pemEncodeBase64(der)
	b.WriteString(encoded)
	fmt.Fprintf(b, "-----END %s-----\n", typ)
	return []byte(b.String())
}

func main() {
	certRoot := getenv("CLOAKER_CERT_ROOT", "/etc/cloaker/certs")
	profiles := strings.Split(getenv("CLOAKER_CERT_PROFILES", "profile-a,profile-b,profile-c"), ",")
	poolSize := getenvInt("CLOAKER_CERT_POOL_SIZE", 2000)
	maxAge := getenvDuration("CLOAKER_CERT_MAX_AGE", 2*time.Hour)
	tick := getenvDuration("CLOAKER_CERT_TICK", 5*time.Second)

	keys, err := generateReusableKeys()
	if err != nil {
		log.Fatalf("certgen: generating reusable keypairs: %v", err)
	}
	log.Printf("certgen: generated %d reusable keypairs (%v)", len(keys), keyTypeNames())

	// The static fallback cert each profile's plain `ssl_certificate`
	// directive points to (used only if the pool is empty/unparseable):
	// generated once at startup, long-lived, since nothing depends on it
	// churning.
	for _, profile := range profiles {
		profile = strings.TrimSpace(profile)
		if profile == "" {
			continue
		}
		rk := keys[mrand.Intn(len(keys))]
		cn := fmt.Sprintf("cloaker-%s-fallback.test", profile)
		certPEM, keyPEM, err := issueCert(rk, cn, 24*time.Hour)
		if err != nil {
			log.Fatalf("certgen: fallback cert for %s: %v", profile, err)
		}
		if err := atomicWritePair(filepath.Join(certRoot, profile), certPEM, keyPEM); err != nil {
			log.Fatalf("certgen: writing fallback cert for %s: %v", profile, err)
		}
		log.Printf("certgen: %s fallback cert ready", profile)
	}

	pools := make([]*profilePool, 0, len(profiles))
	var wg sync.WaitGroup
	for _, profile := range profiles {
		profile = strings.TrimSpace(profile)
		if profile == "" {
			continue
		}
		pools = append(pools, newProfilePool(profile, certRoot, poolSize, maxAge))
	}

	log.Printf("certgen: managing %d profile(s), pool size %d/profile, fallback max age %s, tick %s",
		len(pools), poolSize, maxAge, tick)

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	refillAll := func() {
		wg.Add(len(pools))
		for _, p := range pools {
			p := p
			go func() {
				defer wg.Done()
				issued, err := p.refill(keys)
				if err != nil {
					log.Printf("certgen: %s: %v", p.profile, err)
				}
				if issued > 0 {
					log.Printf("certgen: %s: issued %d cert(s), pool at capacity %d", p.profile, issued, p.size)
				}
			}()
		}
		wg.Wait()
	}

	refillAll() // fill the pool immediately on startup rather than waiting a full tick
	for range ticker.C {
		refillAll()
	}
}

func keyTypeNames() []string {
	names := make([]string, len(keyTypes))
	for i, kt := range keyTypes {
		names[i] = kt.name
	}
	return names
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getenvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func getenvDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}
