// Cloaker certgen: a live-churning replacement for scripts/rotate_certs.sh's
// one-shot batch model.
//
// The old model: run a script, it generates a fixed pool of N certs on
// disk, lua/cloaker/cert_pool.lua picks among them at every handshake,
// and the pool stays static until someone reruns the script and restarts
// the profile containers. That's "static pools" in the literal sense --
// the design's framing for why this needed to change.
//
// This daemon instead treats the pool like a capped-size room (the design's
// framing): a fixed number of slots, each holding one cert that can be
// used up to CLOAKER_CERT_MAX_USES times (see
// lua/cloaker/cert_pool.lua, which tracks that via an nginx shared dict
// and deletes a slot's files once it's "retired") before it needs
// replacing. certgen's job is to "hire" a replacement by minting a fresh
// cert into a slot the moment it's retired -- event-driven, not polled:
// cert_pool.lua calls POST /hire?profile=X&slot=N on this daemon the
// instant it deletes a slot's files, so "cert-retire == queue cert-hire"
// (the design's framing) is a literal, synchronous pipeline, not two
// independent loops that happen to converge eventually. A slow background
// tick still exists, but purely as a self-heal sweep for anything that
// call missed (a dropped request, certgen restarting mid-event, a slot
// never issued at startup) -- never the primary path. Nothing ever needs
// a restart, and the pool is never regenerated as one batch.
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
	"fmt"
	"log"
	mrand "math/rand"
	"net/http"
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
	// No secp521r1: Chromium (and so every Chromium-based browser) does not
	// implement ECDSA-P521 signatures, so a handshake that landed on such a
	// slot failed outright (found auditing a real app through a real browser).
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
func issueCert(rk reusableKey, _ string, _ time.Duration) (certPEM, keyPEM []byte, err error) {
	cn := randomHostname()
	notBefore, notAfter := validityWindow()
	dnsNames, ipSANs := sanLists(cn)
	template := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               randomSubject(cn),
		DNSNames:              dnsNames,
		IPAddresses:           ipSANs,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	parent, signer := template, rk.priv
	var chainDER []byte
	if inter := pickIntermediate(); inter != nil {
		// Chains leaf -> random intermediate -> the one trusted root, so the
		// served issuer name varies per certificate while a client only has
		// to trust the single root.
		parent, signer = inter.cert, inter.key
		chainDER = inter.der
	} else {
		template.KeyUsage |= x509.KeyUsageCertSign // self-signed mode
		template.Issuer = template.Subject
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, rk.pub, signer)
	if err != nil {
		return nil, nil, fmt.Errorf("signing: %w", err)
	}
	certPEM = pemBlock("CERTIFICATE", der)
	if chainDER != nil {
		certPEM = append(certPEM, pemBlock("CERTIFICATE", chainDER)...)
	}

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
// crosses CLOAKER_CERT_MAX_USES -- "retiring" it, in the design's terms.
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

// refillSlot (re)issues a single slot unconditionally -- used both by the
// bulk self-heal sweep below and, more importantly, by the HTTP hire
// endpoint, which is the primary trigger now: cert_pool.lua calls it the
// instant it retires a slot, instead of certgen finding out passively on
// its next tick. "cert-retire == queue cert-hire", in the design's terms --
// retirement itself is the event that drives hiring, not a timer.
func (p *profilePool) refillSlot(keys []reusableKey, idx int) error {
	slotDir := filepath.Join(p.poolDir, fmt.Sprintf("%03d", idx))
	rk := keys[mrand.Intn(len(keys))]
	// Issued certs are long-lived relative to how long they'll actually
	// live in the pool: real retirement happens by use count (files
	// deleted out from under a perfectly valid, unexpired cert), not by
	// the cert's own NotAfter. maxAge is only a backstop, so give the
	// cert itself plenty of headroom.
	certPEM, keyPEM, err := issueCert(rk, "", 0)
	if err != nil {
		return fmt.Errorf("profile %s slot %d: %w", p.profile, idx, err)
	}
	if err := atomicWritePair(slotDir, certPEM, keyPEM); err != nil {
		return fmt.Errorf("profile %s slot %d: %w", p.profile, idx, err)
	}
	return nil
}

// refill is now a self-heal sweep, not the primary refill path: it catches
// anything the HTTP hire endpoint missed (a slot retired while certgen
// itself was restarting, a dropped request, a slot that was simply never
// issued yet at startup). It only acts on a slot that's actually missing
// or aged past maxAge -- a live, in-use slot is left alone.
func (p *profilePool) refill(keys []reusableKey) (issued int, err error) {
	now := time.Now()
	for i := 0; i < p.size; i++ {
		slotDir := filepath.Join(p.poolDir, fmt.Sprintf("%03d", i+1))
		certPath := filepath.Join(slotDir, "fullchain.pem")

		info, statErr := os.Stat(certPath)
		if statErr == nil && now.Sub(info.ModTime()) < p.maxAge {
			continue // still live, nothing to do
		}

		if genErr := p.refillSlot(keys, i+1); genErr != nil {
			return issued, genErr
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
	// Self-heal only now -- the primary refill path is the /hire endpoint
	// below, triggered immediately on retirement. 30s is plenty for a
	// safety net; it's no longer the thing standing between a retired
	// slot and its replacement under normal operation.
	tick := getenvDuration("CLOAKER_CERT_TICK", 30*time.Second)

	loadExtraSANs()
	if err := loadOrCreateCA(certRoot); err != nil {
		log.Fatalf("certgen: CA setup: %v", err)
	}
	log.Printf("certgen: %s; SANs also cover %v", describeCA(), extraSANs)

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
		certPEM, keyPEM, err := issueCert(rk, "", 0)
		if err != nil {
			log.Fatalf("certgen: fallback cert for %s: %v", profile, err)
		}
		if err := atomicWritePair(filepath.Join(certRoot, profile), certPEM, keyPEM); err != nil {
			log.Fatalf("certgen: writing fallback cert for %s: %v", profile, err)
		}
		log.Printf("certgen: %s fallback cert ready", profile)
	}

	pools := make([]*profilePool, 0, len(profiles))
	poolByName := make(map[string]*profilePool, len(profiles))
	for _, profile := range profiles {
		profile = strings.TrimSpace(profile)
		if profile == "" {
			continue
		}
		p := newProfilePool(profile, certRoot, poolSize, maxAge)
		pools = append(pools, p)
		poolByName[profile] = p
	}

	addr := getenv("CLOAKER_CERTGEN_LISTEN", ":8090")
	log.Printf("certgen: managing %d profile(s), pool size %d/profile, fallback max age %s, self-heal sweep %s, hire endpoint %s",
		len(pools), poolSize, maxAge, tick, addr)

	var wg sync.WaitGroup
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
	go serveHireEndpoint(addr, poolByName, keys)

	// Primary refill is now event-driven, via /hire below -- cert_pool.lua
	// calls it the instant it retires a slot. This ticker is only a
	// self-heal sweep for anything that call missed (certgen restart,
	// dropped request, a slot never issued at startup), hence the longer
	// default tick than before.
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for range ticker.C {
		refillAll()
	}
}

// serveHireEndpoint is the event side of "cert-retire == queue cert-hire":
// cert_pool.lua calls POST /hire?profile=X&slot=N the moment it deletes a
// slot's files, and this mints the replacement right away instead of
// waiting for the next self-heal tick to notice the gap.
func serveHireEndpoint(addr string, pools map[string]*profilePool, keys []reusableKey) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hire", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		profile := r.URL.Query().Get("profile")
		slotStr := r.URL.Query().Get("slot")
		p, ok := pools[profile]
		if !ok {
			http.Error(w, "unknown profile", http.StatusNotFound)
			return
		}
		slot, err := strconv.Atoi(slotStr)
		if err != nil || slot < 1 {
			http.Error(w, "invalid slot", http.StatusBadRequest)
			return
		}
		if err := p.refillSlot(keys, slot); err != nil {
			log.Printf("certgen: hire endpoint: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Addr: addr, Handler: mux}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("certgen: hire endpoint server: %v", err)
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
