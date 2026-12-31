package main

import (
	"math/rand"

	utls "github.com/refraction-networking/utls"
)

// Base pool: every real browser/version ClientHello preset uTLS ships
// (cipher list, extension list and order, supported groups, ALPN, GREASE
// placement, etc. all exact byte-level clones of what that browser
// version actually sends), filtered down to the ones that are actually
// reliable. Measured live against a real destination (github.com, 5
// handshakes each):
//
//   - 33/38 presets were 100% reliable.
//   - The 4 Chrome "_PSK" presets (and Chrome_115_PQ_PSK) fail every time
//     with "tls: empty psk detected" -- uTLS's own PSK presets model what
//     Chrome sends on a *resumed* TLS 1.3 connection, which requires a
//     real prior session ticket from this exact destination; there's
//     nothing to resume on a fresh connection, so they're correctly
//     excluded rather than worked around.
//   - Hello360_7_5 fails the handshake outright (an old/incompatible
//     profile per uTLS's own comments) and is excluded too.
//   - utls.HelloRandomized (not part of this catalog at all -- it's a
//     separate "generate something plausible" mode) was tested earlier
//     and dropped for the same reason: ~12% failure rate from picking an
//     unsupported curve. Nothing here carries that risk, since every
//     entry below is one of uTLS's own fixed, pre-validated presets.
var basePool = []utls.ClientHelloID{
	utls.HelloFirefox_55, utls.HelloFirefox_56, utls.HelloFirefox_63, utls.HelloFirefox_65,
	utls.HelloFirefox_99, utls.HelloFirefox_102, utls.HelloFirefox_105, utls.HelloFirefox_120,

	utls.HelloChrome_58, utls.HelloChrome_62, utls.HelloChrome_70, utls.HelloChrome_72,
	utls.HelloChrome_83, utls.HelloChrome_87, utls.HelloChrome_96, utls.HelloChrome_100,
	utls.HelloChrome_102, utls.HelloChrome_106_Shuffle, utls.HelloChrome_120, utls.HelloChrome_131,
	utls.HelloChrome_133, utls.HelloChrome_115_PQ, utls.HelloChrome_120_PQ,

	utls.HelloIOS_11_1, utls.HelloIOS_12_1, utls.HelloIOS_13, utls.HelloIOS_14,

	utls.HelloAndroid_11_OkHttp,

	utls.HelloEdge_85, utls.HelloEdge_106,

	utls.HelloSafari_16_0,

	utls.Hello360_11_0,

	utls.HelloQQ_11_1,
}

func randomBaseHello() utls.ClientHelloID {
	return basePool[rand.Intn(len(basePool))]
}

// shuffleSignatureAlgorithms reorders (never adds, removes, or
// substitutes) the values in a spec's signature_algorithms extension.
// This is the one field in a ClientHello that genuinely multiplies the
// outbound fingerprint space beyond "one fixed shape per browser
// version": JA4 deliberately SORTS the cipher list and extension list
// before hashing (specifically to stay stable across GREASE/ordering
// noise), but it does NOT sort signature algorithms -- so permuting their
// order, alone among everything else in the ClientHello, changes the
// actual JA4 hash. 33 base presets times up to ~11! (≈40 million)
// orderings of an 11-entry signature-algorithms list is, for any
// practical purpose, unlimited -- see docs/FINGERPRINTING.md for how this
// was verified (both that it actually changes the JA4_c hash, computed
// directly, and that reordering causes zero handshake failures across
// all 33 base presets).
//
// Safety mirrors the JA4T TCP-option reordering in tcpfp/: every value
// used is already one of the real browser's own signature-algorithm
// values, proven to work by the base preset itself -- this only changes
// which order they're listed in, never the set.
func shuffleSignatureAlgorithms(spec *utls.ClientHelloSpec) {
	for _, ext := range spec.Extensions {
		if sa, ok := ext.(*utls.SignatureAlgorithmsExtension); ok {
			algs := sa.SupportedSignatureAlgorithms
			rand.Shuffle(len(algs), func(i, j int) { algs[i], algs[j] = algs[j], algs[i] })
		}
	}
}
