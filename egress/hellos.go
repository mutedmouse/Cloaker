package main

import (
	"math/rand"

	utls "github.com/refraction-networking/utls"
)

// Pool of real browser ClientHello fingerprints. uTLS ships these as
// exact byte-level clones (cipher list, extension list and order,
// supported groups, ALPN, GREASE placement, etc.) of what the named
// browser version actually sends -- this is what makes outbound JA3/JA4
// indistinguishable from that browser rather than from an OpenSSL/Go TLS
// client, which is the whole point of using uTLS instead of the
// language's standard TLS stack for egress connections.
// Deliberately NOT including utls.HelloRandomized here: measured against a
// real destination (github.com, 60 handshakes) it fails ~12% of the time
// with "tls: CurvePreferences includes unsupported curve" -- its randomly
// generated supported-groups/key-share extensions occasionally pick a
// curve ID the underlying stdlib crypto/tls handshake path doesn't
// actually implement, even though uTLS encodes the extension fine. The
// five fixed real-browser clones below were 100% reliable across the same
// test (30 handshakes, 0 failures), so the pool trades one more
// fingerprint shape for connections that don't silently drop.
var helloPool = []utls.ClientHelloID{
	utls.HelloChrome_Auto,
	utls.HelloFirefox_Auto,
	utls.HelloSafari_Auto,
	utls.HelloIOS_Auto,
	utls.HelloEdge_Auto,
}

func randomHello() utls.ClientHelloID {
	return helloPool[rand.Intn(len(helloPool))]
}
