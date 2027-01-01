// Cloaker egress gateway.
//
// Cloaker's L7/L4 camouflage (the rest of this repo) covers *inbound*
// traffic to the protected app. JA4 is the other half of the JA4 family:
// it fingerprints a TLS **client's** ClientHello, which only matters for
// *outbound* connections Cloaker (or the app behind it) makes to other
// services. nginx's own OpenSSL client stack has one fixed, identifiable
// ClientHello shape -- running everything through it would be a stable
// "this is an nginx/OpenSSL-based proxy" tell on every single egress
// connection, regardless of how much the inbound side is camouflaged.
//
// This gateway fixes that by being a CONNECT-terminating forward proxy
// that does its own outbound TLS handshake using uTLS
// (github.com/refraction-networking/utls), picking a different real
// browser's exact ClientHello fingerprint (cipher list, extension order,
// GREASE placement, ALPN, ...) for every outbound connection -- see
// hellos.go for the pool. Whatever makes outbound calls through this
// gateway (HTTPS_PROXY pointed here) gets outbound JA4 rotation
// transparently, without its own TLS client needing to change at all.
//
// To terminate the CONNECT tunnel's inner TLS session ourselves (so we
// can re-originate the actual outbound handshake with uTLS instead of
// just blindly relaying the client's own TLS bytes, which would leave
// JA4 exactly as the client's original library set it), we sign a leaf
// certificate per destination host from a local CA (ca.go) -- whatever
// uses this gateway needs to trust that CA. This is the same "MITM your
// own egress" pattern transparent TLS-inspecting proxies use; here it's
// in service of rotating a fingerprint, not inspecting content, and nginx
// only ever sees the local plaintext.
package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	listenAddr := getenv("CLOAKER_EGRESS_LISTEN", ":8888")
	caCertPath := getenv("CLOAKER_EGRESS_CA_CERT", "/etc/cloaker/egress-ca/ca.crt")
	caKeyPath := getenv("CLOAKER_EGRESS_CA_KEY", "/etc/cloaker/egress-ca/ca.key")

	ca, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		log.Fatalf("egress gateway: failed to load/create CA: %v", err)
	}
	log.Printf("egress gateway: CA ready (%s)", caCertPath)

	server := &http.Server{
		Addr:              listenAddr,
		ReadHeaderTimeout: 30 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodConnect:
				handleConnect(ca, w, r)
			case r.URL.Path == "/ca.crt" && !r.URL.IsAbs():
				serveCACert(caCertPath, w)
			default:
				handlePlainForward(w, r)
			}
		}),
	}

	log.Printf("egress gateway: listening on %s (CONNECT -> uTLS-rotated outbound TLS; GET /ca.crt to fetch the trust anchor)", listenAddr)
	log.Fatal(server.ListenAndServe())
}

func serveCACert(caCertPath string, w http.ResponseWriter) {
	data, err := os.ReadFile(caCertPath)
	if err != nil {
		http.Error(w, "CA cert unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(data)
}

// handleConnect terminates the client's CONNECT tunnel with our own TLS
// (signing a leaf cert for the requested host on the fly), then for every
// HTTP request it reads off that inner session, opens a *fresh* outbound
// TLS connection to the real destination using a randomly chosen uTLS
// ClientHello fingerprint, relays the request, and relays the response
// back. A fresh outbound connection per request is a deliberate choice,
// not an oversight -- see the package doc comment in README.md's egress
// section for the tradeoff (more rotation points, some extra latency).
func handleConnect(ca *certAuthority, w http.ResponseWriter, r *http.Request) {
	targetHostPort := r.Host // CONNECT's request-target is host:port
	host := targetHostPort
	if h, _, err := net.SplitHostPort(targetHostPort); err == nil {
		host = h
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		log.Printf("egress gateway: hijack failed for %s: %v", targetHostPort, err)
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		log.Printf("egress gateway: failed to ack CONNECT for %s: %v", targetHostPort, err)
		return
	}

	tlsConfig := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := hello.ServerName
			if sni == "" {
				sni = host
			}
			return ca.leafFor(sni)
		},
	}
	innerConn := tls.Server(clientConn, tlsConfig)
	defer innerConn.Close()
	if err := innerConn.Handshake(); err != nil {
		log.Printf("egress gateway: inner TLS handshake failed for %s: %v", targetHostPort, err)
		return
	}

	reader := bufio.NewReader(innerConn)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				log.Printf("egress gateway: reading inner request for %s: %v", targetHostPort, err)
			}
			return
		}

		if err := relayOverFreshUTLSConn(req, host, targetHostPort, innerConn); err != nil {
			log.Printf("egress gateway: relaying %s %s to %s: %v", req.Method, req.URL.Path, targetHostPort, err)
			return
		}

		if req.Close {
			return
		}
	}
}

func relayOverFreshUTLSConn(req *http.Request, sniHost, targetHostPort string, clientSide io.Writer) error {
	helloID := randomBaseHello()
	osName := pickOS(helloID)
	rawConn, err := dialMasked(targetHostPort, 10*time.Second, osName)
	if err != nil {
		return err
	}
	defer rawConn.Close()

	uConn := utls.UClient(rawConn, &utls.Config{ServerName: sniHost}, utls.HelloCustom)
	defer uConn.Close()

	// This relay only speaks HTTP/1.1 (http.ReadRequest/req.Write/
	// http.ReadResponse), but the browser profiles offer h2 first in
	// their ALPN extension regardless of Config.NextProtos -- that field
	// is NOT consulted by uTLS's preset Hello IDs, confirmed by testing
	// against a real server (github.com) that happily negotiated h2 and
	// then rejected the HTTP/1.1 bytes we sent over what was now an
	// h2-only connection. The fix has to go one level deeper: fetch the
	// exact spec a given browser's ID would build, and patch just the
	// ALPN extension's protocol list in place, leaving every other
	// extension -- and the signature-algorithms shuffle below -- untouched.
	// Documented tradeoff: JA4's format string does embed the client's
	// first *offered* ALPN value, so this makes our outbound JA4 match
	// "this browser's fingerprint, but offering only http/1.1" rather
	// than a byte-perfect clone of what that browser sends when it also
	// offers h2 -- a real, if less common, client shape (HTTP/1.1-only
	// libraries that mimic a browser's TLS stack), not a fabricated one.
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		return err
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	// Multiplies the fingerprint space well past "one shape per browser
	// version": JA4 sorts the cipher list and the extension list before
	// hashing (by design, to stay stable despite GREASE/ordering noise in
	// real clients), but leaves signature algorithms in their original
	// order -- the one field where reordering alone genuinely changes the
	// JA4 hash. See hellos.go and docs/FINGERPRINTING.md for how this was
	// measured (both the hash actually changing and 0/99 handshake
	// failures across every base preset with this shuffle applied).
	shuffleSignatureAlgorithms(&spec)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return err
	}
	if err := uConn.Handshake(); err != nil {
		return err
	}
	log.Printf("egress gateway: outbound to %s via ClientHello profile %q (negotiated=%s)",
		targetHostPort, helloID.Client, uConn.ConnectionState().NegotiatedProtocol)

	// Requests arriving over the CONNECT tunnel are in origin-form
	// ("GET /path HTTP/1.1" + Host header); that's exactly what the real
	// destination expects, so just forward the request as-is -- after
	// tracked-header preservation, chaff, and key/value translation (see
	// header_policy.go): this is "things we originated," in the design's terms
	// framing, hidden/chaffed from the real destination's view.
	prepareOutbound(req, sniHost, helloID, osName)
	if err := writeRequestShuffled(uConn, req); err != nil {
		return err
	}

	resp, err := http.ReadResponse(bufio.NewReader(uConn), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// "Things we expect to receive" -- restore anything the destination
	// echoed back in wire form (a value this gateway minted on an
	// earlier leg, or a declared wire key name) before the application
	// behind this gateway ever sees it. No chaff added here: chaff
	// exists to vary what *we* present outbound, not what we receive.
	applyInboundHeaderPolicy(resp.Header, sniHost)

	return resp.Write(clientSide.(io.Writer))
}

// applyOutboundHeaderPolicy mutates h in place: tracked headers survive
// untouched, declared translations go real -> wire, a random chaff slate
// is added, and the whole combined set is reordered. See header_policy.go.
func applyOutboundHeaderPolicy(h http.Header, destHost string) {
	tracked := trackedHeaders(destHost)
	real := filterHeaderPairs(headerPairsFrom(h))
	translated := translateOutbound(real, destHost)
	chaff := generateChaff(tracked, headerChaffMax())
	combined := append(translated, chaff...)
	shuffleHeaders(combined)
	applyHeaderPairs(h, combined)
}

// applyInboundHeaderPolicy mutates h in place: declared translations go
// wire -> real. No chaff, no reordering -- this is the application
// behind the gateway receiving its own response, not wire-facing traffic.
func applyInboundHeaderPolicy(h http.Header, destHost string) {
	real := filterHeaderPairs(headerPairsFrom(h))
	translated := translateInbound(real, destHost)
	applyHeaderPairs(h, translated)
}

// handlePlainForward handles the plain-HTTP (non-CONNECT) forward-proxy
// case: an absolute-URI GET/POST/etc. straight to this gateway. No TLS is
// involved on the wire for the original request in this mode, so there's
// no JA4 to rotate here -- it exists only so this gateway can also act as
// an ordinary HTTP forward proxy for plaintext traffic without clients
// needing a second, different proxy for that case.
func handlePlainForward(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		http.Error(w, "this gateway only accepts CONNECT or absolute-URI forward-proxy requests", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}

	outReq := r.Clone(r.Context())
	removeHopByHopHeaders(outReq.Header)
	outReq.Header.Set("Connection", "close")
	hello := randomBaseHello()
	osName := pickOS(hello)
	prepareOutbound(outReq, host, hello, osName)

	conn, err := dialMasked(net.JoinHostPort(host, port), 10*time.Second, osName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer conn.Close()
	if err := writeRequestShuffled(conn, outReq); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	applyInboundHeaderPolicy(resp.Header, host)
	removeHopByHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

var hopByHopHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailers", "Transfer-Encoding", "Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	// Headers named in Connection are hop-by-hop too: read it before it is deleted.
	for _, f := range strings.Split(h.Get("Connection"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			h.Del(f)
		}
	}
	for _, header := range hopByHopHeaders {
		h.Del(header)
	}
}
