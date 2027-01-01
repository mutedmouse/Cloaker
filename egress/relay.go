package main

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// proxyOnlyHeaders describe the client-to-proxy hop, not the destination.
var proxyOnlyHeaders = []string{"Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate"}

func stripProxyHeaders(h http.Header) {
	for _, n := range proxyOnlyHeaders {
		h.Del(n)
	}
}

// writeRequestShuffled serializes req like req.Write but with the header
// lines in random order. Go's own writer emits Host and User-Agent first
// and sorts the rest alphabetically, so a shuffle done on the http.Header
// map never reaches the wire.
func writeRequestShuffled(w io.Writer, req *http.Request) error {
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		return err
	}
	raw := buf.Bytes()
	sep := bytes.Index(raw, []byte("\r\n\r\n"))
	if sep < 0 {
		_, err := w.Write(raw)
		return err
	}
	lines := strings.Split(string(raw[:sep]), "\r\n")
	head, headers := lines[0], lines[1:]
	shuffleLines(headers)
	var out bytes.Buffer
	out.WriteString(head)
	for _, l := range headers {
		out.WriteString("\r\n")
		out.WriteString(l)
	}
	out.Write(raw[sep:])
	_, err := w.Write(out.Bytes())
	return err
}

// prepareOutbound applies everything the destination should not see from
// the client behind the gateway: proxy-hop headers, the client's own
// User-Agent (unless declared to stay), and the declared header policy.
func prepareOutbound(req *http.Request, destHost string, hello utls.ClientHelloID, osName string) {
	stripProxyHeaders(req.Header)
	if rotateUserAgent(destHost) {
		req.Header.Set("User-Agent", userAgentForOS(hello, osName))
	}
	applyOutboundHeaderPolicy(req.Header, destHost)
	req.RequestURI = ""
}
