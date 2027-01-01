package main

import (
	"bufio"
	"bytes"
	"net/http"
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestUserAgentMatchesHelloFamily(t *testing.T) {
	cases := map[string][]string{
		"Chrome":  {"Chrome/", "AppleWebKit"},
		"Firefox": {"Firefox/", "Gecko/20100101"},
		"Edge":    {"Edg/", "Chrome/"},
		"iOS":     {"iPhone", "Mobile/"},
		"Safari":  {"Safari/605", "Version/"},
		"Android": {"okhttp/"},
	}
	for _, id := range basePool {
		for i := 0; i < 20; i++ {
			ua := userAgentFor(id)
			if strings.Contains(ua, "Wget") || strings.Contains(ua, "curl") {
				t.Fatalf("%v produced tool UA %q", id, ua)
			}
			for _, want := range cases[id.Client] {
				if !strings.Contains(ua, want) {
					t.Fatalf("%v UA %q lacks %q", id, ua, want)
				}
			}
		}
	}
	if ua := userAgentFor(utls.HelloChrome_133); !strings.Contains(ua, "Chrome/133.0.") {
		t.Fatalf("Chrome 133 hello must claim Chrome 133, got %q", ua)
	}
	if ua := userAgentFor(utls.HelloFirefox_120); !strings.Contains(ua, "Firefox/120.0") {
		t.Fatalf("Firefox 120 hello must claim Firefox 120, got %q", ua)
	}
}

func TestPrepareOutboundMasksClientAndKeepsDeclared(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")
	writeManifest(t, `{"version":1,"headers":[{"name":"X-My-Client","mode":"passthrough"}]}`)

	req, _ := http.NewRequest("GET", "https://example.com/x", nil)
	req.Header.Set("User-Agent", "Wget/1.21.4")
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	req.Header.Set("X-My-Client", "laptop-7")
	prepareOutbound(req, "example.com", utls.HelloChrome_133, "")

	if req.Header.Get("Proxy-Connection") != "" {
		t.Fatal("proxy-hop header reached the destination")
	}
	if ua := req.Header.Get("User-Agent"); !strings.Contains(ua, "Chrome/133") {
		t.Fatalf("UA not rotated to match hello: %q", ua)
	}
	if req.Header.Get("X-My-Client") != "laptop-7" {
		t.Fatal("declared client header changed")
	}
}

func TestUserAgentKeptWhenPinnedOrDeclared(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")
	for name, manifest := range map[string]string{
		"pin":         `{"version":1,"pins":["user_agent"]}`,
		"passthrough": `{"version":1,"headers":[{"name":"User-Agent","mode":"passthrough","host":"example.com"}]}`,
	} {
		writeManifest(t, manifest)
		req, _ := http.NewRequest("GET", "https://example.com/x", nil)
		req.Header.Set("User-Agent", "MyClient/9")
		prepareOutbound(req, "example.com", utls.HelloChrome_133, "")
		if req.Header.Get("User-Agent") != "MyClient/9" {
			t.Fatalf("%s: UA rewritten: %q", name, req.Header.Get("User-Agent"))
		}
	}
	writeManifest(t, `{"version":1}`)
	t.Setenv("CLOAKER_EGRESS_UA", "keep")
	req, _ := http.NewRequest("GET", "https://example.com/x", nil)
	req.Header.Set("User-Agent", "MyClient/9")
	prepareOutbound(req, "example.com", utls.HelloChrome_133, "")
	if req.Header.Get("User-Agent") != "MyClient/9" {
		t.Fatal("CLOAKER_EGRESS_UA=keep ignored")
	}
}

func TestShuffledWriteIsValidAndVaries(t *testing.T) {
	orders := map[string]bool{}
	for i := 0; i < 40; i++ {
		req, _ := http.NewRequest("POST", "http://example.com/p?q=1", strings.NewReader("hello=world"))
		for _, h := range []string{"A", "B", "C", "D", "E"} {
			req.Header.Set("X-"+h, "v"+h)
		}
		var buf bytes.Buffer
		if err := writeRequestShuffled(&buf, req); err != nil {
			t.Fatal(err)
		}
		got, err := http.ReadRequest(bufioReader(buf.Bytes()))
		if err != nil {
			t.Fatalf("shuffled request unparsable: %v\n%s", err, buf.String())
		}
		if got.Method != "POST" || got.URL.RequestURI() != "/p?q=1" || got.Header.Get("X-C") != "vC" {
			t.Fatalf("request changed: %+v", got)
		}
		b := new(bytes.Buffer)
		b.ReadFrom(got.Body)
		if b.String() != "hello=world" {
			t.Fatalf("body changed: %q", b.String())
		}
		orders[strings.SplitN(buf.String(), "\r\n\r\n", 2)[0]] = true
	}
	if len(orders) < 10 {
		t.Fatalf("header order barely varies: %d distinct", len(orders))
	}
}

func bufioReader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }

func TestRandomTTLRangeAndOverrides(t *testing.T) {
	t.Setenv("CLOAKER_EGRESS_TTL", "")
	seen := map[int]bool{}
	for i := 0; i < 400; i++ {
		ttl, ok := randomTTL("")
		if !ok || !((ttl >= 57 && ttl <= 64) || (ttl >= 121 && ttl <= 128)) {
			t.Fatalf("ttl %d (ok=%v) outside expected ranges", ttl, ok)
		}
		seen[ttl] = true
	}
	if len(seen) < 8 {
		t.Fatalf("only %d distinct TTLs in 400 draws", len(seen))
	}
	t.Setenv("CLOAKER_EGRESS_TTL", "keep")
	if _, ok := randomTTL(""); ok {
		t.Fatal("keep should leave the kernel default")
	}
	t.Setenv("CLOAKER_EGRESS_TTL", "77")
	if ttl, ok := randomTTL(""); !ok || ttl != 77 {
		t.Fatalf("pin failed: %d %v", ttl, ok)
	}
}

func TestOSProfileKeepsUserAgentTTLAndMarkerTogether(t *testing.T) {
	t.Setenv("CLOAKER_EGRESS_OSPROFILE", "on")
	t.Setenv("CLOAKER_EGRESS_TTL", "")
	for i := 0; i < 200; i++ {
		id := randomBaseHello()
		name := pickOS(id)
		if name == "" {
			t.Fatal("profiles enabled but no OS picked")
		}
		ua := userAgentForOS(id, name)
		switch name {
		case "windows":
			if strings.Contains(ua, "Macintosh") || strings.Contains(ua, "X11") {
				t.Fatalf("windows profile with UA %q", ua)
			}
		case "macos":
			if strings.Contains(ua, "Windows") || strings.Contains(ua, "X11") {
				t.Fatalf("macos profile with UA %q", ua)
			}
		case "linux":
			if strings.Contains(ua, "Windows") || strings.Contains(ua, "Macintosh") {
				t.Fatalf("linux profile with UA %q", ua)
			}
		}
		if (id.Client == "Safari" || id.Client == "iOS") && name != "macos" {
			t.Fatalf("%s hello got %s", id.Client, name)
		}
		ttl, _ := randomTTL(name)
		base := osProfiles[name].ttlBase
		if ttl > base || ttl < base-7 {
			t.Fatalf("%s ttl %d outside %d-7..%d", name, ttl, base, base)
		}
	}
	t.Setenv("CLOAKER_EGRESS_OSPROFILE", "")
	if pickOS(utls.HelloChrome_133) != "" {
		t.Fatal("profiles should be off by default")
	}
}
