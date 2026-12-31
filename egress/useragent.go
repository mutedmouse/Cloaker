package main

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// A client behind the gateway (wget, curl, a script) announces its own
// User-Agent, which would sit next to a browser-shaped TLS handshake and
// contradict it. When the gateway presents a Chrome ClientHello, the
// User-Agent must read as that same browser at that version.

func leadingInt(s string) int {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}

func pick(list []string) string { return list[rand.Intn(len(list))] }

func chromeUA(major int) string {
	platform := pick([]string{
		"Windows NT 10.0; Win64; x64",
		"Macintosh; Intel Mac OS X 10_15_7",
		"X11; Linux x86_64",
	})
	return fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.%d.%d Safari/537.36",
		platform, major, 4000+rand.Intn(3500), rand.Intn(200))
}

// userAgentFor builds a User-Agent consistent with the ClientHello family
// and version the gateway is about to present.
func userAgentFor(id utls.ClientHelloID) string {
	major := leadingInt(id.Version)
	switch id.Client {
	case "Firefox":
		platform := pick([]string{
			"Windows NT 10.0; Win64; x64",
			"Macintosh; Intel Mac OS X 10.15",
			"X11; Linux x86_64",
		})
		return fmt.Sprintf("Mozilla/5.0 (%s; rv:%d.0) Gecko/20100101 Firefox/%d.0", platform, major, major)
	case "Edge":
		return fmt.Sprintf("%s Edg/%d.0.%d.%d", chromeUA(major), major, 1000+rand.Intn(1500), rand.Intn(100))
	case "iOS":
		osv := strings.ReplaceAll(id.Version, ".", "_")
		return fmt.Sprintf("Mozilla/5.0 (iPhone; CPU iPhone OS %s like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Mobile/15E148 Safari/604.1", osv, id.Version)
	case "Safari":
		return fmt.Sprintf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Safari/605.1.15", id.Version)
	case "Android":
		return fmt.Sprintf("okhttp/4.%d.%d", 9+rand.Intn(4), rand.Intn(3))
	case "Chrome":
		return chromeUA(major)
	}
	// 360 / QQ browsers and anything unknown: Chromium-based.
	return chromeUA(100 + rand.Intn(34))
}

// rotateUserAgent reports whether the client's own User-Agent should be
// replaced for this destination. It stays untouched when the application
// pinned user_agent, declared the header passthrough for this host, or the
// operator set CLOAKER_EGRESS_UA=keep.
func rotateUserAgent(destHost string) bool {
	if strings.EqualFold(os.Getenv("CLOAKER_EGRESS_UA"), "keep") {
		return false
	}
	if currentDeclarations().pins["user_agent"] {
		return false
	}
	return !trackedHeaders(destHost)["user-agent"]
}
