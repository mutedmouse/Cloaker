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

// uaPlatform returns the platform token for a chosen OS profile, or a random
// one when osName is empty (no OS profile in use).
func uaPlatform(osName string, mac string) string {
	switch osName {
	case "windows":
		return "Windows NT 10.0; Win64; x64"
	case "macos":
		return mac
	case "linux":
		return "X11; Linux x86_64"
	}
	return pick([]string{"Windows NT 10.0; Win64; x64", mac, "X11; Linux x86_64"})
}

func chromeUA(major int, osName string) string {
	platform := uaPlatform(osName, "Macintosh; Intel Mac OS X 10_15_7")
	return fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.%d.%d Safari/537.36",
		platform, major, 4000+rand.Intn(3500), rand.Intn(200))
}

// userAgentFor builds a User-Agent consistent with the ClientHello family
// and version the gateway is about to present.
func userAgentFor(id utls.ClientHelloID) string { return userAgentForOS(id, "") }

// userAgentForOS is userAgentFor with the operating system fixed, so the
// User-Agent agrees with the TCP/IP fingerprint chosen for the same
// connection. An empty osName picks a platform at random.
func userAgentForOS(id utls.ClientHelloID, osName string) string {
	major := leadingInt(id.Version)
	switch id.Client {
	case "Firefox":
		platform := uaPlatform(osName, "Macintosh; Intel Mac OS X 10.15")
		return fmt.Sprintf("Mozilla/5.0 (%s; rv:%d.0) Gecko/20100101 Firefox/%d.0", platform, major, major)
	case "Edge":
		return fmt.Sprintf("%s Edg/%d.0.%d.%d", chromeUA(major, osName), major, 1000+rand.Intn(1500), rand.Intn(100))
	case "iOS":
		osv := strings.ReplaceAll(id.Version, ".", "_")
		return fmt.Sprintf("Mozilla/5.0 (iPhone; CPU iPhone OS %s like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Mobile/15E148 Safari/604.1", osv, id.Version)
	case "Safari":
		return fmt.Sprintf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Safari/605.1.15", id.Version)
	case "Android":
		return fmt.Sprintf("okhttp/4.%d.%d", 9+rand.Intn(4), rand.Intn(3))
	case "Chrome":
		return chromeUA(major, osName)
	}
	// 360 / QQ browsers and anything unknown: Chromium-based.
	return chromeUA(100+rand.Intn(34), osName)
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
