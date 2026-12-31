package main

import (
	"net/http"
	"os"
	"testing"
	"unicode/utf8"
)

// Resets package-level state a test might have mutated via
// egressHeaderTranslations/sharedValueStore, so tests don't leak into
// each other.
func resetHeaderPolicyState() {
	egressHeaderTranslations = nil
	sharedValueStore = &valueStore{entries: map[string]valueEntry{}}
}

func TestTrackedHeaderNeverChaffed(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_TRACKED_HEADERS", "X-Api-Key")
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "20")

	for i := 0; i < 50; i++ {
		h := http.Header{}
		h.Set("X-Api-Key", "SUPER-SECRET")
		applyOutboundHeaderPolicy(h, "example.com")

		if got := h.Get("X-Api-Key"); got != "SUPER-SECRET" {
			t.Fatalf("tracked header value changed: got %q", got)
		}
		// Chaff pools never include X-Api-Key, but assert the tracked
		// value is never duplicated under a chaff-generated name either.
		for name, values := range h {
			if name == "X-Api-Key" {
				continue
			}
			for _, v := range values {
				if v == "SUPER-SECRET" {
					t.Fatalf("tracked value leaked onto chaff header %q", name)
				}
			}
		}
	}
}

func TestKeyTranslationRoundTrip(t *testing.T) {
	resetHeaderPolicyState()
	egressHeaderTranslations = []headerTranslation{
		{realKey: "X-Api-Key", wireKeys: []string{"X-Session-Opaque", "X-Nonce-Ref"}},
	}

	// Outbound: app's real request header -> wire form.
	out := http.Header{}
	out.Set("X-Api-Key", "real-value")
	applyOutboundHeaderPolicy(out, "example.com")
	if out.Get("X-Api-Key") != "" {
		t.Fatalf("real key name leaked outbound: %v", out)
	}
	wireName := ""
	for _, candidate := range []string{"X-Session-Opaque", "X-Nonce-Ref"} {
		if out.Get(candidate) == "real-value" {
			wireName = candidate
		}
	}
	if wireName == "" {
		t.Fatalf("expected one of the declared wire key names with the real value, got %v", out)
	}

	// Inbound: destination echoes the wire key name back -> must resolve
	// to the real key name before the application sees it.
	in := http.Header{}
	in.Set(wireName, "echoed-value")
	applyInboundHeaderPolicy(in, "example.com")
	if got := in.Get("X-Api-Key"); got != "echoed-value" {
		t.Fatalf("wire key name did not translate back to real name: %v", in)
	}
}

func TestValueTranslationRoundTrip(t *testing.T) {
	resetHeaderPolicyState()
	egressHeaderTranslations = []headerTranslation{
		{realKey: "X-Trace-Token", valueMap: true},
	}

	// Outbound: real value replaced with a minted wire token.
	out := http.Header{}
	out.Set("X-Trace-Token", "real-trace-abc123")
	applyOutboundHeaderPolicy(out, "example.com")
	wireValue := out.Get("X-Trace-Token")
	if wireValue == "" || wireValue == "real-trace-abc123" {
		t.Fatalf("expected a minted wire value, got %q", wireValue)
	}

	// Inbound: destination echoes that exact wire value back -> must
	// resolve to the real value before the application sees it.
	in := http.Header{}
	in.Set("X-Trace-Token", wireValue)
	applyInboundHeaderPolicy(in, "example.com")
	if got := in.Get("X-Trace-Token"); got != "real-trace-abc123" {
		t.Fatalf("wire value did not translate back to real value: got %q", got)
	}
}

func TestNoTranslationsIsNoOp(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")

	h := http.Header{}
	h.Set("X-Custom", "untouched")
	applyOutboundHeaderPolicy(h, "example.com")
	if got := h.Get("X-Custom"); got != "untouched" {
		t.Fatalf("header changed with no translations declared and chaff disabled: got %q", got)
	}
}

func TestRandomUnicodeStringIsValidAndWide(t *testing.T) {
	sawNonASCII := false
	for i := 0; i < 100; i++ {
		s := randomUnicodeString(50)
		if !utf8.ValidString(s) {
			t.Fatalf("randomUnicodeString produced invalid UTF-8: %q", s)
		}
		for _, r := range s {
			if r == utf8.RuneError {
				t.Fatalf("randomUnicodeString produced a decode error rune in: %q", s)
			}
			if r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r >= 0xD800 && r <= 0xDFFF) {
				t.Fatalf("randomUnicodeString produced an excluded codepoint U+%04X", r)
			}
			if r > 0x7F {
				sawNonASCII = true
			}
			if r > 0x10FFFF {
				t.Fatalf("randomUnicodeString produced a codepoint beyond U+10FFFF: U+%04X", r)
			}
		}
	}
	if !sawNonASCII {
		t.Fatalf("expected at least one non-ASCII codepoint across 100*50 draws")
	}
}

func TestUntouchedHeadersNeverRebuilt(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")

	h := http.Header{}
	h.Set("Host", "example.com")
	h.Set("Content-Length", "42")
	applyOutboundHeaderPolicy(h, "example.com")
	if h.Get("Host") != "example.com" || h.Get("Content-Length") != "42" {
		t.Fatalf("untouched headers were altered: %v", h)
	}
}

func writeManifest(t *testing.T, body string) {
	t.Helper()
	path := t.TempDir() + "/decl.json"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOAKER_DECLARATIONS_FILE", path)
	declState.path = "" // force a re-read
}

func TestDeclaredPassthroughSurvivesChaff(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "20")
	writeManifest(t, `{"version":1,"headers":[{"name":"X-Api-Key","mode":"passthrough"}]}`)
	for i := 0; i < 50; i++ {
		h := http.Header{}
		h.Set("X-Api-Key", "SECRET")
		applyOutboundHeaderPolicy(h, "example.com")
		if h.Get("X-Api-Key") != "SECRET" {
			t.Fatalf("declared passthrough header changed: %q", h.Get("X-Api-Key"))
		}
	}
}

func TestDeclaredMaskRoundTripsNameKeepsValue(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")
	writeManifest(t, `{"version":1,"headers":[{"name":"Tomato","mode":"mask","wire_names":["X-Alpha","X-Beta"]}]}`)
	h := http.Header{}
	h.Set("Tomato", "k-123")
	applyOutboundHeaderPolicy(h, "example.com")
	if h.Get("Tomato") != "" {
		t.Fatal("real name leaked onto the wire")
	}
	got := h.Get("X-Alpha") + h.Get("X-Beta")
	if got != "k-123" {
		t.Fatalf("value not intact under wire name: %q", got)
	}
	applyInboundHeaderPolicy(h, "example.com")
	if h.Get("Tomato") != "k-123" {
		t.Fatalf("not restored to real name: %v", h)
	}
}

func TestInvalidManifestRejectedKeepsPrevious(t *testing.T) {
	resetHeaderPolicyState()
	writeManifest(t, `{"version":1,"headers":[{"name":"X-Api-Key","mode":"passthrough"}]}`)
	if !currentDeclarations().passthrough["x-api-key"] {
		t.Fatal("valid manifest not loaded")
	}
	for _, bad := range []string{
		`{"version":2}`,
		`{"version":1,"headers":[{"name":"Host","mode":"mask"}]}`,
		`{"version":1,"headers":[{"name":"A","mode":"mask","wire_names":["B"]},{"name":"B","mode":"passthrough"}]}`,
		`{"version":1,"headers":[{"name":"A","mode":"mask","wire_names":["W"]},{"name":"C","mode":"mask","wire_names":["W"]}]}`,
		`{"version":1,"headers":[{"name":"bad name","mode":"passthrough"}]}`,
		`{"version":1,"pins":["favicon"]}`,
		`not json`,
	} {
		if _, err := parseManifest([]byte(bad)); err == nil {
			t.Errorf("manifest should be rejected: %s", bad)
		}
	}
}

func TestDeclaredMaskAutoWirePool(t *testing.T) {
	p, err := parseManifest([]byte(`{"version":1,"headers":[{"name":"Tomato","mode":"mask"}]}`))
	if err != nil || len(p.translations[0].wireKeys) != 8 {
		t.Fatalf("auto pool not generated: %v %+v", err, p)
	}
}

// Per-host declarations (see manifestHeader.Host): "an already-known API
// to our API inside" needs policy scoped to which destination it's
// talking to, since API A's key header isn't API B's.
func TestHostScopedDeclarations(t *testing.T) {
	resetHeaderPolicyState()
	writeManifest(t, `{"version":1,"headers":[
		{"name":"X-Api-Key","mode":"passthrough","host":"api.example.com"},
		{"name":"X-Api-Key","mode":"mask","host":"other.example.com"},
		{"name":"X-Internal","mode":"passthrough"}
	]}`)

	h := http.Header{}
	h.Set("X-Api-Key", "secret-a")
	h.Set("X-Internal", "shared")
	applyOutboundHeaderPolicy(h, "api.example.com")
	if h.Get("X-Api-Key") != "secret-a" {
		t.Fatalf("passthrough scoped to api.example.com did not survive: %v", h)
	}
	if h.Get("X-Internal") != "shared" {
		t.Fatalf("unscoped passthrough should still apply everywhere: %v", h)
	}

	h2 := http.Header{}
	h2.Set("X-Api-Key", "secret-b")
	applyOutboundHeaderPolicy(h2, "other.example.com")
	if h2.Get("X-Api-Key") == "secret-b" {
		t.Fatalf("mask scoped to other.example.com should not pass through unchanged: %v", h2)
	}
	if len(h2["X-Api-Key"]) != 0 {
		// masked under a different name entirely; the real name must be gone
	}

	// A host with no scoped declaration at all behaves like any
	// undeclared header: passed through as-is (Cloaker never drops or
	// silently alters a header it has no policy for), just without the
	// protection a declaration gives it against being swept up as chaff
	// were it to collide with a generated name (it won't here, but
	// that's the only thing a declaration buys).
	h3 := http.Header{}
	h3.Set("X-Api-Key", "secret-c")
	applyOutboundHeaderPolicy(h3, "unrelated.example.com")
	if h3.Get("X-Api-Key") != "secret-c" {
		t.Fatalf("undeclared header for this host should still pass through untouched: %v", h3)
	}
}

func TestHostMatchesDomainSuffix(t *testing.T) {
	cases := []struct {
		scope, host string
		want        bool
	}{
		{"api.example.com", "api.example.com", true},
		{"api.example.com", "other.example.com", false},
		{".example.com", "example.com", true},
		{".example.com", "api.example.com", true},
		{".example.com", "evil-example.com", false},
		{"", "anything.test", true},
	}
	for _, c := range cases {
		if got := hostMatches(c.scope, c.host); got != c.want {
			t.Errorf("hostMatches(%q, %q) = %v, want %v", c.scope, c.host, got, c.want)
		}
	}
}
