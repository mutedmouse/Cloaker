package main

import (
	"net/http"
	"testing"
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
		applyOutboundHeaderPolicy(h)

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
	applyOutboundHeaderPolicy(out)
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
	applyInboundHeaderPolicy(in)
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
	applyOutboundHeaderPolicy(out)
	wireValue := out.Get("X-Trace-Token")
	if wireValue == "" || wireValue == "real-trace-abc123" {
		t.Fatalf("expected a minted wire value, got %q", wireValue)
	}

	// Inbound: destination echoes that exact wire value back -> must
	// resolve to the real value before the application sees it.
	in := http.Header{}
	in.Set("X-Trace-Token", wireValue)
	applyInboundHeaderPolicy(in)
	if got := in.Get("X-Trace-Token"); got != "real-trace-abc123" {
		t.Fatalf("wire value did not translate back to real value: got %q", got)
	}
}

func TestNoTranslationsIsNoOp(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")

	h := http.Header{}
	h.Set("X-Custom", "untouched")
	applyOutboundHeaderPolicy(h)
	if got := h.Get("X-Custom"); got != "untouched" {
		t.Fatalf("header changed with no translations declared and chaff disabled: got %q", got)
	}
}

func TestUntouchedHeadersNeverRebuilt(t *testing.T) {
	resetHeaderPolicyState()
	t.Setenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX", "0")

	h := http.Header{}
	h.Set("Host", "example.com")
	h.Set("Content-Length", "42")
	applyOutboundHeaderPolicy(h)
	if h.Get("Host") != "example.com" || h.Get("Content-Length") != "42" {
		t.Fatalf("untouched headers were altered: %v", h)
	}
}
