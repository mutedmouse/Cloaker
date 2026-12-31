// Cloaker egress gateway: header tracking, chaff, and key/value
// translation for outbound traffic -- the Go/client-side mirror of
// lua/cloaker/header_chaff.lua and lua/cloaker/header_translate.lua.
//
// The two nginx-side modules protect the real backend from having its
// required headers mangled while everything else gets chaffed/reordered,
// and let that backend nominate a header whose real name/value should
// never appear on the wire at all, round-tripping it back for whoever
// actually depends on it. Andrew asked for the identical treatment here,
// with the roles mirrored: the "backend" whose real headers must survive
// is the application behind Cloaker that's *using* this gateway as its
// outbound proxy (egress's client), and the "wire" side anything gets
// hidden/chaffed from is the real external destination this gateway
// connects out to -- i.e. "both directions: things we originated (the
// client application's own outbound request) and things we expect to
// receive (the destination's response, as that application expects it)."
//
// One real structural difference from the nginx side worth being
// explicit about: nginx's lua_shared_dict is cross-worker because
// OpenResty runs one independent Lua VM per worker *process*. This
// gateway is a single Go process (all connections share one address
// space via goroutines), so the value-translation store below is just an
// ordinary mutex-protected map -- no cross-process coordination needed.
package main

import (
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// --- Chaff pools -----------------------------------------------------
//
// Same two deliberately different categories as profiles.lua: a made-up
// name with a made-up value (beats "does an unexpected header exist"),
// and a real, plausible header name with a value no real client would
// ever send (beats "is this a plausible header name" without checking
// its content).

var chaffGarbageHeaders = []string{
	"X-Zqlm-Trace", "X-Orbital-Sync", "X-Fathom-Depth", "X-Quanta-Echo",
	"X-Harbor-Token", "X-Vellum-State", "X-Drift-Session", "X-Glyph-Seq",
}

var chaffLegitNames = []string{
	"X-Forwarded-For", "X-Real-IP", "X-Correlation-Id", "X-Amzn-Trace-Id",
	"X-Cache-Hits", "X-Served-By", "X-Backend-Server", "X-Runtime",
}

var chaffRidiculousValues = []string{
	"999.999.999.999", "-1", "undefined", "NaN", "0x00000000",
	"00000000-0000-0000-0000-000000000000", "{{7*7}}",
}

const chaffNameBytes = 12

// randomUnicodeCodepoint draws one random Unicode scalar value, excluding
// the same ranges as lua/cloaker/init.lua's random_codepoint and for the
// same reasons: C0 controls (<U+0020) and DEL (U+007F) risk being
// misread as control bytes by whatever parses the surrounding text; C1
// controls (U+0080-U+009F) are the same class of risk; surrogates
// (U+D800-U+DFFF) aren't valid standalone Unicode scalar values (UTF-16
// only uses them in pairs to reach beyond U+FFFF) and Go's string(rune)
// would silently substitute U+FFFD for one, which isn't "full Unicode
// support," it's a silent failure dressed up as one.
func randomUnicodeCodepoint() rune {
	for {
		cp := rune(rand.Intn(0x10FFFF-0x20+1) + 0x20)
		if cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) || (cp >= 0xD800 && cp <= 0xDFFF) {
			continue
		}
		return cp
	}
}

// randomUnicodeString returns a string of n Unicode codepoints (not n
// bytes -- Go encodes each rune as 1-4 UTF-8 bytes via string(rune)),
// drawn from the full scalar-value range up to what UTF-16 can represent
// via a surrogate pair (U+10FFFF) -- "full Unicode up to UTF-16," same
// as the Lua side's core.random_unicode_string. Go's own HTTP header
// value validator (httpguts.ValidHeaderFieldValue) only rejects bytes
// <0x20 or ==0x7F; every UTF-8 byte this produces is either plain ASCII
// or >=0x80, so it's accepted -- confirmed against the vendored stdlib
// source, not assumed, and confirmed again live (see
// docs/ARCHITECTURE.md).
func randomUnicodeString(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteRune(randomUnicodeCodepoint())
	}
	return b.String()
}

type headerPair struct {
	name  string
	value string
}

// --- Tracked headers ---------------------------------------------------

// trackedHeaders parses CLOAKER_EGRESS_TRACKED_HEADERS once -- header
// names (lowercased) this gateway must never drop, mutate, or use as a
// chaff name, same contract as lua/cloaker/header_chaff.lua's
// CLOAKER_TRACKED_HEADERS.
func trackedHeaders(destHost string) map[string]bool {
	set := map[string]bool{}
	raw := os.Getenv("CLOAKER_EGRESS_TRACKED_HEADERS")
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			set[strings.ToLower(name)] = true
		}
	}
	// Merge the application's own declarations (declarations.go),
	// global plus anything scoped to this destination (e.g. an API key
	// only this one known external API expects).
	decl := currentDeclarations()
	passthrough, _ := decl.forHost(destHost)
	for name := range passthrough {
		set[name] = true
	}
	// Chaff must never reuse a declared header's name or any wire name.
	for name := range decl.reserved {
		set[name] = true
	}
	return set
}

func headerChaffMax() int {
	if v := os.Getenv("CLOAKER_EGRESS_HEADER_CHAFF_MAX"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return 6
}

// generateChaff returns a random (0 to max) slate of chaff headers,
// drawn from both pools, skipping any name already in `tracked` or
// already generated in this call.
func generateChaff(tracked map[string]bool, max int) []headerPair {
	count := rand.Intn(max + 1)
	chosen := make([]headerPair, 0, count)
	used := map[string]bool{}
	attempts := 0
	for len(chosen) < count && attempts < count*10 {
		attempts++
		var name, value string
		if rand.Float64() > 0.5 {
			name = chaffGarbageHeaders[rand.Intn(len(chaffGarbageHeaders))]
			value = randomUnicodeString(chaffNameBytes)
		} else {
			name = chaffLegitNames[rand.Intn(len(chaffLegitNames))]
			value = chaffRidiculousValues[rand.Intn(len(chaffRidiculousValues))]
		}
		lname := strings.ToLower(name)
		if !used[lname] && !tracked[lname] {
			used[lname] = true
			chosen = append(chosen, headerPair{name: name, value: value})
		}
	}
	return chosen
}

func shuffleHeaders(pairs []headerPair) {
	rand.Shuffle(len(pairs), func(i, j int) { pairs[i], pairs[j] = pairs[j], pairs[i] })
}

// --- Key/value translation ("Babel" layer) ------------------------------

// headerTranslation mirrors profiles.lua's header_translations entries.
// Empty by default -- edit this slice (same "edit the data, not the
// proxy logic" convention as lua/cloaker/profiles.lua) to declare what a
// particular deployment's application actually needs translated.
//
// Example:
//
//	var egressHeaderTranslations = []headerTranslation{
//	    {realKey: "X-Api-Key", wireKeys: []string{"X-Session-Opaque", "X-Nonce-Ref"}},
//	    {realKey: "X-Trace-Token", valueMap: true},
//	}
type headerTranslation struct {
	realKey  string
	wireKeys []string
	valueMap bool
}

var egressHeaderTranslations = []headerTranslation{}

const valueTranslationTTL = 5 * time.Minute

// valueStore is the in-memory equivalent of lua/cloaker/header_translate.lua's
// ngx.shared.cloaker_header_values -- a single Go process has no cross-
// worker problem to solve, so a mutex-protected map is sufficient.
type valueStore struct {
	mu      sync.Mutex
	entries map[string]valueEntry
}

type valueEntry struct {
	real      string
	expiresAt time.Time
}

var sharedValueStore = &valueStore{entries: map[string]valueEntry{}}

func (s *valueStore) put(wireValue, realValue string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[wireValue] = valueEntry{real: realValue, expiresAt: time.Now().Add(valueTranslationTTL)}
}

// get looks up a possibly-expired entry, lazily evicting it if so. A
// single map scan per request at this traffic scale is a non-issue; see
// cert_pool.lua's own "simple over engineered" bias elsewhere in this
// project for the same tradeoff.
func (s *valueStore) get(wireValue string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[wireValue]
	if !ok {
		return "", false
	}
	if time.Now().After(entry.expiresAt) {
		delete(s.entries, wireValue)
		return "", false
	}
	return entry.real, true
}

func buildTranslationMaps(destHost string) (keyMap map[string]headerTranslation, reverseKeyMap map[string]string, valueKeys map[string]bool) {
	keyMap = map[string]headerTranslation{}
	reverseKeyMap = map[string]string{}
	valueKeys = map[string]bool{}
	_, scopedTranslations := currentDeclarations().forHost(destHost)
	entries := append([]headerTranslation{}, egressHeaderTranslations...)
	entries = append(entries, scopedTranslations...)
	for _, entry := range entries {
		rk := strings.ToLower(entry.realKey)
		if _, dup := keyMap[rk]; dup {
			continue // operator-set entry wins a conflict
		}
		if len(entry.wireKeys) > 0 {
			keyMap[rk] = entry
			for _, wk := range entry.wireKeys {
				reverseKeyMap[strings.ToLower(wk)] = entry.realKey
			}
		}
		if entry.valueMap {
			valueKeys[rk] = true
		}
	}
	return
}

// translateOutbound: real headers (the application's own, behind this
// gateway) -> wire form, for anything declared. Everything undeclared
// passes through unchanged.
func translateOutbound(headers []headerPair, destHost string) []headerPair {
	keyMap, _, valueKeys := buildTranslationMaps(destHost)
	out := make([]headerPair, 0, len(headers))
	for _, h := range headers {
		lname := strings.ToLower(h.name)
		name, value := h.name, h.value
		if entry, ok := keyMap[lname]; ok {
			name = entry.wireKeys[rand.Intn(len(entry.wireKeys))]
		}
		if valueKeys[lname] {
			wireValue := randomUnicodeString(24)
			sharedValueStore.put(wireValue, value)
			value = wireValue
		}
		out = append(out, headerPair{name: name, value: value})
	}
	return out
}

// translateInbound: wire-form headers (as received from the destination)
// -> real form, for anything recognized, before the application behind
// this gateway ever sees them.
func translateInbound(headers []headerPair, destHost string) []headerPair {
	_, reverseKeyMap, _ := buildTranslationMaps(destHost)
	out := make([]headerPair, 0, len(headers))
	for _, h := range headers {
		lname := strings.ToLower(h.name)
		name, value := h.name, h.value
		if real, ok := reverseKeyMap[lname]; ok {
			name = real
		}
		if real, ok := sharedValueStore.get(value); ok {
			value = real
		}
		out = append(out, headerPair{name: name, value: value})
	}
	return out
}

// --- http.Header <-> []headerPair helpers -------------------------------

func headerPairsFrom(h http.Header) []headerPair {
	out := make([]headerPair, 0, len(h))
	for name, values := range h {
		for _, v := range values {
			out = append(out, headerPair{name: name, value: v})
		}
	}
	return out
}

// applyHeaderPairs replaces h's managed headers with pairs, leaving any
// header in headersUntouched alone -- it was deliberately left out of
// pairs by filterHeaderPairs, so clearing it here too would delete it
// outright rather than leave it alone.
func applyHeaderPairs(h http.Header, pairs []headerPair) {
	for name := range h {
		if !headersUntouched[strings.ToLower(name)] {
			h.Del(name)
		}
	}
	for _, p := range pairs {
		h.Add(p.name, p.value)
	}
}

// headersUntouched: left completely alone by the chaff/reorder pass on
// both legs, same reasoning as proxy.lua's REQUEST_HEADERS_UNTOUCHED /
// RESPONSE_HEADERS_SKIP_SHUFFLE -- Go's http.Request/Response track
// framing (Host, Content-Length, chunking) via their own typed fields
// (req.Host, req.ContentLength, ...), not solely from the Header map;
// Write() regenerates these from those fields regardless of what's in
// Header, so clearing/reordering them here couldn't change the real
// framing and risks them disagreeing with whatever this pass puts back.
var headersUntouched = map[string]bool{
	"host":              true,
	"content-length":    true,
	"connection":        true,
	"transfer-encoding": true,
}

func filterHeaderPairs(pairs []headerPair) []headerPair {
	out := make([]headerPair, 0, len(pairs))
	for _, p := range pairs {
		if !headersUntouched[strings.ToLower(p.name)] {
			out = append(out, p)
		}
	}
	return out
}

func shuffleLines(lines []string) {
	rand.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
}
