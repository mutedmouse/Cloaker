// Cloaker egress gateway: application-declared camouflage policy -- the
// Go mirror of lua/cloaker/declarations.lua, reading the SAME manifest
// format (see that file's header for the schema and semantics).
//
// The application behind Cloaker declares which headers must pass
// through byte-identical and which may be masked on the wire. Here the
// manifest comes from a file only (CLOAKER_DECLARATIONS_FILE): the
// gateway has no listener of its own for declarations, so there is no
// network surface through which an external party could alter policy.
// The file is re-read when its mtime changes; an invalid file is
// rejected whole and the previous policy stays active.
//
// Declarations are merged with the env/profile config
// (CLOAKER_EGRESS_TRACKED_HEADERS, egressHeaderTranslations), never a
// replacement for it.
package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	declMaxHeaders   = 64
	declMaxWireNames = 32
	declMaxNameLen   = 128
)

// Headers whose framing semantics belong to the connection, not to
// application policy; masking them would break the transfer itself.
var declForbiddenMask = map[string]bool{
	"host": true, "connection": true, "content-length": true,
	"transfer-encoding": true, "keep-alive": true, "upgrade": true,
	"te": true, "trailer": true, "content-type": true,
	"content-encoding": true, "date": true, "server": true,
}

var headerTokenRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+\\-.^_`|~]+$")

func isHeaderToken(s string) bool {
	return len(s) > 0 && len(s) <= declMaxNameLen && headerTokenRE.MatchString(s)
}

type manifestHeader struct {
	Name      string   `json:"name"`
	Mode      string   `json:"mode"`
	WireNames []string `json:"wire_names"`
	MaskValue bool     `json:"mask_value"`
}

type manifestMeta struct {
	Passthrough []string `json:"passthrough"`
}

type manifest struct {
	Version int              `json:"version"`
	Headers []manifestHeader `json:"headers"`
	Meta    *manifestMeta    `json:"meta"`
	Pins    []string         `json:"pins"`
}

// declaredPolicy is the validated, derived form consumers read.
type declaredPolicy struct {
	passthrough  map[string]bool // lowercased names
	reserved     map[string]bool // declared + wire names, lowercased
	translations []headerTranslation
	pins         map[string]bool
}

func emptyPolicy() *declaredPolicy {
	return &declaredPolicy{
		passthrough: map[string]bool{},
		reserved:    map[string]bool{},
		pins:        map[string]bool{},
	}
}

// parseManifest validates raw manifest JSON. Pure; mirrors
// declarations.validate in Lua, including the wire-name collision rules.
func parseManifest(raw []byte) (*declaredPolicy, error) {
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("version: must be 1")
	}
	if len(m.Headers) > declMaxHeaders {
		return nil, fmt.Errorf("headers: at most %d", declMaxHeaders)
	}
	p := emptyPolicy()
	declared := map[string]bool{}
	for i, h := range m.Headers {
		at := fmt.Sprintf("headers[%d]", i+1)
		if !isHeaderToken(h.Name) {
			return nil, fmt.Errorf("%s.name: must be a valid header name", at)
		}
		ln := strings.ToLower(h.Name)
		if declared[ln] {
			return nil, fmt.Errorf("%s.name: declared twice: %s", at, h.Name)
		}
		declared[ln] = true
		p.reserved[ln] = true
		switch h.Mode {
		case "passthrough":
			if len(h.WireNames) > 0 || h.MaskValue {
				return nil, fmt.Errorf("%s: passthrough takes no wire_names or mask_value", at)
			}
			p.passthrough[ln] = true
		case "mask":
			if declForbiddenMask[ln] {
				return nil, fmt.Errorf("%s.name: %s cannot be masked (connection framing)", at, h.Name)
			}
			if h.WireNames != nil && (len(h.WireNames) == 0 || len(h.WireNames) > declMaxWireNames) {
				return nil, fmt.Errorf("%s.wire_names: must be 1..%d names", at, declMaxWireNames)
			}
			for j, w := range h.WireNames {
				if !isHeaderToken(w) || declForbiddenMask[strings.ToLower(w)] {
					return nil, fmt.Errorf("%s.wire_names[%d]: not a usable header name", at, j+1)
				}
			}
			p.translations = append(p.translations, headerTranslation{
				realKey: h.Name, wireKeys: h.WireNames, valueMap: h.MaskValue,
			})
		default:
			return nil, fmt.Errorf(`%s.mode: must be "passthrough" or "mask"`, at)
		}
	}
	owner := map[string]string{}
	for i := range p.translations {
		for _, w := range p.translations[i].wireKeys {
			lw := strings.ToLower(w)
			if declared[lw] {
				return nil, fmt.Errorf("wire name %s collides with a declared header", w)
			}
			if o, ok := owner[lw]; ok && o != p.translations[i].realKey {
				return nil, fmt.Errorf("wire name %s is shared by two headers", w)
			}
			owner[lw] = p.translations[i].realKey
		}
	}
	// Mask entries with no wire_names get a generated pool, held in
	// memory for this process (single-process gateway, so no sharing).
	for i := range p.translations {
		t := &p.translations[i]
		for len(t.wireKeys) == 0 {
			for len(t.wireKeys) < 8 {
				w := "X-" + randomAlnum(3+rand.Intn(7))
				if !declared[strings.ToLower(w)] && owner[strings.ToLower(w)] == "" {
					owner[strings.ToLower(w)] = t.realKey
					t.wireKeys = append(t.wireKeys, w)
				}
			}
		}
		for _, w := range t.wireKeys {
			p.reserved[strings.ToLower(w)] = true
		}
	}
	if m.Meta != nil {
		for _, n := range m.Meta.Passthrough {
			if n == "" || len(n) > declMaxNameLen {
				return nil, fmt.Errorf("meta.passthrough: names must be 1..%d chars", declMaxNameLen)
			}
		}
	}
	for _, pin := range m.Pins {
		switch pin {
		case "server", "user_agent", "title":
			p.pins[pin] = true
		default:
			return nil, fmt.Errorf("pins: unknown facet %q", pin)
		}
	}
	if p.pins["server"] {
		p.passthrough["server"] = true
	}
	return p, nil
}

func randomAlnum(n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}

var declState = struct {
	sync.Mutex
	path    string
	mtime   time.Time
	size    int64
	policy  *declaredPolicy
	checked time.Time
}{policy: emptyPolicy()}

// currentDeclarations returns the active policy, re-reading
// CLOAKER_DECLARATIONS_FILE when its mtime/size changed (stat at most
// once per second). Any failure keeps the previous policy.
func currentDeclarations() *declaredPolicy {
	declState.Lock()
	defer declState.Unlock()
	path := os.Getenv("CLOAKER_DECLARATIONS_FILE")
	if path == "" {
		declState.path, declState.policy = "", emptyPolicy()
		return declState.policy
	}
	if path == declState.path && time.Since(declState.checked) < time.Second {
		return declState.policy
	}
	declState.checked = time.Now()
	st, err := os.Stat(path)
	if err != nil {
		return declState.policy
	}
	if path == declState.path && st.ModTime().Equal(declState.mtime) && st.Size() == declState.size {
		return declState.policy
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return declState.policy
	}
	policy, err := parseManifest(raw)
	declState.path, declState.mtime, declState.size = path, st.ModTime(), st.Size()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cloaker egress: rejected declarations %s: %v\n", path, err)
		return declState.policy
	}
	declState.policy = policy
	return policy
}
