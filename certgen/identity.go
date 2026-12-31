package main

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"fmt"
	mrand "math/rand"
	"math/big"
	"strings"
	"time"
)

// Randomized, realistic certificate identity. Nothing here may contain the
// word "cloaker" or any other constant: every field a scanner can read from
// a served cert (subject, issuer, serial, validity window, SAN shape) varies
// per issued certificate, drawn from independent pools so the combination
// space is large (names x TLDs x orgs x countries x issuers x lifetimes x
// key types x serial space). All values stay inside what every mainstream
// client accepts: sha256/sha384 signatures, RSA 2048/3072 and P-256/P-384
// keys, <= 398-day leaf lifetimes, serverAuth EKU, a SAN covering the name.

var (
	hostWords = []string{"mail", "app", "portal", "vpn", "git", "intranet", "api", "cdn", "login", "sso",
		"wiki", "files", "support", "shop", "billing", "status", "docs", "dev", "stage", "ops", "crm", "hr",
		"auth", "data", "static", "media", "secure", "gateway", "edge", "node", "web", "cloud", "mx", "relay"}
	domainStems = []string{"northgate", "bluepeak", "ironwood", "silverline", "redcliff", "harborview", "stonebridge",
		"oakridge", "brightwave", "greenfield", "lakeshore", "summit", "meridian", "pinecrest", "falconry", "cobaltix",
		"quartzon", "tidewater", "ambergate", "windmere", "ashford", "kestrel", "lumina", "granite", "novaterra",
		"clearbrook", "foxhollow", "copperfield", "riverbend", "highmark", "eastwind", "starling", "juniper", "alderwick"}
	tlds   = []string{"com", "net", "org", "io", "co", "cloud", "tech", "app", "dev", "biz", "info", "us", "uk", "de", "eu"}
	orgSfx = []string{"Ltd", "LLC", "Inc", "GmbH", "Corp", "Group", "Systems", "Holdings", "Partners", "Labs"}
	orgs   = []string{"Northgate", "Bluepeak", "Ironwood", "Silverline", "Redcliff", "Harborview", "Stonebridge",
		"Oakridge", "Brightwave", "Greenfield", "Lakeshore", "Summit", "Meridian", "Pinecrest", "Cobaltix", "Tidewater"}
	units     = []string{"IT", "Engineering", "Operations", "Web Services", "Infrastructure", "Platform", "Security"}
	countries = []string{"US", "GB", "DE", "FR", "NL", "SE", "CA", "AU", "IE", "CH", "ES", "IT", "JP", "SG"}
	states    = []string{"California", "Texas", "New York", "Washington", "Ontario", "Bavaria", "Ile-de-France", "England"}
	cities    = []string{"San Jose", "Austin", "Seattle", "Toronto", "Munich", "Paris", "London", "Dublin", "Amsterdam", "Zurich"}
	caWords   = []string{"Trust", "Secure", "Global", "Assured", "Certum", "Digital", "Identity", "Network", "Verity", "Sentinel"}
	lifetimes = []time.Duration{30, 60, 90, 120, 180, 270, 365, 397}
)

func pick(l []string) string { return l[mrand.Intn(len(l))] }

func randomDomain() string {
	return pick(domainStems) + pick([]string{"", "", "-" + pick(hostWords), pick(hostWords)}) + "." + pick(tlds)
}

// randomHostname: usually a real-looking subdomain of a made-up domain,
// sometimes a wildcard, sometimes (when the operator configured real names
// via CLOAKER_CERT_HOSTNAMES) a name or wildcard drawn from those.
func randomHostname() string {
	var dnsReal []string
	for _, h := range extraSANs {
		if !isIP(h) && h != "localhost" {
			dnsReal = append(dnsReal, h)
		}
	}
	if len(dnsReal) > 0 && mrand.Intn(2) == 0 {
		h := dnsReal[mrand.Intn(len(dnsReal))]
		if mrand.Intn(3) == 0 {
			if i := strings.Index(h, "."); i > 0 {
				return "*" + h[i:]
			}
		}
		return h
	}
	switch mrand.Intn(5) {
	case 0:
		return "*." + randomDomain()
	case 1:
		return randomDomain()
	default:
		return pick(hostWords) + "." + randomDomain()
	}
}

func isIP(s string) bool { return strings.Count(s, ".") == 3 && strings.Trim(s, "0123456789.") == "" || strings.Contains(s, ":") }

func randomSubject(cn string) pkix.Name {
	n := pkix.Name{CommonName: cn}
	if mrand.Intn(10) < 6 { // many real server certs carry only a CN
		n.Organization = []string{pick(orgs) + " " + pick(orgSfx)}
		n.Country = []string{pick(countries)}
		if mrand.Intn(2) == 0 {
			n.OrganizationalUnit = []string{pick(units)}
		}
		if mrand.Intn(2) == 0 {
			n.Province = []string{pick(states)}
			n.Locality = []string{pick(cities)}
		}
	}
	return n
}

// randomCAName: a plausible CA / intermediate name.
func randomCAName(kind string) pkix.Name {
	org := pick(orgs) + " " + pick(caWords) + " " + pick([]string{"Services", "Authority", "Networks", "Trust"})
	cn := org + " " + kind
	if kind != "Root CA" {
		cn = org + " " + pick([]string{"TLS", "Server", "Secure Site", "DV", "OV"}) + " CA " + pick([]string{"G1", "G2", "G3", "2023", "2024", "1A", "2B"})
	}
	return pkix.Name{CommonName: cn, Organization: []string{org}, Country: []string{pick(countries)}}
}

// randomSerial: 16 bytes (sometimes 20), positive, no leading zero byte.
func randomSerial() *big.Int {
	n := 16
	if mrand.Intn(4) == 0 {
		n = 20
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	b[0] = b[0]&0x7f | 0x40 // positive, full length
	return new(big.Int).SetBytes(b)
}

// validityWindow: an apparent lifetime from the common set, started some
// days (and odd seconds) ago so notBefore/notAfter are never round numbers.
func validityWindow() (time.Time, time.Time) {
	life := lifetimes[mrand.Intn(len(lifetimes))] * 24 * time.Hour
	age := time.Duration(mrand.Int63n(int64(life/3))) + time.Duration(mrand.Intn(3600))*time.Second
	nb := time.Now().Add(-age).Add(-time.Duration(mrand.Intn(86400)) * time.Second)
	return nb, nb.Add(life + time.Duration(mrand.Intn(86400))*time.Second)
}

func describeIdentity(cn string) string { return fmt.Sprintf("cn=%q", cn) }
