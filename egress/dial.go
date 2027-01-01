package main

import (
	"math/rand"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
)

// osProfile is the operating system one outbound connection presents. Its
// name decides the User-Agent platform and the initial TTL here, and (when the
// tcp-shape sidecar is running) the TCP option layout of the SYN. tosCode is a
// 6-bit marker carried in the SYN's DSCP field so the sidecar knows which
// layout to apply; the sidecar clears it again before the packet leaves.
type osProfile struct {
	ttlBase int
	tosCode int
}

var osProfiles = map[string]osProfile{
	"windows": {ttlBase: 128, tosCode: 1},
	"macos":   {ttlBase: 64, tosCode: 2},
	"linux":   {ttlBase: 64, tosCode: 0}, // the kernel's own option order is already Linux's
}

// osProfilesEnabled is opt-in (CLOAKER_EGRESS_OSPROFILE=on) because the DSCP
// marker would otherwise leak onto the wire when no sidecar is there to clear
// it.
func osProfilesEnabled() bool { return os.Getenv("CLOAKER_EGRESS_OSPROFILE") == "on" }

// pickOS chooses the OS the connection presents, constrained by the browser
// the ClientHello claims: Safari and iOS are Apple, Android is Linux, Chrome
// and Firefox can be anything. Returns "" when OS profiles are off.
func pickOS(id utls.ClientHelloID) string {
	if !osProfilesEnabled() {
		return ""
	}
	switch id.Client {
	case "Safari", "iOS":
		return "macos"
	case "Android":
		return "linux"
	}
	list := []string{"windows", "windows", "windows", "macos", "linux"}
	return list[rand.Intn(len(list))]
}

// randomTTL picks the initial IP TTL for one outbound connection. The kernel
// default (64) is a fingerprint on its own, so each new connection starts
// from a common OS default minus a few hops of jitter: 64 or 128 at random,
// or the chosen OS's own default when osName is set. The value is set before
// connect(), so the SYN itself carries it; it is never changed
// mid-connection. CLOAKER_EGRESS_TTL=keep leaves the kernel default alone, and
// a number (1-255) pins it.
func randomTTL(osName string) (int, bool) {
	switch v := os.Getenv("CLOAKER_EGRESS_TTL"); v {
	case "":
	case "keep":
		return 0, false
	default:
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 255 {
			return n, true
		}
	}
	base := 64
	if p, ok := osProfiles[osName]; ok {
		base = p.ttlBase
	} else if rand.Intn(2) == 0 {
		base = 128
	}
	return base - rand.Intn(8), true
}

// randomRcvBuf picks the receive buffer set before connect(). The kernel
// derives the SYN's advertised window and window-scale from it. With an OS
// profile the buffer is fixed at the largest the kernel allows, because real
// stacks advertise a near-constant window with a large scale; without one it
// is random. It is raised after the handshake (see dialMasked) so downloads
// are not throttled by a small startup value. CLOAKER_EGRESS_WINDOW=keep
// leaves the kernel's default alone.
func randomRcvBuf(osName string) (int, bool) {
	if os.Getenv("CLOAKER_EGRESS_WINDOW") == "keep" {
		return 0, false
	}
	if _, ok := osProfiles[osName]; ok {
		return postHandshakeRcvBuf, true
	}
	sizes := []int{12 << 10, 24 << 10, 48 << 10, 96 << 10, 192 << 10, 384 << 10, 768 << 10, 4 << 20}
	return sizes[rand.Intn(len(sizes))], true
}

const postHandshakeRcvBuf = 4 << 20

func setTOS(fd int, network string, tos int) error {
	if network == "tcp6" {
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, tos)
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, tos)
}

// dialMasked opens a TCP connection whose initial TTL and SYN window/scale are
// randomized per call (and, with an OS profile, shaped to that OS). Nothing
// changes mid-handshake: everything is set before connect(). Once connected,
// the receive buffer is raised and the DSCP marker is cleared.
func dialMasked(addr string, timeout time.Duration, osName string) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	ttl, ttlOK := randomTTL(osName)
	rcv, rcvOK := randomRcvBuf(osName)
	tosCode := osProfiles[osName].tosCode
	marked := osProfilesEnabled() && tosCode > 0
	network := "tcp4"
	d.Control = func(nw, address string, c syscall.RawConn) error {
		network = nw
		var serr error
		err := c.Control(func(fd uintptr) {
			if ttlOK {
				if nw == "tcp6" {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
				} else {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
				}
			}
			if serr == nil && rcvOK {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcv)
			}
			if serr == nil && marked {
				serr = setTOS(int(fd), nw, tosCode<<2)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok && (rcvOK || marked) {
		if rc, e := tc.SyscallConn(); e == nil {
			rc.Control(func(fd uintptr) {
				if rcvOK {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, postHandshakeRcvBuf)
				}
				if marked {
					setTOS(int(fd), network, 0)
				}
			})
		}
	}
	return conn, nil
}
