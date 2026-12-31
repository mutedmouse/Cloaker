package main

import (
	"math/rand"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

// randomTTL picks the initial IP TTL for one outbound connection. The kernel
// default (64) is a fingerprint on its own, so each new connection starts
// from a common OS default (64 or 128) minus a few hops of jitter. The value
// is set before connect(), so the SYN itself carries it; it is never changed
// mid-connection. CLOAKER_EGRESS_TTL=keep leaves the kernel default alone, and
// a number (1-255) pins it.
func randomTTL() (int, bool) {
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
	if rand.Intn(2) == 0 {
		base = 128
	}
	return base - rand.Intn(8), true
}

// randomRcvBuf picks the receive buffer set before connect(). The kernel
// derives the SYN's advertised window and window-scale from it, so a random
// size here gives each connection its own window/scale pair. It is raised
// after the handshake (see dialMasked) so downloads are not throttled by the
// small startup value. CLOAKER_EGRESS_WINDOW=keep leaves the kernel's
// default alone.
func randomRcvBuf() (int, bool) {
	if os.Getenv("CLOAKER_EGRESS_WINDOW") == "keep" {
		return 0, false
	}
	sizes := []int{12 << 10, 24 << 10, 48 << 10, 96 << 10, 192 << 10, 384 << 10, 768 << 10, 4 << 20}
	return sizes[rand.Intn(len(sizes))], true
}

const postHandshakeRcvBuf = 4 << 20

// dialMasked opens a TCP connection whose initial TTL and SYN window/scale are
// randomized per call. Nothing changes mid-handshake: both are set before
// connect(). Once connected, the receive buffer is raised so throughput is not
// capped by the small startup buffer.
func dialMasked(addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	ttl, ttlOK := randomTTL()
	rcv, rcvOK := randomRcvBuf()
	d.Control = func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if ttlOK {
				if network == "tcp6" {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
				} else {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
				}
			}
			if serr == nil && rcvOK {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcv)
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
	if rcvOK {
		if tc, ok := conn.(*net.TCPConn); ok {
			if rc, e := tc.SyscallConn(); e == nil {
				rc.Control(func(fd uintptr) {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, postHandshakeRcvBuf)
				})
			}
		}
	}
	return conn, nil
}
