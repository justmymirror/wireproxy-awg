package wireproxy

import (
	"errors"
	"net"
	"os"
	"strings"
)

// redactName keeps the last two labels of a DNS name, so logs don't show
// which sites were visited.
func redactName(name string) string {
	trimmed := strings.TrimSuffix(name, ".")
	labels := strings.Split(trimmed, ".")
	if len(labels) <= 2 {
		return trimmed
	}
	return "***." + strings.Join(labels[len(labels)-2:], ".")
}

// redactHostPort keeps the port and the redacted host. IP hosts are dropped.
func redactHostPort(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "invalid"
	}
	if net.ParseIP(host) != nil {
		return net.JoinHostPort("ip", port)
	}
	return net.JoinHostPort(redactName(host), port)
}

// errReason names why a dial failed, since dial errors carry the destination.
func errReason(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	for _, r := range []struct{ match, reason string }{
		{"timeout", "timeout"},
		{"timed out", "timeout"},
		{"deadline exceeded", "timeout"},
		{"refused", "refused"},
		{"unreachable", "unreachable"},
		{"no route", "unreachable"},
		{"no a or aaaa", "no address"},
		{"no such host", "no address"},
		{"records", "no address"},
		{"reset", "reset"},
		{"canceled", "canceled"},
	} {
		if strings.Contains(msg, r.match) {
			return r.reason
		}
	}
	return "other"
}

// socksErr describes a SOCKS5 error without the destination go-socks5 puts in it.
func socksErr(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "failed to authenticate"):
		return "authentication failed"
	case strings.Contains(msg, "failed to resolve destination"):
		return "resolve failed: " + errReason(err)
	case strings.Contains(msg, "connect to"):
		return "connect failed: " + errReason(err)
	case strings.Contains(msg, "blocked by rules"):
		return "blocked by rules"
	}
	return msg
}
