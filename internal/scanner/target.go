package scanner

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const DefaultPort = 443

type Target struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

// ParseTarget accepts IPv4, IPv6, hostnames, and explicit host:port forms.
func ParseTarget(input string) (Target, error) {
	value := strings.TrimSpace(input)
	if value == "" { return Target{}, fmt.Errorf("empty target") }
	if i := strings.IndexByte(value, '#'); i >= 0 { value = strings.TrimSpace(value[:i]) }
	if value == "" { return Target{}, fmt.Errorf("empty target") }

	host, port := value, uint16(DefaultPort)
	if strings.HasPrefix(value, "[") {
		parsedHost, parsedPort, err := net.SplitHostPort(value)
		if err != nil {
			if !strings.HasSuffix(value, "]") { return Target{}, fmt.Errorf("invalid bracketed target %q", input) }
			parsedHost = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		} else {
			host = parsedHost
			port, err = parsePort(parsedPort)
			if err != nil { return Target{}, err }
		}
		if _, err := netip.ParseAddr(parsedHost); err != nil { return Target{}, fmt.Errorf("brackets are only valid for IPv6 literals") }
		host = parsedHost
	} else if ip, err := netip.ParseAddr(value); err == nil && ip.Is6() {
		host = ip.String()
	} else if strings.Count(value, ":") == 1 {
		parsedHost, parsedPort, err := net.SplitHostPort(value)
		if err != nil { return Target{}, fmt.Errorf("invalid host:port %q", input) }
		host = parsedHost
		port, err = parsePort(parsedPort)
		if err != nil { return Target{}, err }
	} else if strings.Contains(value, ":") {
		return Target{}, fmt.Errorf("IPv6 with a port must use [address]:port")
	}

	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" { return Target{}, fmt.Errorf("missing host") }
	if strings.ContainsAny(host, " \t\r\n/\\") { return Target{}, fmt.Errorf("invalid host %q", host) }

	parts := strings.Split(strings.ToLower(host), ".")
	for i, part := range parts {
		if i > 0 && i < len(parts)-1 && strings.HasPrefix(part, "tp") && len(part) > 2 {
			if n, err := strconv.Atoi(part[2:]); err == nil && n >= 1 && n <= 65535 { port = uint16(n) }
		}
	}
	return Target{Host: host, Port: port}, nil
}

func parsePort(raw string) (uint16, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 { return 0, fmt.Errorf("port must be between 1 and 65535") }
	return uint16(n), nil
}

func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}
