package scanner

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Resolve expands a target into IP candidates using DNS A/AAAA and TXT data.
func Resolve(ctx context.Context, input string, resolver *net.Resolver) ([]Target, error) {
	target, err := ParseTarget(input)
	if err != nil { return nil, err }
	if ip, err := netip.ParseAddr(target.Host); err == nil {
		return []Target{{Host: ip.String(), Port: target.Port}}, nil
	}
	if resolver == nil { resolver = net.DefaultResolver }

	type answer struct { targets []Target }
	answers := make(chan answer, 2)
	go func() {
		ips, err := resolver.LookupIPAddr(ctx, target.Host)
		if err != nil { answers <- answer{}; return }
		var out []Target
		for _, ip := range ips { out = append(out, Target{Host: ip.IP.String(), Port: target.Port}) }
		answers <- answer{targets: out}
	}()
	go func() {
		txts, err := resolver.LookupTXT(ctx, target.Host)
		if err != nil { answers <- answer{}; return }
		var out []Target
		for _, record := range txts {
			for _, item := range strings.Split(strings.Trim(record, `"`), ",") {
				item = strings.TrimSpace(item)
				if item == "" { continue }
				candidate, parseErr := ParseTarget(item)
				if parseErr == nil { out = append(out, candidate) }
			}
		}
		answers <- answer{targets: out}
	}()

	seen := make(map[string]bool)
	var results []Target
	for i := 0; i < 2; i++ {
		for _, candidate := range (<-answers).targets {
			key := strings.ToLower(candidate.Address())
			if !seen[key] { seen[key] = true; results = append(results, candidate) }
		}
	}
	if len(results) == 0 { return nil, fmt.Errorf("could not resolve %q to proxy IP candidates", target.Host) }
	return results, nil
}
