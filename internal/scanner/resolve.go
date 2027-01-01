package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const DefaultDOHEndpoint = "https://cloudflare-dns.com/dns-query"

type dnsAnswer struct {
	Type int    `json:"type"`
	Data string `json:"data"`
}

type dnsResponse struct {
	Status int         `json:"Status"`
	Answer []dnsAnswer `json:"Answer"`
}

// Resolve expands a target using Cloudflare DNS-over-HTTPS A, AAAA and TXT
// lookups, matching the reference checker's input-resolution behavior.
func Resolve(ctx context.Context, input string, endpoint string) ([]Target, error) {
	target, err := ParseTarget(input)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(target.Host); err == nil {
		return []Target{{Host: ip.String(), Port: target.Port}}, nil
	}
	if endpoint == "" {
		endpoint = DefaultDOHEndpoint
	}

	type answer struct {
		kind    int
		records []dnsAnswer
	}
	answers := make(chan answer, 3)
	for _, kind := range []int{1, 28, 16} {
		go func(kind int) {
			records, err := queryDNS(ctx, endpoint, target.Host, kind)
			if err != nil {
				answers <- answer{kind: kind}
				return
			}
			answers <- answer{kind: kind, records: records}
		}(kind)
	}

	seen := make(map[string]bool)
	var results []Target
	for i := 0; i < 3; i++ {
		got := <-answers
		for _, record := range got.records {
			switch got.kind {
			case 1, 28:
				ip, err := netip.ParseAddr(record.Data)
				if err != nil {
					continue
				}
				results = appendUnique(results, seen, Target{Host: ip.String(), Port: target.Port})
			case 16:
				value := strings.TrimSpace(strings.Trim(record.Data, `"`))
				for _, item := range strings.Split(value, ",") {
					item = strings.TrimSpace(strings.Trim(item, `"`))
					if item == "" {
						continue
					}
					candidate, err := ParseTarget(item)
					if err == nil {
						results = appendUnique(results, seen, candidate)
					}
				}
			}
		}
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("could not resolve %q to proxy IP candidates", target.Host)
	}
	return results, nil
}

func appendUnique(results []Target, seen map[string]bool, candidate Target) []Target {
	key := strings.ToLower(candidate.Address())
	if seen[key] {
		return results
	}
	seen[key] = true
	return append(results, candidate)
}

func queryDNS(ctx context.Context, endpoint, host string, kind int) ([]dnsAnswer, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid DNS-over-HTTPS endpoint")
	}
	query := parsed.Query()
	query.Set("name", host)
	query.Set("type", fmt.Sprint(kind))
	parsed.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")

	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS-over-HTTPS returned HTTP %d", response.StatusCode)
	}
	var payload dnsResponse
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Status != 0 {
		return nil, fmt.Errorf("DNS query failed with status %d", payload.Status)
	}
	return payload.Answer, nil
}
