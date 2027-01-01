# PRX Scanner

A Go-based ProxyIP candidate checker for EdgeTunnel-style configurations.

## What it checks

For each candidate, PRX Scanner:

1. Resolves hostname inputs using Cloudflare DNS-over-HTTPS A, AAAA and TXT queries (TXT values may contain comma-separated candidates).
2. Opens a TCP connection to the candidate IP and port.
3. Performs a TLS handshake using the probe hostname as SNI and validates the certificate with Go's standard trusted-root and hostname checks.
4. Sends an HTTP request to the IPv4 and IPv6 probe endpoints and validates the JSON exit IP.
5. Reports reachability, timings, exit IP family, and available location/ASN metadata.

The default probe endpoints are `ipv4.090227.xyz` and `ipv6.090227.xyz`, matching the documented CF-Workers-CheckProxyIP behavior. This first Go implementation runs from the machine where the command is executed; its network vantage point is therefore not the same as a Cloudflare Worker. Results can differ by network and region.

## Requirements

- Go 1.23 or newer
- Outbound TCP access to candidate endpoints and HTTPS access to DNS/probe services

## Usage

```sh
go run ./cmd/prx-scanner 203.0.113.10:443 '[2001:db8::10]:443'
go run ./cmd/prx-scanner -input candidates.txt -concurrency 16 -timeout 10s
```

Input files accept one target per line. Blank lines and lines beginning with `#` are ignored. The program writes compact JSON Lines (one JSON object per candidate) to standard output; resolution errors are written to standard error.

Supported inputs:

- IPv4 or hostname (default port 443)
- IPv4/hostname with port (`host:port`)
- IPv6 (`2001:db8::1`, default port 443)
- IPv6 with port (`[2001:db8::1]:8443`)
- Hostnames containing `.tpNNNN.` to override the port

## Safety and scope

Only scan candidate addresses that you own or are authorized to test. Concurrency is bounded (1–256) to avoid accidental excessive connection volume. This tool performs connection checks only; it is not a general-purpose proxy, tunnel, or traffic relay.

## Development

```sh
go test ./...
go vet ./...
```
