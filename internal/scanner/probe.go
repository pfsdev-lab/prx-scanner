package scanner

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type Probe struct{ Name, Host, Path string }

var DefaultProbes = []Probe{
	{Name:"ipv4", Host:"ipv4.090227.xyz", Path:"/"},
	{Name:"ipv6", Host:"ipv6.090227.xyz", Path:"/"},
}

type ExitInfo struct {
	IP string `json:"ip"`
	IPType string `json:"ipType,omitempty"`
	Colo string `json:"colo,omitempty"`
	ASN string `json:"asn,omitempty"`
	ASOrganization string `json:"asOrganization,omitempty"`
	Country string `json:"country,omitempty"`
	City string `json:"city,omitempty"`
	Loc string `json:"loc,omitempty"`
}

type ProbeResult struct {
	OK bool `json:"ok"`
	ConnectMS int64 `json:"connect_ms,omitempty"`
	TLSMS int64 `json:"tls_ms,omitempty"`
	HTTPMS int64 `json:"http_ms,omitempty"`
	StatusCode int `json:"status_code,omitempty"`
	Error string `json:"error,omitempty"`
	Exit *ExitInfo `json:"exit,omitempty"`
}

type Result struct {
	Candidate string `json:"candidate"`
	Success bool `json:"success"`
	ProxyIP string `json:"proxyIP"`
	PortRemote uint16 `json:"portRemote"`
	InferredStack string `json:"inferred_stack"`
	SupportsIPv4 bool `json:"supports_ipv4"`
	SupportsIPv6 bool `json:"supports_ipv6"`
	DualStack bool `json:"dual_stack"`
	ResponseTime int64 `json:"responseTime"`
	Timestamp time.Time `json:"timeStamp"`
	ProbeResults map[string]ProbeResult `json:"probe_results"`
}

type Config struct {
	Timeout time.Duration
	ReadLimit int64
	Probes []Probe
}

func DefaultConfig() Config {
	return Config{Timeout:10*time.Second, ReadLimit:64*1024, Probes:DefaultProbes}
}

func Check(ctx context.Context, target Target, cfg Config) Result {
	if cfg.Timeout <= 0 { cfg.Timeout = 10*time.Second }
	if cfg.ReadLimit <= 0 { cfg.ReadLimit = 64*1024 }
	if len(cfg.Probes) == 0 { cfg.Probes = DefaultProbes }
	result := Result{Candidate:target.Address(), ProxyIP:target.Host, PortRemote:target.Port,
		Timestamp:time.Now().UTC(), ProbeResults:make(map[string]ProbeResult)}
	var total int64
	for _, probe := range cfg.Probes {
		pr := checkOne(ctx,target,probe,cfg)
		result.ProbeResults[probe.Name] = pr
		total += pr.ConnectMS
		family := exitFamily(pr.Exit)
		if pr.OK && probe.Name=="ipv4" && family=="ipv4" { result.SupportsIPv4=true }
		if pr.OK && probe.Name=="ipv6" && family=="ipv6" { result.SupportsIPv6=true }
		result.Success = result.Success || pr.OK
	}
	// Match the reference: failed probes contribute zero and the sum is averaged
	// across the configured probe count, rounded upward.
	if len(cfg.Probes)>0 { result.ResponseTime=(total+int64(len(cfg.Probes))-1)/int64(len(cfg.Probes)) }
	switch {
	case result.SupportsIPv4 && result.SupportsIPv6: result.InferredStack="dual_stack"
	case result.SupportsIPv4: result.InferredStack="ipv4_only"
	case result.SupportsIPv6: result.InferredStack="ipv6_only"
	default: result.InferredStack="unknown"
	}
	result.DualStack=result.InferredStack=="dual_stack"
	return result
}

func checkOne(ctx context.Context,target Target,probe Probe,cfg Config) ProbeResult {
	out:=ProbeResult{}
	ctx,cancel:=context.WithTimeout(ctx,cfg.Timeout*3)
	defer cancel()
	start:=time.Now()
	conn,err:=(&net.Dialer{Timeout:cfg.Timeout}).DialContext(ctx,"tcp",target.Address())
	if err!=nil { out.Error="tcp connect: "+err.Error(); return out }
	out.ConnectMS=time.Since(start).Milliseconds()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))

	start=time.Now()
	tlsConn:=tls.Client(conn,&tls.Config{
		ServerName:probe.Host,MinVersion:tls.VersionTLS12,InsecureSkipVerify:true,
		// The reference ignores trust and validity, but rejects an obvious
		// mismatch between the leaf certificate name and the probe SNI.
		VerifyConnection:func(state tls.ConnectionState) error {
			if len(state.PeerCertificates)==0 { return fmt.Errorf("server did not provide a certificate") }
			return matchProbeCertificate(state.PeerCertificates[0],probe.Host)
		},
	})
	if err:=tlsConn.HandshakeContext(ctx);err!=nil { out.Error="tls handshake: "+err.Error(); return out }
	out.TLSMS=time.Since(start).Milliseconds()
	_ = tlsConn.SetDeadline(time.Now().Add(cfg.Timeout))

	start=time.Now()
	request:="GET "+probe.Path+" HTTP/1.1\r\nHost: "+probe.Host+"\r\nAccept: application/json, text/plain, */*\r\nAccept-Language: en-US,en;q=0.9\r\nUser-Agent: prx-scanner/0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	if _,err:=io.WriteString(tlsConn,request);err!=nil { out.Error="http write: "+err.Error(); return out }
	reader:=bufio.NewReader(io.LimitReader(tlsConn,cfg.ReadLimit))
	response,err:=http.ReadResponse(reader,&http.Request{Method:http.MethodGet})
	if err!=nil { out.Error="http response: "+err.Error(); return out }
	defer response.Body.Close()
	out.HTTPMS=time.Since(start).Milliseconds()
	out.StatusCode=response.StatusCode
	if response.StatusCode!=http.StatusOK { out.Error=fmt.Sprintf("unexpected status: %d",response.StatusCode); return out }

	body,err:=io.ReadAll(io.LimitReader(response.Body,cfg.ReadLimit+1))
	if err!=nil { out.Error="read response: "+err.Error(); return out }
	if int64(len(body))>cfg.ReadLimit { out.Error="probe response exceeds read limit"; return out }
	var payload struct {
		IP string `json:"ip"`
		IPAddress string `json:"ipAddress"`
		IPType string `json:"ipType"`
		Colo string `json:"colo"`
		ASN json.RawMessage `json:"asn"`
		ASOrganization string `json:"asOrganization"`
		Country string `json:"country"`
		City string `json:"city"`
		Loc string `json:"loc"`
	}
	if err:=json.Unmarshal(body,&payload);err!=nil { out.Error="invalid json response: "+err.Error(); return out }
	if payload.IP=="" { payload.IP=payload.IPAddress }
	if _,err:=netip.ParseAddr(payload.IP);err!=nil { out.Error="probe json missing valid exit ip"; return out }
	asn:=strings.Trim(string(payload.ASN),`"`)
	if asn=="null" { asn="" }
	out.Exit=&ExitInfo{IP:payload.IP,IPType:strings.ToLower(payload.IPType),Colo:payload.Colo,
		ASN:asn,ASOrganization:payload.ASOrganization,Country:payload.Country,City:payload.City,Loc:payload.Loc}
	if out.Exit.IPType=="" { out.Exit.IPType=exitFamily(out.Exit) }
	out.OK=true
	return out
}

func matchProbeCertificate(cert *x509.Certificate,host string) error {
	if cert==nil { return nil }
	if cert.VerifyHostname(host)==nil { return nil }
	// Go intentionally ignores legacy Common Name matching. The reference
	// retains it when the certificate has no DNS SAN entries.
	if len(cert.DNSNames)==0 && cert.Subject.CommonName!="" && legacyNameMatch(host,cert.Subject.CommonName) {
		return nil
	}
	// Match the reference's permissive behavior when no usable name exists.
	if len(cert.DNSNames)==0 && cert.Subject.CommonName=="" { return nil }
	return fmt.Errorf("certificate name does not match %s",host)
}

func legacyNameMatch(host,pattern string) bool {
	host=strings.ToLower(strings.TrimSuffix(host,"."))
	pattern=strings.ToLower(strings.TrimSuffix(pattern,"."))
	if host==pattern { return true }
	if !strings.HasPrefix(pattern,"*.") { return false }
	suffix:=pattern[1:]
	if !strings.HasSuffix(host,suffix) { return false }
	label:=strings.TrimSuffix(host,suffix)
	return label!="" && !strings.Contains(label,".")
}

func exitFamily(exit *ExitInfo) string {
	if exit==nil { return "" }
	if exit.IPType=="ipv4" || exit.IPType=="ipv6" { return exit.IPType }
	ip,err:=netip.ParseAddr(exit.IP)
	if err!=nil { return "" }
	if ip.Is4() { return "ipv4" }
	return "ipv6"
}
