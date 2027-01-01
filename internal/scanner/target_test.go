package scanner

import "testing"

func TestParseTarget(t *testing.T) {
	tests := []struct {
		input, host string
		port uint16
		wantErr bool
	}{
		{"192.0.2.1", "192.0.2.1", 443, false},
		{"192.0.2.1:8443", "192.0.2.1", 8443, false},
		{"[2001:db8::1]", "2001:db8::1", 443, false},
		{"[2001:db8::1]:9443", "2001:db8::1", 9443, false},
		{"proxy.example.com", "proxy.example.com", 443, false},
		{"edge.tp2053.example.com:443", "edge.tp2053.example.com", 2053, false},
		{"tp2053.example.com", "tp2053.example.com", 443, false},
		{"[not-an-ip]", "", 0, true},
		{"192.0.2.1:0", "", 0, true},
		{"2001:db8:::443", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseTarget(tt.input)
			if (err != nil) != tt.wantErr { t.Fatalf("error=%v, wantErr=%v", err, tt.wantErr) }
			if err == nil && (got.Host != tt.host || got.Port != tt.port) {
				t.Fatalf("got %+v, want host=%q port=%d", got, tt.host, tt.port)
			}
		})
	}
}

func TestAddressBracketsIPv6(t *testing.T) {
	got := (Target{Host: "2001:db8::1", Port: 443}).Address()
	if got != "[2001:db8::1]:443" { t.Fatalf("got %q", got) }
}
