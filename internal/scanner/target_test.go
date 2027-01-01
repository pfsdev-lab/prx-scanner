package scanner

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests:=[]struct{input,host string;port uint16;wantErr bool}{
		{"192.0.2.1","192.0.2.1",443,false},{"192.0.2.1:8443","192.0.2.1",8443,false},
		{"[2001:db8::1]","2001:db8::1",443,false},{"[2001:db8::1]:9443","2001:db8::1",9443,false},
		{"proxy.example.com","proxy.example.com",443,false},{"edge.tp2053.example.com:443","edge.tp2053.example.com",2053,false},
		{"tp2053.example.com","tp2053.example.com",443,false},{"[not-an-ip]","",0,true},
		{"192.0.2.1:0","",0,true},{"2001:db8:::443","",0,true},
	}
	for _,tt:=range tests{t.Run(tt.input,func(t *testing.T){got,err:=ParseTarget(tt.input);if (err!=nil)!=tt.wantErr{t.Fatalf("err=%v",err)};if err==nil&&(got.Host!=tt.host||got.Port!=tt.port){t.Fatalf("got %+v",got)}})}
}
func TestAddressBracketsIPv6(t *testing.T){if got:=(Target{Host:"2001:db8::1",Port:443}).Address();got!="[2001:db8::1]:443"{t.Fatalf("got %q",got)}}
func TestResolveUsesDoHRecordsInReferenceOrder(t *testing.T){
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){switch r.URL.Query().Get("type"){
	case "1":_,_=w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.10"}]}`))
	case "28":_,_=w.Write([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8::10"}]}`))
	case "16":_,_=w.Write([]byte(`{"Status":0,"Answer":[{"type":16,"data":"192.0.2.11:8443,192.0.2.12:443"}]}`))
	}}));defer server.Close()
	got,err:=Resolve(context.Background(),"proxy.example.com",server.URL);if err!=nil{t.Fatal(err)}
	want:=[]string{"192.0.2.11:8443","192.0.2.12:443","192.0.2.10:443","[2001:db8::10]:443"}
	if len(got)!=len(want){t.Fatalf("got %d targets: %+v",len(got),got)};for i,v:=range want{if got[i].Address()!=v{t.Fatalf("index %d: got %s want %s",i,got[i].Address(),v)}}
}
func TestNormalizeTXT(t *testing.T){if got:=normalizeTXT(`"192.0.2.1:443,192.0.2.2:8443"`);got!="192.0.2.1:443,192.0.2.2:8443"{t.Fatalf("got %q",got)}}
func TestMatchProbeCertificate(t *testing.T){
	tests:=[]struct{host,cn string;sans []string;wantErr bool}{
		{"ipv4.090227.xyz","",[]string{"ipv4.090227.xyz"},false},{"ipv4.090227.xyz","",[]string{"*.090227.xyz"},false},
		{"a.b.090227.xyz","",[]string{"*.090227.xyz"},true},{"ipv4.090227.xyz","ipv4.090227.xyz",nil,false},
		{"ipv4.090227.xyz","other.example",nil,true},{"ipv4.090227.xyz","",nil,false},
	}
	for _,tt:=range tests{t.Run(tt.host+"/"+tt.cn,func(t *testing.T){err:=matchProbeCertificate(&x509.Certificate{DNSNames:tt.sans,Subject:pkix.Name{CommonName:tt.cn}},tt.host);if (err!=nil)!=tt.wantErr{t.Fatalf("err=%v wantErr=%v",err,tt.wantErr)}})}
}
