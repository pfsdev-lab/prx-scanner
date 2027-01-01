package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const DefaultDOHEndpoint = "https://cloudflare-dns.com/dns-query"

type dnsAnswer struct { Type int `json:"type"`; Data string `json:"data"` }
type dnsResponse struct { Status int `json:"Status"`; Answer []dnsAnswer `json:"Answer"` }

// Resolve expands a hostname in deterministic TXT, A, AAAA order.
func Resolve(ctx context.Context,input,endpoint string)([]Target,error){
	target,err:=ParseTarget(input);if err!=nil{return nil,err}
	if ip,err:=netip.ParseAddr(target.Host);err==nil{return []Target{{Host:ip.String(),Port:target.Port}},nil}
	if endpoint==""{endpoint=DefaultDOHEndpoint}
	type answer struct{records []dnsAnswer}
	kinds:=[]int{16,1,28};channels:=make([]chan answer,len(kinds))
	for i,kind:=range kinds{channels[i]=make(chan answer,1);go func(ch chan answer,qtype int){records,e:=queryDNS(ctx,endpoint,target.Host,qtype);if e!=nil{ch<-answer{};return};ch<-answer{records}}(channels[i],kind)}
	seen:=map[string]bool{};var results []Target
	for i,kind:=range kinds{got:=<-channels[i];for _,record:=range got.records{if record.Type!=0&&record.Type!=kind{continue};switch kind{
		case 1,28: ip,e:=netip.ParseAddr(record.Data);if e==nil{results=appendUnique(results,seen,Target{Host:ip.String(),Port:target.Port})}
		case 16: for _,item:=range strings.Split(normalizeTXT(record.Data),","){item=strings.TrimSpace(item);if item==""{continue};candidate,e:=ParseTarget(item);if e==nil{results=appendUnique(results,seen,candidate)}}
	}}}
	if len(results)==0{return nil,fmt.Errorf("could not resolve %q to proxy IP candidates",target.Host)}
	return results,nil
}

func normalizeTXT(value string)string{value=strings.TrimSpace(value);if len(value)>=2&&value[0]=='"'&&value[len(value)-1]=='"'{value=value[1:len(value)-1]};return strings.ReplaceAll(value,`\\"`,`"`)}
func appendUnique(results []Target,seen map[string]bool,candidate Target)[]Target{key:=strings.ToLower(candidate.Address());if seen[key]{return results};seen[key]=true;return append(results,candidate)}

func queryDNS(ctx context.Context,endpoint,host string,kind int)([]dnsAnswer,error){
	parsed,err:=url.Parse(endpoint);if err!=nil||(parsed.Scheme!="https"&&parsed.Scheme!="http")||parsed.Host==""{return nil,fmt.Errorf("invalid DNS-over-HTTPS endpoint")}
	query:=parsed.Query();query.Set("name",host);query.Set("type",fmt.Sprint(kind));parsed.RawQuery=query.Encode()
	req,err:=http.NewRequestWithContext(ctx,http.MethodGet,parsed.String(),nil);if err!=nil{return nil,err};req.Header.Set("Accept","application/dns-json")
	client:=&http.Client{Timeout:5*time.Second};response,err:=client.Do(req);if err!=nil{return nil,err};defer response.Body.Close()
	if response.StatusCode!=http.StatusOK{return nil,fmt.Errorf("DNS-over-HTTPS returned HTTP %d",response.StatusCode)}
	body,err:=io.ReadAll(io.LimitReader(response.Body,256*1024+1));if err!=nil{return nil,err};if len(body)>256*1024{return nil,fmt.Errorf("DNS response exceeds size limit")}
	var payload dnsResponse;if err:=json.Unmarshal(body,&payload);err!=nil{return nil,err};if payload.Status!=0{return nil,fmt.Errorf("DNS query failed with status %d",payload.Status)}
	return payload.Answer,nil
}
