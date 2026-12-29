package masque

import (
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestNFMasqueAutoHTTP2Config(t *testing.T) {
	valid := option.MASQUEOutboundOptions{AutoHTTP2:true, Credentials:&option.MASQUEStaticCredentials{},
		Address:"192.0.2.1",Port:443,HTTP2Address:"192.0.2.2",HTTP2Port:8443}
	if err:=validateAutoHTTP2(valid);err!=nil{t.Fatal(err)}
	if got:=autoHTTP2Endpoint(valid);got==nil||got.String()!="192.0.2.2:8443"{t.Fatal("wrong fallback endpoint")}
	for name,mutate:=range map[string]func(*option.MASQUEOutboundOptions){
		"manual":func(o *option.MASQUEOutboundOptions){o.AutoHTTP2=false},
		"manual_h2":func(o *option.MASQUEOutboundOptions){o.UseHTTP2=true},
		"profile":func(o *option.MASQUEOutboundOptions){o.Credentials=nil},
		"system":func(o *option.MASQUEOutboundOptions){o.System=true},
		"l4":func(o *option.MASQUEOutboundOptions){o.UseL4Proxy=true},
		"missing_endpoint":func(o *option.MASQUEOutboundOptions){o.HTTP2Address=""},
		"hostname":func(o *option.MASQUEOutboundOptions){o.HTTP2Address="example.invalid"},
		"missing_port":func(o *option.MASQUEOutboundOptions){o.HTTP2Port=0},
	}{
		t.Run(name,func(t *testing.T){o:=valid;mutate(&o);if validateAutoHTTP2(o)==nil{t.Fatal("invalid auto options accepted")}})
	}
	for _,h2:=range []bool{false,true}{
		o:=option.MASQUEOutboundOptions{UseHTTP2:h2}
		if validateAutoHTTP2(o)!=nil||autoHTTP2Endpoint(o)!=nil{t.Fatal("manual mode changed")}
	}
}
