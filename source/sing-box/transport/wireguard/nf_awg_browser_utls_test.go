//go:build with_utls

package wireguard

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"testing"
)

func TestNFAWGBrowserClientHello(t *testing.T) {
	for _,browser:=range []string{"chrome","firefox"} {
		t.Run(browser,func(t *testing.T){
			build:=func(domain string,scid []byte)([]byte,error){return nfQUICBrowserHello(domain,scid,browser)}
			const domain="example.com"
			first,err:=nfAWGQUICInitialProfile(domain,browser,build)
			if err!=nil {t.Fatal(err)}
			second,err:=nfAWGQUICInitialProfile(domain,browser,build)
			if err!=nil {t.Fatal(err)}
			hello,scid,pn,frames,pings:=nfTestQUICFrames(t,first)
			if len(first)!=1232 {t.Fatal("wrong browser packet size")}
			if browser=="chrome" && (scid!=0||pn!=1||frames!=2||pings!=1) {t.Fatal("wrong Chrome layout")}
			if browser=="firefox" && (scid!=3||pn!=2||frames!=1||pings!=0) {t.Fatal("wrong Firefox layout")}
			if bytes.Equal(hello,nfTestDecryptQUIC(t,second)) || bytes.Equal(first[6:14],second[6:14]) {t.Fatal("reused Initial")}
			observed:=false
			server:=tls.QUICServer(&tls.QUICConfig{TLSConfig:&tls.Config{
				MinVersion:tls.VersionTLS13,NextProtos:[]string{"h3"},
				GetConfigForClient:func(ch *tls.ClientHelloInfo)(*tls.Config,error){
					want:=[]uint16{tls.TLS_AES_128_GCM_SHA256,tls.TLS_AES_256_GCM_SHA384,tls.TLS_CHACHA20_POLY1305_SHA256}
					if browser=="firefox" {want[1],want[2]=want[2],want[1]}
					observed=ch.ServerName==domain && len(ch.SupportedProtos)==1 && ch.SupportedProtos[0]=="h3" && len(ch.CipherSuites)==3
					if observed {for i,v:=range want {if ch.CipherSuites[i]!=v {observed=false}}}
					return nil,errors.New("test observed hello")
				},
			}})
			defer server.Close()
			server.SetTransportParameters([]byte{})
			if err:=server.Start(context.Background());err!=nil {t.Fatal(err)}
			_ = server.HandleData(tls.QUICEncryptionLevelInitial,hello)
			if !observed {t.Fatal("independent TLS parser did not observe expected browser-derived ClientHello")}
		})
	}
}
