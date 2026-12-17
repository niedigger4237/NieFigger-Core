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
			first,err:=nfAWGQUICInitialWithHello(domain,build)
			if err!=nil {t.Fatal(err)}
			second,err:=nfAWGQUICInitialWithHello(domain,build)
			if err!=nil {t.Fatal(err)}
			hello:=nfTestDecryptQUIC(t,first)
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
