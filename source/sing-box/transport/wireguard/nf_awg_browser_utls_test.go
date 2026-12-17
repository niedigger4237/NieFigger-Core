//go:build with_utls

package wireguard

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"strings"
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

func nfTestAWGExtensions(t *testing.T, hello []byte) map[uint16][]byte {
	t.Helper()
	if len(hello)<39 || hello[0]!=1 || hello[38]!=0 {t.Fatal("invalid QUIC ClientHello")}
	p:=hello[39:]
	if len(p)<2 {t.Fatal("missing cipher list")}
	cipherLen:=int(binary.BigEndian.Uint16(p))
	if len(p)<2+cipherLen+1 {t.Fatal("truncated cipher list")}
	p=p[2+cipherLen:]
	compressionLen:=int(p[0])
	if len(p)<1+compressionLen+2 {t.Fatal("truncated compression list")}
	p=p[1+compressionLen:]
	if int(binary.BigEndian.Uint16(p))!=len(p)-2 {t.Fatal("invalid extension vector length")}
	p=p[2:]
	out:=make(map[uint16][]byte)
	for len(p)>0 {
		if len(p)<4 {t.Fatal("short extension header")}
		id,n:=binary.BigEndian.Uint16(p),int(binary.BigEndian.Uint16(p[2:]))
		p=p[4:]
		if n>len(p) {t.Fatal("short extension")}
		if _,ok:=out[id];ok {t.Fatal("duplicate TLS extension")}
		out[id]=p[:n]
		p=p[n:]
	}
	return out
}

func nfTestAWGTPVarint(t *testing.T,p []byte)(uint64,int) {
	t.Helper()
	if len(p)==0 {t.Fatal("empty varint")}
	n:=1<<uint(p[0]>>6)
	if len(p)<n {t.Fatal("truncated varint")}
	v:=uint64(p[0]&63)
	for _,b:=range p[1:n] {v=v<<8|uint64(b)}
	return v,n
}

func TestNFAWGGREASEAndSCID(t *testing.T) {
	for _,browser:=range []string{"chrome","firefox"} {
		t.Run(browser,func(t *testing.T){
			for _,domain:=range []string{"example.com",strings.Repeat("a",63)+"."+strings.Repeat("b",63)+"."+strings.Repeat("c",63)+"."+strings.Repeat("d",61)} {
				build:=func(name string,scid []byte)([]byte,error){return nfQUICBrowserHello(name,scid,browser)}
				var oldECH []byte
				for i:=0;i<12;i++ {
					packet,err:=nfAWGQUICInitialProfile(domain,browser,build)
					if err!=nil {t.Fatal(err)}
					hello:=nfTestDecryptQUIC(t,packet)
					ext:=nfTestAWGExtensions(t,hello)
					ech:=ext[0xfe0d]
					if len(ech)==0 || bytes.Equal(ech,oldECH) {t.Fatal("missing or repeated GREASE ECH")}
					oldECH=append([]byte(nil),ech...)
					tp,ok:=ext[0x39]
					if !ok {t.Fatal("missing QUIC transport parameters")}
					seen:=make(map[uint64]bool)
					grease:=0
					for len(tp)>0 {
						id,n:=nfTestAWGTPVarint(t,tp);tp=tp[n:]
						size,n:=nfTestAWGTPVarint(t,tp);tp=tp[n:]
						if size>uint64(len(tp))||seen[id] {t.Fatal("invalid or duplicate parameter")}
						seen[id]=true
						v:=tp[:int(size)];tp=tp[int(size):]
						if id==0x0f && !bytes.Equal(v,packet[15:15+int(packet[14])]) {t.Fatal("SCID mismatch")}
						if id>=27 && (id-27)%31==0 {grease++}
					}
					if !seen[0x0f] || (browser=="chrome" && grease!=1) {t.Fatal("missing SCID or GREASE transport parameter")}
				}
			}
		})
	}
}
