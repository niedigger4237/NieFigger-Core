package wireguard

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestNFAWGQUICRFC9001Keys(t *testing.T) {
	dcid,_:=hex.DecodeString("8394c8f03e515708")
	key,iv,hp:=nfQUICKeys(dcid)
	for i,got:=range [][]byte{key,iv,hp} {
		want:=[]string{"1f369613dd76d5467730efcbe3b1a22d","fa044b2f42a3fd3b46fb255c","9f50449e04a0e810283a1e9933adedd2"}[i]
		if hex.EncodeToString(got)!=want {t.Fatalf("RFC 9001 vector %d differs",i)}
	}
}

func nfTestQUICVarint(t *testing.T,b []byte)(int,int) {
	t.Helper()
	if len(b)==0 {t.Fatal("missing varint")}
	switch b[0]>>6 {
	case 0:return int(b[0]),1
	case 1:
		if len(b)<2 {t.Fatal("truncated varint")}
		return int(b[0]&0x3f)<<8|int(b[1]),2
	default:t.Fatal("unexpected varint width")
	}
	return 0,0
}

func nfTestDecryptQUIC(t *testing.T,wire []byte) []byte {
	t.Helper()
	if len(wire)!=1200||wire[0]&0xf0!=0xc0||!bytes.Equal(wire[1:5],[]byte{0,0,0,1}) {t.Fatal("bad long header")}
	p:=append([]byte(nil),wire...)
	if p[5]!=8||p[14]!=8||p[23]!=0 {t.Fatal("bad CID/token layout")}
	length,width:=nfTestQUICVarint(t,p[24:])
	pn:=24+width
	if pn+length!=len(p){t.Fatal("bad packet length field")}
	key,iv,hp:=nfQUICKeys(p[6:14])
	hpb,_:=aes.NewCipher(hp)
	var mask [16]byte
	hpb.Encrypt(mask[:],p[pn+4:pn+20])
	p[0]^=mask[0]&15
	p[pn]^=mask[1]
	if p[0]!=0xc0||p[pn]!=0 {t.Fatal("bad unprotected header")}
	block,_:=aes.NewCipher(key)
	aead,_:=cipher.NewGCM(block)
	plain,err:=aead.Open(nil,iv,p[pn+1:],p[:pn+1])
	if err!=nil {t.Fatal(err)}
	if plain[0]!=6||plain[1]!=0 {t.Fatal("bad CRYPTO frame")}
	n,w:=nfTestQUICVarint(t,plain[2:])
	start:=2+w
	if n<4||start+n>len(plain){t.Fatal("bad CRYPTO length")}
	for _,b:=range plain[start+n:] {if b!=0 {t.Fatal("non-padding bytes")}}
	return plain[start:start+n]
}

func TestNFAWGQUICClientHello(t *testing.T) {
	domain:="example.com"
	first,err:=nfAWGQUICInitial(domain)
	if err!=nil {t.Fatal(err)}
	second,err:=nfAWGQUICInitial(domain)
	if err!=nil {t.Fatal(err)}
	if bytes.Equal(first,second)||bytes.Equal(first[6:14],second[6:14]) {t.Fatal("reused packet or DCID")}
	hello:=nfTestDecryptQUIC(t,first)
	if bytes.Equal(hello,nfTestDecryptQUIC(t,second)){t.Fatal("reused ClientHello")}

	// Independent standard TLS server parses the decrypted CRYPTO message,
	// with no sockets and no certificate/handshake completion required.
	observed:=false
	stop:=errors.New("test ClientHello observed")
	server:=tls.QUICServer(&tls.QUICConfig{TLSConfig:&tls.Config{
		MinVersion:tls.VersionTLS13,NextProtos:[]string{"h3"},
		GetConfigForClient:func(ch *tls.ClientHelloInfo)(*tls.Config,error){
			observed=ch.ServerName==domain && len(ch.SupportedProtos)==1 && ch.SupportedProtos[0]=="h3"
			return nil,stop
		},
	}})
	defer server.Close()
	server.SetTransportParameters([]byte{})
	if err:=server.Start(context.Background());err!=nil {t.Fatal(err)}
	_ = server.HandleData(tls.QUICEncryptionLevelInitial,hello)
	if !observed {t.Fatal("TLS server did not parse expected SNI/ALPN")}
}

func TestNFAWGQUICAdmissionAndBounds(t *testing.T) {
	if s,err:=nfAWGI1("quic","example.com","", "");s!=""||err!=nil {t.Fatalf("QUIC admission: %q %v",s,err)}
	for _,domain:=range []string{"","a\nb","127.0.0.1",strings.Repeat("a",64)+".com"} {
		if packet,err:=nfAWGQUICInitial(domain);err==nil||packet!=nil {t.Fatal("invalid name accepted")}
	}
	domain:=strings.Repeat("a",63)+"."+strings.Repeat("b",63)+"."+strings.Repeat("c",63)+"."+strings.Repeat("d",61)
	packet,err:=nfAWGQUICInitial(domain)
	if err!=nil {t.Fatal(err)}
	_ = nfTestDecryptQUIC(t,packet)
}
