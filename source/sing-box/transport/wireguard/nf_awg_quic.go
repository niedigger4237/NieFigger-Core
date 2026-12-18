package wireguard

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"math/big"
)

// RFC 9001 v1 Initial salt. Initial protection is public-key derivation
// from the destination CID, not a WireGuard key or a completed TLS session.
var nfQUICV1Salt = []byte{0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a}

const nfQUICInitialSize = 1200

// HKDF-Expand-Label for the only lengths we use (one SHA-256 block).
func nfQUICExpand(secret []byte, label string, size int) []byte {
	full := "tls13 " + label
	info := []byte{byte(size>>8),byte(size),byte(len(full))}
	info = append(info, full...)
	info = append(info, 0, 1) // zero-length context, first HKDF block
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(info)
	return mac.Sum(nil)[:size]
}

func nfQUICKeys(dcid []byte) (key, iv, hp []byte) {
	mac := hmac.New(sha256.New, nfQUICV1Salt)
	_, _ = mac.Write(dcid)
	client := nfQUICExpand(mac.Sum(nil), "client in", 32)
	return nfQUICExpand(client, "quic key", 16), nfQUICExpand(client, "quic iv", 12), nfQUICExpand(client, "quic hp", 16)
}

// nfQUICVarint is restricted to the lengths used in this bounded packet.
func nfQUICVarint(dst []byte, n int) []byte {
	if n < 64 {
		return append(dst, byte(n))
	}
	return append(dst, byte(n>>8)|0x40, byte(n))
}

// Generate a genuine TLS 1.3 ClientHello in QUIC mode using the standard
// library. No sockets, DNS resolution, HTTP requests or server handshake.
// X25519 keeps the complete message within one minimum-sized Initial.
func nfQUICHello(domain string, scid []byte) ([]byte,error) {
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: domain, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{tls.X25519},
	}})
	defer q.Close()
	var params []byte
	params = nfQUICVarint(params, 0x03) // max_udp_payload_size
	params = nfQUICVarint(params, 2)
	params = nfQUICVarint(params, nfQUICInitialSize)
	params = nfQUICVarint(params, 0x0f) // initial_source_connection_id
	params = nfQUICVarint(params, len(scid))
	params = append(params, scid...)
	q.SetTransportParameters(params)
	if err := q.Start(context.Background()); err != nil {
		return nil, errors.New("amnezia: QUIC TLS initialization failed")
	}
	var hello []byte
	for {
		event := q.NextEvent()
		if event.Kind == tls.QUICNoEvent {
			break
		}
		if event.Kind == tls.QUICWriteData && event.Level == tls.QUICEncryptionLevelInitial {
			if len(hello)+len(event.Data) > nfQUICInitialSize {
				return nil, errors.New("amnezia: QUIC ClientHello exceeds size bound")
			}
			hello = append(hello, event.Data...)
		}
	}
	if len(hello)<4 || hello[0]!=1 || int(hello[1])<<16|int(hello[2])<<8|int(hello[3]) != len(hello)-4 {
		return nil, errors.New("amnezia: invalid QUIC ClientHello")
	}
	return hello,nil
}

// Build one v1 Initial carrying all CRYPTO data, with authenticated padding.
// Every invocation uses fresh connection IDs, TLS random and key share.
func nfAWGQUICInitial(domain string) ([]byte,error) {
	return nfAWGQUICInitialWithHello(domain, nfQUICHello)
}

func nfAWGQUICInitialWithHello(domain string, buildHello func(string, []byte) ([]byte,error)) ([]byte,error) {
	return nfAWGQUICInitialProfile(domain,"",buildHello)
}

// Bounded browser-derived layout, not an exact reproduction of a capture.
func nfAWGQUICInitialProfile(domain,browser string, buildHello func(string, []byte) ([]byte,error)) ([]byte,error) {
	size,scidLen,pnLen,pn:=nfQUICInitialSize,8,1,uint64(0)
	switch browser {
	case "":
	case "chrome": size,scidLen,pn=1232,0,1
	case "firefox":
		size,scidLen,pnLen=1232,3,2
		n,err:=rand.Int(rand.Reader,big.NewInt(1024))
		if err!=nil {return nil,err}
		pn=n.Uint64()
	default:return nil,errors.New("amnezia: unsupported QUIC profile")
	}
	if _, err := nfAWGDNSName(domain); err != nil {
		return nil,err
	}
	var dcid [8]byte
	scid:=make([]byte,scidLen)
	if _,err:=rand.Read(dcid[:]);err!=nil { return nil,errors.New("amnezia: QUIC random generation failed") }
	if _,err:=rand.Read(scid[:]);err!=nil { return nil,errors.New("amnezia: QUIC random generation failed") }
	hello,err:=buildHello(domain,scid[:])
	if err!=nil { return nil,err }

	header:=[]byte{0xc0|byte(pnLen-1),0,0,0,1,8} // v1 long Initial, one-byte packet number
	header=append(header,dcid[:]...)
	header=append(header,byte(scidLen))
	header=append(header,scid[:]...)
	header=append(header,0) // no token
	// Length is a 2-byte varint covering PN, payload, and 16-byte AEAD tag.
	length:=size-len(header)-2
	header=nfQUICVarint(header,length)
	pnOffset:=len(header)
	for i:=pnLen-1;i>=0;i-- {header=append(header,byte(pn>>uint(8*i)))}
	plainLen:=size-len(header)-16
	plain,err:=nfQUICInitialFrames(hello,plainLen,browser)
	if err!=nil {return nil,err}

	key,iv,hp:=nfQUICKeys(dcid[:])
	block,err:=aes.NewCipher(key)
	if err!=nil {return nil,err}
	aead,err:=cipher.NewGCM(block)
	if err!=nil {return nil,err}
	// RFC 9001 packet number XOR into the nonce.
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:],pn)
	for i,v:=range pnBytes {iv[len(iv)-8+i]^=v}
	packet:=aead.Seal(append([]byte(nil),header...),iv,plain,header)
	hpBlock,err:=aes.NewCipher(hp)
	if err!=nil {return nil,err}
	var mask [16]byte
	hpBlock.Encrypt(mask[:],packet[pnOffset+4:pnOffset+20])
	packet[0]^=mask[0]&0x0f
	for i:=0;i<pnLen;i++ {packet[pnOffset+i]^=mask[1+i]}
	if len(packet)!=size || binary.BigEndian.Uint32(packet[1:5])!=1 {
		return nil,errors.New("amnezia: invalid QUIC Initial size or version")
	}
	return packet,nil
}

func nfQUICInitialFrames(hello []byte,size int,browser string)([]byte,error) {
	if len(hello)<4||len(hello)>size {return nil,errors.New("amnezia: invalid QUIC ClientHello size")}
	frame:=func(offset int,data []byte) []byte {
		b:=nfQUICVarint([]byte{6},offset)
		b=nfQUICVarint(b,len(data))
		return append(b,data...)
	}
	plain:=frame(0,hello)
	if browser=="chrome" {
		n,err:=rand.Int(rand.Reader,big.NewInt(int64(len(hello)-1)))
		if err!=nil {return nil,err}
		cut:=1+int(n.Int64())
		first,second:=frame(0,hello[:cut]),frame(cut,hello[cut:])
		budget:=size-len(first)-len(second)-1
		if budget<0 {return nil,errors.New("amnezia: ClientHello exceeds browser Initial")}
		pad,err:=rand.Int(rand.Reader,big.NewInt(int64(budget+1)))
		if err!=nil {return nil,err}
		order,err:=rand.Int(rand.Reader,big.NewInt(2))
		if err!=nil {return nil,err}
		if order.Int64()==1 {first,second=second,first}
		plain=append(make([]byte,int(pad.Int64())),first...)
		plain=append(plain,1)
		plain=append(plain,second...)
	}
	if len(plain)>size {return nil,errors.New("amnezia: ClientHello exceeds Initial")}
	return append(plain,make([]byte,size-len(plain))...),nil
}
