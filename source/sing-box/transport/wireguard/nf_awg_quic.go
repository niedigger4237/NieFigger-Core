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
	if _, err := nfAWGDNSName(domain); err != nil {
		return nil,err
	}
	var dcid, scid [8]byte
	if _,err:=rand.Read(dcid[:]);err!=nil { return nil,errors.New("amnezia: QUIC random generation failed") }
	if _,err:=rand.Read(scid[:]);err!=nil { return nil,errors.New("amnezia: QUIC random generation failed") }
	hello,err:=buildHello(domain,scid[:])
	if err!=nil { return nil,err }

	header:=[]byte{0xc0,0,0,0,1,8} // v1 long Initial, one-byte packet number
	header=append(header,dcid[:]...)
	header=append(header,8)
	header=append(header,scid[:]...)
	header=append(header,0) // no token
	// Length is a 2-byte varint covering PN, payload, and 16-byte AEAD tag.
	length:=nfQUICInitialSize-len(header)-2
	header=nfQUICVarint(header,length)
	pnOffset:=len(header)
	header=append(header,0) // first packet number is zero
	plainLen:=nfQUICInitialSize-len(header)-16
	plain:=nfQUICVarint([]byte{0x06},0) // CRYPTO offset 0
	plain=nfQUICVarint(plain,len(hello))
	plain=append(plain,hello...)
	if len(plain)>plainLen { return nil,errors.New("amnezia: QUIC ClientHello does not fit one Initial") }
	plain=append(plain,make([]byte,plainLen-len(plain))...)

	key,iv,hp:=nfQUICKeys(dcid[:])
	block,err:=aes.NewCipher(key)
	if err!=nil {return nil,err}
	aead,err:=cipher.NewGCM(block)
	if err!=nil {return nil,err}
	// Packet number zero means nonce equals the derived IV.
	packet:=aead.Seal(append([]byte(nil),header...),iv,plain,header)
	hpBlock,err:=aes.NewCipher(hp)
	if err!=nil {return nil,err}
	var mask [16]byte
	hpBlock.Encrypt(mask[:],packet[pnOffset+4:pnOffset+20])
	packet[0]^=mask[0]&0x0f
	packet[pnOffset]^=mask[1]
	if len(packet)!=nfQUICInitialSize || binary.BigEndian.Uint32(packet[1:5])!=1 {
		return nil,errors.New("amnezia: invalid QUIC Initial size or version")
	}
	return packet,nil
}
