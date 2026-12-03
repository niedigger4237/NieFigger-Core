//go:build with_utls

package tls

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"time"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	utls "github.com/metacubex/utls"
)

func TestNFPatch0012RealityMldsa65(t *testing.T) {
	pk, sk, err := mldsa65.GenerateKey(nil)
	if err != nil { t.Fatal(err) }
	auth := []byte("test authentication key")
	pub := make([]byte, 32)
	client := []byte("client hello")
	server := []byte("server hello")
	h := hmac.New(sha512.New, auth)
	h.Write(pub)
	h.Write(client)
	h.Write(server)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, h.Sum(nil), nil, false, sig); err != nil { t.Fatal(err) }
	if !verifyRealityMldsa65(pk, auth, pub, client, server, sig) { t.Fatal("valid signature rejected") }
	if verifyRealityMldsa65(pk, auth, pub, client, []byte("modified hello"), sig) { t.Fatal("modified transcript accepted") }
	if verifyRealityMldsa65(pk, auth, pub, client, server, nil) { t.Fatal("missing signature accepted") }
	sig[0] ^= 1
	if verifyRealityMldsa65(pk, auth, pub, client, server, sig) { t.Fatal("corrupt signature accepted") }
}

func TestNFPatch0012KeyParsing(t *testing.T) {
	pk, _, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	value := base64.RawURLEncoding.EncodeToString(raw)
	key, err := parseRealityMldsa65Key(value)
	if err != nil || key == nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if key, err := parseRealityMldsa65Key(""); key != nil || err != nil {
		t.Fatal("empty key should disable optional verification")
	}
	for _, invalid := range []string{"!", "AAAA", value + "=", value + "\n"} {
		if _, err := parseRealityMldsa65Key(invalid); err == nil {
			t.Fatal("invalid/noncanonical key accepted")
		}
	}
	config := &RealityClientConfig{
		uClient: &UTLSClientConfig{config: &utls.Config{ServerName: "example.test"}, serverName: "example.test", id: utls.HelloChrome_Auto},
		mldsa65Verify: key,
	}
	if config.Clone().(*RealityClientConfig).mldsa65Verify != key {
		t.Fatal("clone lost configured verification key")
	}
}

func TestNFPatch0012CertificateProof(t *testing.T) {
	pk, sk, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	auth := []byte("test authentication key")
	clientHello, serverHello := []byte("client hello"), []byte("server hello")
	h := hmac.New(sha512.New, auth)
	h.Write(pub)
	cert := &x509.Certificate{PublicKey: pub, Signature: h.Sum(nil)}
	h.Write(clientHello)
	h.Write(serverHello)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, h.Sum(nil), nil, false, sig); err != nil {
		t.Fatal(err)
	}
	v := &realityVerifier{
		UConn: &utls.UConn{HandshakeState: utls.PubClientHandshakeState{
			Hello: &utls.PubClientHelloMsg{Raw: clientHello},
			ServerHello: &utls.PubServerHelloMsg{Raw: serverHello},
		}},
		authKey: auth,
		mldsa65Verify: pk,
	}
	if err := v.verifyPeerCertificates(nil); err == nil || v.verified {
		t.Fatal("accepted empty certificate chain")
	}
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err == nil || v.verified {
		t.Fatal("accepted missing signature")
	}
	cert.Extensions = []pkix.Extension{{Value: sig}}
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err != nil || !v.verified {
		t.Fatalf("valid proof rejected: %v", err)
	}
	v.HandshakeState.ServerHello = nil
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err == nil || v.verified {
		t.Fatal("accepted missing transcript")
	}
	v.HandshakeState.ServerHello = &utls.PubServerHelloMsg{Raw: serverHello}
	sig[0] ^= 1
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err == nil || v.verified {
		t.Fatal("accepted invalid post-quantum signature")
	}
	v.mldsa65Verify = nil
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err != nil || !v.verified {
		t.Fatalf("legacy HMAC verification changed: %v", err)
	}
}

func TestNFPatch0012TrustedFallbackNotReality(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames: []string{"example.test"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA: true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	pk, _, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v := &realityVerifier{serverName: "example.test", rootCAs: roots, currentTime: now, authKey: []byte("test key"), mldsa65Verify: pk}
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err != nil || v.verified {
		t.Fatalf("trusted fallback must remain distinct from REALITY: %v", err)
	}
	v.currentTime = now.Add(2*time.Hour)
	if err := v.verifyPeerCertificates([]*x509.Certificate{cert}); err == nil || v.verified {
		t.Fatal("expired fallback certificate accepted")
	}
}
