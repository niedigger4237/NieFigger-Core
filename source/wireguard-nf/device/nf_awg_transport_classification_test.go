package device

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// The false H1 occurs in the S4 prefix, not in the real transport header.
// Both encrypted and clear headers must resolve the ambiguity using an
// authenticated live transport key, not only a candidate receiver index.
func TestNFAWGWireRandomTrailerAmbiguity(t *testing.T) {
	for _, protected := range []bool{false, true} {
		name := "clear"
		if protected {
			name = "protected"
		}
		t.Run(name, func(t *testing.T) {
			d := newBareTestDevice()
			d.paddings.init.Store(12)
			d.paddings.response.Store(16)
			d.paddings.cookie.Store(20)
			d.paddings.transport.Store(24)
			d.randomTrailers.Store(true)
			d.indexTable.Init()
			if protected {
				d.headerProtection.key[0] = 42
			}
			aead, err := chacha20poly1305.New(make([]byte, chacha20poly1305.KeySize))
			if err != nil {
				t.Fatal(err)
			}
			const receiver = 123456
			const counter = 42
			kp := &Keypair{receive: aead, created: time.Now(), localIndex: receiver}
			d.indexTable.table[receiver] = IndexTableEntry{peer: &Peer{device: d}, keypair: kp}

			const padding = 24
			packet := make([]byte, padding+MessageTransportHeaderSize)
			header := packet[padding:]
			binary.LittleEndian.PutUint32(header[:4], MessageTransportType)
			binary.LittleEndian.PutUint32(header[4:8], receiver)
			binary.LittleEndian.PutUint64(header[8:16], counter)
			var nonce [chacha20poly1305.NonceSize]byte
			binary.LittleEndian.PutUint64(nonce[4:], counter)
			packet = aead.Seal(packet, nonce[:], make([]byte, 192), nil)
			var typeHash [4]byte
			if protected {
				cipher, err := d.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
				if err != nil || cipher == nil {
					t.Fatal("header cipher", err)
				}
				var mask [MessageTransportHeaderSize]byte
				cipher.XORKeyStream(mask[:], mask[:])
				copy(typeHash[:], mask[:4])
				applyHash(packet[padding:padding+MessageTransportHeaderSize], packet[padding:padding+MessageTransportHeaderSize], mask[:])
			}
			var falseHeader [4]byte
			binary.LittleEndian.PutUint32(falseHeader[:], MessageInitiationType)
			applyHash(packet[12:16], falseHeader[:], typeHash[:])
			original := bytes.Clone(packet)
			if _, kind, _ := d.DeterminePacketTypeAndPadding(packet, typeHash[:]); kind != MessageInitiationType {
				t.Fatal("fixture did not reproduce legacy ambiguity")
			}
			if _, kind, gotPadding := d.nfClassifyIncoming(packet, typeHash[:], protected); kind != MessageTransportType || gotPadding != padding {
				t.Fatal("authenticated transport misclassified", kind, gotPadding)
			}
			if !bytes.Equal(packet, original) {
				t.Fatal("classification modified packet")
			}
			if _, kind, _ := d.nfClassifyIncoming(packet, typeHash[:], protected); kind != MessageTransportType {
				t.Fatal("classification consumed key or replay state")
			}
			// The same apparent H4 and live receiver with a bad tag is not
			// evidence for transport. Preserve the handshake classification.
			packet[len(packet)-1] ^= 1
			if _, kind, _ := d.nfClassifyIncoming(packet, typeHash[:], protected); kind != MessageInitiationType {
				t.Fatal("unauthenticated transport overrode handshake")
			}
			packet[len(packet)-1] ^= 1
			kp.created = time.Now().Add(-RejectAfterTime - time.Second)
			if _, kind, _ := d.nfClassifyIncoming(packet, typeHash[:], protected); kind != MessageInitiationType {
				t.Fatal("expired keypair overrode handshake")
			}
			kp.created = time.Now()
			d.indexTable.Delete(receiver)
			if _, kind, _ := d.nfClassifyIncoming(packet, typeHash[:], protected); kind != MessageInitiationType {
				t.Fatal("retired keypair overrode handshake")
			}
		})
	}
}
