//go:build with_utls

package tls

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	E "github.com/sagernet/sing/common/exceptions"
)

// Verify the Xray REALITY transcript with the configured ML-DSA-65 public key.
// This is an additional check, never a replacement for the REALITY HMAC.
func verifyRealityMldsa65(key *mldsa65.PublicKey, authKey, ed25519Key, clientHello, serverHello, signature []byte) bool {
	if key == nil || len(authKey) == 0 || len(ed25519Key) != 32 || len(clientHello) == 0 || len(serverHello) == 0 || len(signature) != mldsa65.SignatureSize {
		return false
	}
	h := hmac.New(sha512.New, authKey)
	h.Write(ed25519Key)
	h.Write(clientHello)
	h.Write(serverHello)
	return mldsa65.Verify(key, h.Sum(nil), nil, signature)
}

func parseRealityMldsa65Key(value string) (*mldsa65.PublicKey, error) {
	if value == "" {
		return nil, nil
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != mldsa65.PublicKeySize || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, E.New("invalid REALITY ML-DSA-65 public key")
	}
	key := new(mldsa65.PublicKey)
	if err := key.UnmarshalBinary(decoded); err != nil {
		return nil, E.Cause(err, "decode REALITY ML-DSA-65 public key")
	}
	return key, nil
}
