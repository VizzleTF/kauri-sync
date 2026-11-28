// Package kauri is the reference implementation of the client side of Kauri
// Sync v2 (docs/sync.md in github.com/VizzleTF/kauri): key derivation from
// the sync code, record and blob encryption, envelopes, request signatures
// and pairing. The Windows and macOS clients are checked against test
// vectors generated from it.
package kauri

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
)

// Protocol is the protocol version this package implements.
const Protocol = 2

const salt = "kauri-sync/v1"

// B64 is the encoding of bytes in the protocol: base64url without padding.
var B64 = base64.RawURLEncoding

// Chain holds the values derived from a chain secret (§3.1).
type Chain struct {
	Secret  [32]byte
	ID      [32]byte
	AuthKey ed25519.PrivateKey
	WrapKey [32]byte
	IDKey   [32]byte
	NameKey [32]byte
}

// DeriveChain derives the chain values from the 32-byte chain secret.
func DeriveChain(secret [32]byte) *Chain {
	c := &Chain{Secret: secret}
	c.ID = derive32(secret[:], "chain-id")
	seed := derive32(secret[:], "chain-auth")
	c.AuthKey = ed25519.NewKeyFromSeed(seed[:])
	c.WrapKey = derive32(secret[:], "wrap-key")
	c.IDKey = derive32(secret[:], "record-id-key")
	c.NameKey = derive32(secret[:], "device-name-key")
	return c
}

// ChainFromWords derives the chain from a 24-word sync code.
func ChainFromWords(words string) (*Chain, error) {
	entropy, err := MnemonicToEntropy(words)
	if err != nil {
		return nil, err
	}
	if len(entropy) != 32 {
		return nil, fmt.Errorf("kauri: a sync code has 24 words")
	}
	var s [32]byte
	copy(s[:], entropy)
	return DeriveChain(s), nil
}

// Words returns the chain's sync code.
func (c *Chain) Words() string {
	m, _ := EntropyToMnemonic(c.Secret[:])
	return m
}

// AuthPublic is the chain key's public key.
func (c *Chain) AuthPublic() ed25519.PublicKey { return c.AuthKey.Public().(ed25519.PublicKey) }

// AddSignature is chain_sig for adding a device (§7.2). It binds all three
// public keys of the device to the chain.
func (c *Chain) AddSignature(sign ed25519.PublicKey, x25519, mlkem []byte) []byte {
	return ed25519.Sign(c.AuthKey, AddMessage(c.ID[:], sign, x25519, mlkem))
}

// AddMessage is what chain_sig signs.
func AddMessage(chainID []byte, sign ed25519.PublicKey, x25519, mlkem []byte) []byte {
	return cat([]byte("kauri-sync/v2/add\x00"), chainID, sign, x25519, mlkem)
}

// VerifyDevice checks a device's chain_sig against the chain key.
func VerifyDevice(chainKey ed25519.PublicKey, chainID []byte, sign ed25519.PublicKey, x25519, mlkem, sig []byte) bool {
	return len(chainKey) == ed25519.PublicKeySize && ed25519.Verify(chainKey, AddMessage(chainID, sign, x25519, mlkem), sig)
}

// IDHash is what the server stores for a chain: SHA-256(chain_id).
func IDHash(chainID []byte) [32]byte { return sha256.Sum256(chainID) }

// DeviceID is SHA-256(device public key)[0..16].
func DeviceID(devicePub ed25519.PublicKey) []byte {
	h := sha256.Sum256(devicePub)
	return h[:16]
}

func derive32(secret []byte, info string) [32]byte {
	var out [32]byte
	b, err := hkdf.Key(sha256.New, secret, []byte(salt), info, 32)
	if err != nil {
		panic(err)
	}
	copy(out[:], b)
	return out
}

func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func cat(parts ...[]byte) []byte {
	var n int
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// ForwardPayload is what a chain move seals to each remaining device (§9):
// the next chain secret and a tag under the old wrap_key, which the server
// lacks, so the server cannot hand a device a chain secret of its own.
func (c *Chain) ForwardPayload(next [32]byte) []byte {
	return cat(next[:], c.forwardTag(next))
}

// OpenForward checks a forward payload and returns the next chain secret.
func (c *Chain) OpenForward(payload []byte) ([32]byte, error) {
	var next [32]byte
	if len(payload) != 64 {
		return next, fmt.Errorf("kauri: a forward payload has 64 bytes")
	}
	copy(next[:], payload[:32])
	if !hmac.Equal(payload[32:], c.forwardTag(next)) {
		return next, fmt.Errorf("kauri: the forward was not made by a member of the chain")
	}
	return next, nil
}

func (c *Chain) forwardTag(next [32]byte) []byte {
	m := hmac.New(sha256.New, c.WrapKey[:])
	m.Write(cat([]byte("kauri-sync/v2/forward\x00"), c.ID[:], next[:]))
	return m.Sum(nil)
}
