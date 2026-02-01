package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
)

// GenerateKeyPair creates an ED25519 key pair
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return pub, priv
}
