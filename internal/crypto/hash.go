package crypto

import "crypto/sha256"

// Hash returns SHA-256 hash of data
func Hash(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
