package identity

import (
	"crypto/ed25519"
	"encoding/hex"
)

type Device struct {
	Pubkey ed25519.PublicKey
}

func (d *Device) ID string {
	return hex.EncodeToString(d.Pubkey)
}
