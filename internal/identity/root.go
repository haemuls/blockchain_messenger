package identity

import (
	"crypto/ed25519"
)

type RootAccount struct {
	RootPublicKey ed25519.PublicKey
	Devices       map[string]*Device
	Events        []*AccountEvent
}

func NewRootAccount(rootPub ed25519.PublicKey) *RootAccount {
	return &RootAccount{
		RootPublicKey: rootPub,
		Devices:       make(map[string]*Device),
		Events:        make([]*AccountEvent, 0),
	}
}
