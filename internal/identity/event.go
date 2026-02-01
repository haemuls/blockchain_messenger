package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

type EventType string

const (
	EventRegisterAccount EventType = "REGISTER_ACCOUNT"
	EventAddDevice       EventType = "ADD_DEVICE"
	EventRevokeDevice    EventType = "REVOKE_DEVICE"
)

// AccountEvent = 체인으로 가기 전 단계의 불변 로그
type AccountEvent struct {
	Type      EventType
	Timestamp int64
	Payload   []byte
	PrevHash  []byte
	Signature []byte
}

// 이벤트 해시 (블록체인 흉내)
func (e *AccountEvent) Hash() []byte {
	h := sha256.New()
	h.Write([]byte(e.Type))
	h.Write(e.Payload)
	h.Write(e.PrevHash)
	return h.Sum(nil)
}

// 루트키로 이벤트 서명
func SignEvent(
	rootPriv ed25519.PrivateKey,
	event *AccountEvent,
) {
	hash := event.Hash()
	event.Signature = ed25519.Sign(rootPriv, hash)
}

// 이벤트 검증
func VerifyEvent(
	rootPub ed25519.PublicKey,
	event *AccountEvent,
) bool {
	hash := event.Hash()
	return ed25519.Verify(rootPub, hash, event.Signature)
}

// 디바이스 추가 이벤트 생성
func NewAddDeviceEvent(
	root *RootAccount,
	devicePub ed25519.PublicKey,
	rootPriv ed25519.PrivateKey,
) (*AccountEvent, error) {

	deviceID := hex.EncodeToString(devicePub)

	if _, exists := root.Devices[deviceID]; exists {
		return nil, errors.New("device already exists")
	}

	var prevHash []byte
	if len(root.Events) > 0 {
		prevHash = root.Events[len(root.Events)-1].Hash()
	}

	event := &AccountEvent{
		Type:      EventAddDevice,
		Timestamp: time.Now().Unix(),
		Payload:   devicePub,
		PrevHash:  prevHash,
	}

	SignEvent(rootPriv, event)

	if !VerifyEvent(root.RootPubKey, event) {
		return nil, errors.New("invalid event signature")
	}

	// 상태 반영
	root.Devices[deviceID] = &Device{PubKey: devicePub}
	root.Events = append(root.Events, event)

	return event, nil
}
