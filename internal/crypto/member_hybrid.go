package crypto

import (
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	memberHybridMagic      = "MKHM"
	memberHybridVersion    = 1
	memberHybridHeaderSize = 4 + 1 + 2 + 4 + 4
)

// IsMemberHybridWrap reports whether a member wrap starts with the MKHM magic.
// A legacy ECDH wrap whose GCM nonce collides with that prefix also matches.
func IsMemberHybridWrap(wrapped []byte) bool {
	return len(wrapped) >= 4 && string(wrapped[:4]) == memberHybridMagic
}

// IsMemberHybridEnvelope reports whether wrapped is a well-formed MKHM envelope
// (magic, version, suite, and section lengths). A legacy ECDH wrap whose GCM
// nonce starts with MKHM is not an envelope.
func IsMemberHybridEnvelope(wrapped []byte) bool {
	_, _, err := parseMemberHybrid(wrapped)
	return err == nil
}

// WrapKeyForMemberHybrid wraps org CA private-key bytes to a member using X-Wing.
// The X-Wing private key is itself ECDH-wrapped to the member's classical public key
// so managed unwrap still uses the member private key. The returned ephemeral public
// key is that ECDH point. The returned wrapped blob starts with MKHM.
func WrapKeyForMemberHybrid(memberPub *ecdsa.PublicKey, orgID string, orgCAPriv []byte) (ephemeralPub, wrapped []byte, err error) {
	xwingPub, xwingPriv, err := GenerateXWingKey()
	if err != nil {
		return nil, nil, err
	}
	defer ZeroizeBytes(xwingPriv)

	mkhw, err := SealMKHW(xwingPub, orgCAPriv, []byte(orgID))
	if err != nil {
		return nil, nil, err
	}

	ephPub, skWrap, err := WrapKeyForMember(memberPub, xwingPriv)
	if err != nil {
		return nil, nil, err
	}

	out := make([]byte, memberHybridHeaderSize+len(mkhw)+len(skWrap))
	copy(out[:4], memberHybridMagic)
	out[4] = memberHybridVersion
	binary.BigEndian.PutUint16(out[5:7], SuiteXWing)
	binary.BigEndian.PutUint32(out[7:11], uint32(len(mkhw)))
	binary.BigEndian.PutUint32(out[11:15], uint32(len(skWrap)))
	copy(out[15:], mkhw)
	copy(out[15+len(mkhw):], skWrap)
	return ephPub, out, nil
}

// UnwrapMemberWrap opens a hybrid MKHM wrap, or a legacy ECDH wrap when the
// stored GCM nonce collides with the MKHM magic. Authenticated legacy decoding
// is accepted only when parseMemberHybrid fails; a well-formed hybrid that
// fails to open does not fall through to GCM.
func UnwrapMemberWrap(memberPriv *ecdsa.PrivateKey, orgID string, ephemeralPub, wrapped []byte) ([]byte, error) {
	if !IsMemberHybridWrap(wrapped) {
		return UnwrapKeyForMember(memberPriv, ephemeralPub, wrapped)
	}
	mkhw, skWrap, err := parseMemberHybrid(wrapped)
	if err != nil {
		legacy, legacyErr := UnwrapKeyForMember(memberPriv, ephemeralPub, wrapped)
		if legacyErr == nil {
			return legacy, nil
		}
		return nil, err
	}
	xwingPriv, err := UnwrapKeyForMember(memberPriv, ephemeralPub, skWrap)
	if err != nil {
		return nil, fmt.Errorf("unwrap X-Wing member key: %w", err)
	}
	defer ZeroizeBytes(xwingPriv)
	return OpenMKHW(xwingPriv, mkhw, []byte(orgID))
}

// UnwrapKeyForMemberHybrid opens a hybrid member wrap produced by WrapKeyForMemberHybrid.
func UnwrapKeyForMemberHybrid(memberPriv *ecdsa.PrivateKey, orgID string, ephemeralPub, wrapped []byte) ([]byte, error) {
	mkhw, skWrap, err := parseMemberHybrid(wrapped)
	if err != nil {
		return nil, err
	}
	xwingPriv, err := UnwrapKeyForMember(memberPriv, ephemeralPub, skWrap)
	if err != nil {
		return nil, fmt.Errorf("unwrap X-Wing member key: %w", err)
	}
	defer ZeroizeBytes(xwingPriv)
	return OpenMKHW(xwingPriv, mkhw, []byte(orgID))
}

func parseMemberHybrid(wrapped []byte) (mkhw, skWrap []byte, err error) {
	if !IsMemberHybridWrap(wrapped) || len(wrapped) < memberHybridHeaderSize {
		return nil, nil, errors.New("malformed hybrid member wrap")
	}
	if wrapped[4] != memberHybridVersion {
		return nil, nil, fmt.Errorf("unsupported hybrid member wrap version %d", wrapped[4])
	}
	suite := binary.BigEndian.Uint16(wrapped[5:7])
	if suite != SuiteXWing {
		return nil, nil, &UnsupportedSuiteError{Suite: suite}
	}
	mkhwLen := binary.BigEndian.Uint32(wrapped[7:11])
	skLen := binary.BigEndian.Uint32(wrapped[11:15])
	if mkhwLen == 0 || skLen == 0 {
		return nil, nil, errors.New("malformed hybrid member wrap")
	}
	need := uint64(memberHybridHeaderSize) + uint64(mkhwLen) + uint64(skLen)
	if need != uint64(len(wrapped)) {
		return nil, nil, errors.New("malformed hybrid member wrap")
	}
	mkhw = wrapped[memberHybridHeaderSize : memberHybridHeaderSize+int(mkhwLen)]
	skWrap = wrapped[memberHybridHeaderSize+int(mkhwLen):]
	return mkhw, skWrap, nil
}
