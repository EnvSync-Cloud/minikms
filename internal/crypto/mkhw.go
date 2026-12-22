package crypto

import (
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MKHWMagic is the vault layer-2 hybrid envelope prefix.
	MKHWMagic = "MKHW"
	// MKHWVersion is the only envelope version this binary writes or reads.
	MKHWVersion = 1
	// SuiteXWing is the MKHW suite id for X-Wing (ML-KEM-768 + X25519).
	// It matches crypto/hpke.MLKEM768X25519().ID() (0x647a).
	SuiteXWing uint16 = 0x647a

	mkhwHeaderSize = 4 + 1 + 2 + 4
	mkhwInfo       = "envsync-mkhw-v1"
)

var (
	// ErrMKHWMalformed is returned when an MKHW blob cannot be parsed.
	ErrMKHWMalformed = errors.New("malformed MKHW envelope")
	// ErrMKHWUnsupportedVersion is returned when the MKHW version byte is not 1.
	ErrMKHWUnsupportedVersion = errors.New("unsupported MKHW version")
)

// UnsupportedSuiteError is returned when an MKHW suite id is not X-Wing.
type UnsupportedSuiteError struct {
	Suite uint16
}

func (e *UnsupportedSuiteError) Error() string {
	return fmt.Sprintf("unsupported MKHW suite 0x%04x", e.Suite)
}

// IsMKHW reports whether blob starts with the MKHW magic.
func IsMKHW(blob []byte) bool {
	return len(blob) >= 4 && string(blob[:4]) == MKHWMagic
}

// GenerateXWingKey returns a new X-Wing (ML-KEM-768 + X25519) key pair.
func GenerateXWingKey() (publicKey, privateKey []byte, err error) {
	kem := hpke.MLKEM768X25519()
	sk, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate X-Wing key: %w", err)
	}
	priv, err := sk.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("serialize X-Wing private key: %w", err)
	}
	return append([]byte(nil), sk.PublicKey().Bytes()...), priv, nil
}

// SealMKHW encrypts plaintext to an X-Wing public key and returns an MKHW envelope.
// AAD is bound through HPKE Sender.Seal so the org id stays authenticated.
func SealMKHW(publicKey, plaintext, aad []byte) ([]byte, error) {
	kem := hpke.MLKEM768X25519()
	if kem.ID() != SuiteXWing {
		return nil, fmt.Errorf("X-Wing KEM id 0x%04x does not match suite 0x%04x", kem.ID(), SuiteXWing)
	}
	pk, err := kem.NewPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("parse X-Wing public key: %w", err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(mkhwInfo))
	if err != nil {
		return nil, fmt.Errorf("X-Wing HPKE sender: %w", err)
	}
	ct, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, fmt.Errorf("X-Wing HPKE seal: %w", err)
	}
	return encodeMKHW(SuiteXWing, enc, ct), nil
}

// ValidateMKHW parses an MKHW envelope and rejects unknown versions and suite ids.
func ValidateMKHW(blob []byte) error {
	suite, _, _, err := parseMKHW(blob)
	if err != nil {
		return err
	}
	if suite != SuiteXWing {
		return &UnsupportedSuiteError{Suite: suite}
	}
	return nil
}

// OpenMKHW decrypts an MKHW envelope with an X-Wing private key.
// Unknown versions and suite ids fail closed and never fall through to ECIES.
func OpenMKHW(privateKey, blob, aad []byte) ([]byte, error) {
	suite, enc, ct, err := parseMKHW(blob)
	if err != nil {
		return nil, err
	}
	if suite != SuiteXWing {
		return nil, &UnsupportedSuiteError{Suite: suite}
	}
	kem := hpke.MLKEM768X25519()
	sk, err := kem.NewPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid X-Wing private key", ErrMKHWMalformed)
	}
	recipient, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(mkhwInfo))
	if err != nil {
		return nil, fmt.Errorf("X-Wing HPKE recipient: %w", err)
	}
	plain, err := recipient.Open(aad, ct)
	if err != nil {
		return nil, fmt.Errorf("X-Wing HPKE open: %w", err)
	}
	return plain, nil
}

func encodeMKHW(suite uint16, enc, ct []byte) []byte {
	out := make([]byte, mkhwHeaderSize+len(enc)+len(ct))
	copy(out[:4], MKHWMagic)
	out[4] = MKHWVersion
	binary.BigEndian.PutUint16(out[5:7], suite)
	binary.BigEndian.PutUint32(out[7:11], uint32(len(enc)))
	copy(out[11:], enc)
	copy(out[11+len(enc):], ct)
	return out
}

func parseMKHW(blob []byte) (suite uint16, enc, ct []byte, err error) {
	if !IsMKHW(blob) || len(blob) < mkhwHeaderSize {
		return 0, nil, nil, ErrMKHWMalformed
	}
	if blob[4] != MKHWVersion {
		return 0, nil, nil, fmt.Errorf("%w %d", ErrMKHWUnsupportedVersion, blob[4])
	}
	suite = binary.BigEndian.Uint16(blob[5:7])
	encLen := binary.BigEndian.Uint32(blob[7:11])
	if encLen == 0 || uint64(mkhwHeaderSize)+uint64(encLen) > uint64(len(blob)) {
		return 0, nil, nil, ErrMKHWMalformed
	}
	encStart := mkhwHeaderSize
	encEnd := encStart + int(encLen)
	enc = blob[encStart:encEnd]
	ct = blob[encEnd:]
	if len(ct) == 0 {
		return 0, nil, nil, ErrMKHWMalformed
	}
	return suite, enc, ct, nil
}
