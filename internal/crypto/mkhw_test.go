package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
)

func TestXWingKEMID(t *testing.T) {
	if id := hpke.MLKEM768X25519().ID(); id != SuiteXWing {
		t.Fatalf("MLKEM768X25519 id = 0x%04x, want 0x%04x", id, SuiteXWing)
	}
}

func TestMKHWRoundTrip(t *testing.T) {
	pub, priv, err := GenerateXWingKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ZeroizeBytes(priv) })
	plain := []byte("layer-1-blob")
	aad := []byte("org-001")
	blob, err := SealMKHW(pub, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !IsMKHW(blob) {
		t.Fatal("sealed blob missing MKHW magic")
	}
	if blob[0] == 0x04 {
		t.Fatal("MKHW blob must not start with 0x04")
	}
	got, err := OpenMKHW(priv, blob, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext = %q", got)
	}
	if _, err := OpenMKHW(priv, blob, []byte("other-org")); err == nil {
		t.Fatal("opened with wrong AAD")
	}
}

func TestMKHWUnsupportedSuite(t *testing.T) {
	blob := encodeMKHW(0x0050, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16))
	_, err := OpenMKHW([]byte("unused"), blob, nil)
	var suiteErr *UnsupportedSuiteError
	if !errors.As(err, &suiteErr) || suiteErr.Suite != 0x0050 {
		t.Fatalf("err = %v", err)
	}
	if suiteErr.Error() != "unsupported MKHW suite 0x0050" {
		t.Fatalf("message = %q", suiteErr.Error())
	}
}

func TestMKHWMalformedAndVersion(t *testing.T) {
	if _, err := OpenMKHW(nil, []byte("MKHW"), nil); !errors.Is(err, ErrMKHWMalformed) {
		t.Fatalf("short blob err = %v", err)
	}
	blob := encodeMKHW(SuiteXWing, []byte("enc"), []byte("ct"))
	blob[4] = 2
	if _, err := OpenMKHW(nil, blob, nil); !errors.Is(err, ErrMKHWUnsupportedVersion) {
		t.Fatalf("version err = %v", err)
	}
	trunc := encodeMKHW(SuiteXWing, bytes.Repeat([]byte{3}, 8), []byte("x"))
	binary.BigEndian.PutUint32(trunc[7:11], 4096)
	if _, err := OpenMKHW(nil, trunc, nil); !errors.Is(err, ErrMKHWMalformed) {
		t.Fatalf("oversize enc err = %v", err)
	}
}

func TestECIESStillRoundTripsBesideMKHW(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("legacy-ecies")
	ct, err := ECIESEncrypt(&key.PublicKey, plain, "envsync-ecies-v1", "org-001", []byte("org-001"))
	if err != nil {
		t.Fatal(err)
	}
	if IsMKHW(ct) {
		t.Fatal("ECIES output started with MKHW")
	}
	if ct[0] != 0x04 {
		t.Fatalf("leading byte = 0x%02x, want 0x04", ct[0])
	}
	got, err := ECIESDecrypt(key, ct, "envsync-ecies-v1", "org-001", []byte("org-001"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext = %q", got)
	}
}

func TestMemberHybridWrapRoundTripAndLegacy(t *testing.T) {
	member, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orgCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orgCABytes := MarshalECPrivateKey(orgCA)
	defer ZeroizeBytes(orgCABytes)

	eph, wrapped, err := WrapKeyForMemberHybrid(&member.PublicKey, "org-001", orgCABytes)
	if err != nil {
		t.Fatal(err)
	}
	if !IsMemberHybridWrap(wrapped) {
		t.Fatal("hybrid wrap missing MKHM magic")
	}
	got, err := UnwrapKeyForMemberHybrid(member, "org-001", eph, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orgCABytes) {
		t.Fatal("hybrid unwrap mismatch")
	}

	legacyEph, legacyWrap, err := WrapKeyForMember(&member.PublicKey, orgCABytes)
	if err != nil {
		t.Fatal(err)
	}
	if IsMemberHybridWrap(legacyWrap) {
		t.Fatal("legacy wrap classified as hybrid")
	}
	legacyGot, err := UnwrapKeyForMember(member, legacyEph, legacyWrap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(legacyGot, orgCABytes) {
		t.Fatal("legacy unwrap mismatch")
	}
}
