package rewrap_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/rewrap"
)

func TestAllowlist(t *testing.T) {
	types := rewrap.OrgKeySealedCertTypes()
	if len(types) != 2 || types[0] != "org_intermediate_ca" || types[1] != "member" {
		t.Fatalf("allowlist = %v", types)
	}
	if rewrap.CertTypeOrgIntermediateCA != "org_intermediate_ca" {
		t.Fatalf("cert type = %s", rewrap.CertTypeOrgIntermediateCA)
	}
}

func TestDryRunZeroInScopeRowsReportsTotalScanned(t *testing.T) {
	f := newFixture(t)
	delete(f.store.kvs, "kv1")
	delete(f.store.kvs, "kv2")
	delete(f.store.kvs, "kv3")
	delete(f.store.certs, "ca1")
	delete(f.store.certs, "ca2")
	delete(f.store.certs, f.memberID)
	out, err := f.run(t, true)
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	want := fmt.Sprintf("mode=dry-run orgs=0\ntotal scanned=0\nkey_versions scanned=0 rewrapped=0 failed=0\ncertificates cert_type=%s scanned=0 rewrapped=0 failed=0\ncertificates cert_type=%s scanned=0 rewrapped=0 failed=0\norg_wrap_keys scanned=0 rewrapped=0 failed=0\norg_bootstrap_grants scanned=0 rewrapped=0 failed=0\n", rewrap.CertTypeOrgIntermediateCA, rewrap.CertTypeMember)
	if out != want {
		t.Fatalf("report:\n%s", out)
	}
	if f.store.read[f.memberID] || f.store.read[f.leafID] {
		t.Fatal("out-of-scope certificate was read")
	}
	if f.store.updates != 0 || f.store.commits != 0 {
		t.Fatalf("writes recorded updates=%d commits=%d", f.store.updates, f.store.commits)
	}
}

func TestRewrapDryRun(t *testing.T) {
	f := newFixture(t)
	before := f.store.snapshot()
	out, err := f.run(t, true)
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if out != wantReport("dry-run", 3, 0, 2, 0, 1, 1, 0) {
		t.Fatalf("report:\n%s", out)
	}
	assertNoKeyHex(t, out, f.oldKey, f.newKey)
	assertSame(t, f.store, before)
	if f.store.updates != 0 || f.store.commits != 0 {
		t.Fatalf("writes recorded updates=%d commits=%d", f.store.updates, f.store.commits)
	}
	if f.store.wrapLocks != 0 {
		t.Fatalf("dry-run wrap locks = %d", f.store.wrapLocks)
	}
	if f.store.rollbacks != 1 {
		t.Fatalf("rollbacks = %d", f.store.rollbacks)
	}
	if len(f.store.begins) != 1 || !f.store.begins[0] {
		t.Fatalf("begins = %v, want one read-only transaction", f.store.begins)
	}
	assertScope(t, f, true)
}

func TestRewrapCommit(t *testing.T) {
	f := newFixture(t)
	memberBefore := f.store.ciphertext(f.memberID)
	leafBefore := f.store.ciphertext(f.leafID)
	out, err := f.run(t, false)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if out != wantReport("commit", 3, 0, 2, 0, 1, 1, 0) {
		t.Fatalf("report:\n%s", out)
	}
	assertNoKeyHex(t, out, f.oldKey, f.newKey)
	if f.store.updates != 6 || f.store.commits != 1 || f.store.rollbacks != 0 {
		t.Fatalf("updates=%d commits=%d rollbacks=%d", f.store.updates, f.store.commits, f.store.rollbacks)
	}
	if f.store.wrapLocks != 1 {
		t.Fatalf("wrap locks = %d", f.store.wrapLocks)
	}
	if len(f.store.begins) != 1 || f.store.begins[0] {
		t.Fatalf("begins = %v, want one read-write transaction", f.store.begins)
	}
	assertScope(t, f, true)
	if bytes.Equal(f.store.ciphertext(f.memberID), memberBefore) {
		t.Fatal("managed member key was not rewrapped")
	}
	if !bytes.Equal(f.store.ciphertext(f.leafID), leafBefore) {
		t.Fatal("out-of-scope certificate bytes changed")
	}

	for id, plain := range f.plains {
		ct := f.store.ciphertext(id)
		if bytes.Equal(ct, f.original[id]) {
			t.Fatalf("%s ciphertext was not rewritten", id)
		}
		got := mustOpen(t, f.newKey, f.orgOf[id], ct, f.aads[id])
		if !bytes.Equal(got, plain) {
			t.Fatalf("%s plaintext mismatch", id)
		}
		crypto.ZeroizeBytes(got)
		mustNotOpen(t, f.oldKey, f.orgOf[id], ct, f.aads[id])
	}
}

func TestMemberKeyEnvelopeSelectedAndOrgCARewrapped(t *testing.T) {
	oldKey, newKey := twoKeys(t)
	t.Cleanup(func() {
		crypto.ZeroizeBytes(oldKey)
		crypto.ZeroizeBytes(newKey)
	})

	memberKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	memberPlain := crypto.MarshalECPrivateKey(memberKey)
	t.Cleanup(func() { crypto.ZeroizeBytes(memberPlain) })

	const (
		orgID        = "org-a"
		memberSerial = "mem-serial"
		caSerial     = "ca-serial"
	)
	memberAAD := []byte(keys.MemberKeyAAD(orgID, memberSerial))
	if string(memberAAD) != "member-key:"+orgID+":"+memberSerial {
		t.Fatalf("member AAD = %q", memberAAD)
	}
	caAAD := []byte("org-ca-key:" + orgID + ":" + caSerial)
	caPlain := randomBytes(t, 48)
	t.Cleanup(func() { crypto.ZeroizeBytes(caPlain) })

	memberCT := mustSeal(t, oldKey, orgID, memberPlain, memberAAD)
	caCT := mustSeal(t, oldKey, orgID, caPlain, caAAD)
	if _, err := crypto.UnmarshalECPrivateKey(memberCT); err == nil {
		t.Fatal("member-key envelope parsed as a raw private key")
	}
	mustNotOpen(t, oldKey, orgID, memberCT, caAAD)

	store := newMemStore()
	store.certs["mem1"] = rewrap.CertificateRow{
		ID:                  "mem1",
		OrgID:               orgID,
		SerialNumber:        memberSerial,
		CertType:            rewrap.CertTypeMember,
		EncryptedPrivateKey: memberCT,
	}
	store.certs["ca1"] = rewrap.CertificateRow{
		ID:                  "ca1",
		OrgID:               orgID,
		SerialNumber:        caSerial,
		CertType:            rewrap.CertTypeOrgIntermediateCA,
		EncryptedPrivateKey: caCT,
	}
	store.certs["leaf1"] = rewrap.CertificateRow{
		ID:                  "leaf1",
		OrgID:               orgID,
		SerialNumber:        "leaf-serial",
		CertType:            "leaf",
		EncryptedPrivateKey: []byte("out-of-scope"),
	}

	var buf bytes.Buffer
	err = rewrap.Run(context.Background(), store, rewrap.Options{
		OldKey:  oldKey,
		NewKey:  newKey,
		DryRun:  false,
		Confirm: true,
	}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	assertNoKeyHex(t, out, oldKey, newKey, memberPlain)
	if strings.Contains(out, "member-key:") || strings.Contains(out, "org-ca-key:") {
		t.Fatal("report contains associated data")
	}

	if len(store.listedTypes) != 2 || store.listedTypes[0] != rewrap.CertTypeOrgIntermediateCA || store.listedTypes[1] != rewrap.CertTypeMember {
		t.Fatalf("listed types = %v", store.listedTypes)
	}
	if !store.read["mem1"] || !store.read["ca1"] || store.read["leaf1"] {
		t.Fatal("certificate selection is wrong")
	}
	if store.updates != 2 || store.commits != 1 {
		t.Fatalf("updates=%d commits=%d", store.updates, store.commits)
	}

	rewrappedMember := store.ciphertext("mem1")
	if bytes.Equal(rewrappedMember, memberCT) {
		t.Fatal("member-key envelope was not rewrapped")
	}
	got := mustOpen(t, newKey, orgID, rewrappedMember, memberAAD)
	if !bytes.Equal(got, memberPlain) {
		t.Fatal("member-key envelope did not open with the new root key")
	}
	crypto.ZeroizeBytes(got)
	mustNotOpen(t, oldKey, orgID, rewrappedMember, memberAAD)
	mustNotOpen(t, newKey, orgID, rewrappedMember, caAAD)

	rewrappedCA := store.ciphertext("ca1")
	if bytes.Equal(rewrappedCA, caCT) {
		t.Fatal("org CA row was not rewrapped")
	}
	got = mustOpen(t, newKey, orgID, rewrappedCA, caAAD)
	if !bytes.Equal(got, caPlain) {
		t.Fatal("org CA row did not open with the new root key")
	}
	crypto.ZeroizeBytes(got)
	mustNotOpen(t, oldKey, orgID, rewrappedCA, caAAD)
	if !bytes.Equal(store.ciphertext("leaf1"), []byte("out-of-scope")) {
		t.Fatal("out-of-scope certificate changed")
	}

	if !strings.Contains(out, "certificates cert_type="+rewrap.CertTypeMember+" scanned=1 rewrapped=1 failed=0\n") {
		t.Fatalf("report:\n%s", out)
	}
	if !strings.Contains(out, "certificates cert_type="+rewrap.CertTypeOrgIntermediateCA+" scanned=1 rewrapped=1 failed=0\n") {
		t.Fatalf("report:\n%s", out)
	}
	if !strings.Contains(out, "org_wrap_keys scanned=0 rewrapped=0 failed=0\n") {
		t.Fatalf("report:\n%s", out)
	}
	if !strings.Contains(out, "org_bootstrap_grants scanned=0 rewrapped=0 failed=0\n") {
		t.Fatalf("report:\n%s", out)
	}
}

func TestRewrapOrgWrapKeysAndBootstrapGrants(t *testing.T) {
	f := newFixture(t)
	wrapPlain := randomBytes(t, 32)
	t.Cleanup(func() { crypto.ZeroizeBytes(wrapPlain) })
	grantPlain := []byte("bootstrap-session-token")
	wrapAAD := keys.OrgWrapKeyAAD("org-a", crypto.SuiteXWing)
	grantAAD := keys.BootstrapSessionAAD("org-a")
	wrapCT := mustSeal(t, f.oldKey, "org-a", wrapPlain, wrapAAD)
	grantCT := mustSeal(t, f.oldKey, "org-a", grantPlain, grantAAD)
	f.store.wrapKeys["org-a"] = rewrap.OrgWrapKeyRow{
		OrgID:               "org-a",
		Suite:               crypto.SuiteXWing,
		EncryptedPrivateKey: wrapCT,
	}
	f.store.grants["org-a"] = rewrap.BootstrapGrantRow{
		OrgID:        "org-a",
		SessionToken: grantCT,
	}

	out, err := f.run(t, false)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if !strings.Contains(out, "org_wrap_keys scanned=1 rewrapped=1 failed=0\n") {
		t.Fatalf("report:\n%s", out)
	}
	if !strings.Contains(out, "org_bootstrap_grants scanned=1 rewrapped=1 failed=0\n") {
		t.Fatalf("report:\n%s", out)
	}
	if f.store.updates != 8 || f.store.commits != 1 {
		t.Fatalf("updates=%d commits=%d", f.store.updates, f.store.commits)
	}

	rewrappedWrap := f.store.ciphertext("wrap:org-a")
	if bytes.Equal(rewrappedWrap, wrapCT) {
		t.Fatal("org wrap key was not rewrapped")
	}
	got := mustOpen(t, f.newKey, "org-a", rewrappedWrap, wrapAAD)
	if !bytes.Equal(got, wrapPlain) {
		t.Fatal("org wrap key did not open with the new root key")
	}
	crypto.ZeroizeBytes(got)
	mustNotOpen(t, f.oldKey, "org-a", rewrappedWrap, wrapAAD)

	rewrappedGrant := f.store.ciphertext("grant:org-a")
	if bytes.Equal(rewrappedGrant, grantCT) {
		t.Fatal("bootstrap grant was not rewrapped")
	}
	got = mustOpen(t, f.newKey, "org-a", rewrappedGrant, grantAAD)
	if !bytes.Equal(got, grantPlain) {
		t.Fatal("bootstrap grant did not open with the new root key")
	}
	crypto.ZeroizeBytes(got)
	mustNotOpen(t, f.oldKey, "org-a", rewrappedGrant, grantAAD)
}

func TestRewrapFailsIfWrapKeyRemainsOnOldRoot(t *testing.T) {
	f := newFixture(t)
	latePlain := randomBytes(t, 32)
	t.Cleanup(func() { crypto.ZeroizeBytes(latePlain) })
	lateAAD := keys.OrgWrapKeyAAD("org-late", crypto.SuiteXWing)
	lateCT := mustSeal(t, f.oldKey, "org-late", latePlain, lateAAD)
	f.store.lateWrapKeys = []rewrap.OrgWrapKeyRow{{
		OrgID:               "org-late",
		Suite:               crypto.SuiteXWing,
		EncryptedPrivateKey: lateCT,
	}}
	_, err := f.run(t, false)
	if err == nil {
		t.Fatal("expected leftover wrap key to fail")
	}
	if !strings.Contains(err.Error(), "still sealed to the current root key") {
		t.Fatalf("err = %v", err)
	}
	if f.store.commits != 0 {
		t.Fatalf("commits = %d", f.store.commits)
	}
}

func TestOutputOmitsKeyHex(t *testing.T) {
	dry := newFixture(t)
	dryOut, err := dry.run(t, true)
	if err != nil {
		t.Fatal(err)
	}
	assertNoKeyHex(t, dryOut, dry.oldKey, dry.newKey)

	committed := newFixture(t)
	commitOut, err := committed.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	assertNoKeyHex(t, commitOut, committed.oldKey, committed.newKey)

	aborted := newFixture(t)
	aborted.corrupt("kv2")
	abortOut, abortErr := aborted.run(t, false)
	if abortErr == nil {
		t.Fatal("expected decrypt failure")
	}
	assertNoKeyHex(t, abortOut+"\n"+abortErr.Error(), aborted.oldKey, aborted.newKey)
}

func TestRewrapAbortsWhenRowCannotDecrypt(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		name := "commit"
		if dryRun {
			name = "dry-run"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.corrupt("kv2")
			base := f.store.snapshot()
			out, err := f.run(t, dryRun)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), "could not be decrypted") || !strings.Contains(err.Error(), "1 ") && !strings.HasSuffix(err.Error(), "1") {
				t.Fatalf("err = %v", err)
			}
			mode := "commit"
			if dryRun {
				mode = "dry-run"
			}
			if out != wantReport(mode, 0, 1, 0, 0, 1, 0, 0) {
				t.Fatalf("report:\n%s", out)
			}
			assertNoKeyHex(t, out+"\n"+err.Error(), f.oldKey, f.newKey)
			assertSame(t, f.store, base)
			if f.store.updates != 0 || f.store.commits != 0 {
				t.Fatalf("writes recorded updates=%d commits=%d", f.store.updates, f.store.commits)
			}
			got := mustOpen(t, f.oldKey, f.orgOf["kv1"], f.store.ciphertext("kv1"), f.aads["kv1"])
			if !bytes.Equal(got, f.plains["kv1"]) {
				t.Fatal("kv1 changed")
			}
			crypto.ZeroizeBytes(got)
			mustNotOpen(t, f.newKey, f.orgOf["kv1"], f.store.ciphertext("kv1"), f.aads["kv1"])
			if !f.store.read["ca1"] || !f.store.read[f.memberID] || f.store.read[f.leafID] {
				t.Fatal("certificate read set is wrong")
			}
		})
	}
}

func TestRewrapRefusesSameKey(t *testing.T) {
	key := randomBytes(t, 32)
	t.Cleanup(func() { crypto.ZeroizeBytes(key) })
	copyKey := append([]byte(nil), key...)
	t.Cleanup(func() { crypto.ZeroizeBytes(copyKey) })

	for _, dryRun := range []bool{true, false} {
		var buf bytes.Buffer
		err := rewrap.Run(context.Background(), denyStore{}, rewrap.Options{
			OldKey:  key,
			NewKey:  copyKey,
			DryRun:  dryRun,
			Confirm: true,
		}, &buf)
		if !errors.Is(err, rewrap.ErrSameRootKey) {
			t.Fatalf("dry-run=%t err=%v", dryRun, err)
		}
		if buf.Len() != 0 {
			t.Fatal("same-key refusal produced output")
		}
		assertNoKeyHex(t, err.Error(), key)
	}
}

func TestRewrapRefusesActiveRootEscrow(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		f := newFixture(t)
		f.store.active = true
		before := f.store.snapshot()
		out, err := f.run(t, dryRun)
		if !errors.Is(err, rewrap.ErrActiveRootEscrow) {
			t.Fatalf("dry-run=%t err=%v", dryRun, err)
		}
		msg := err.Error()
		if strings.Contains(msg, "re-split") || strings.Contains(msg, "resplit") {
			t.Fatalf("err tells the operator to re-split: %v", err)
		}
		for _, phrase := range []string{
			"does not support deployments with an active root escrow set",
			"without changing data",
			"out of scope",
		} {
			if !strings.Contains(msg, phrase) {
				t.Fatalf("err = %q, missing %q", msg, phrase)
			}
		}
		if out != "" {
			t.Fatalf("output = %q", out)
		}
		if len(f.store.begins) != 0 || f.store.updates != 0 || f.store.commits != 0 {
			t.Fatal("transaction or write started")
		}
		assertSame(t, f.store, before)
		assertNoKeyHex(t, err.Error(), f.oldKey, f.newKey)
	}
}

func TestCommitOutcomeUnknown(t *testing.T) {
	commitErr := errors.New("commit acknowledgement lost")

	t.Run("commit", func(t *testing.T) {
		f := newFixture(t)
		before := f.store.snapshot()
		f.store.commitErr = commitErr
		out, err := f.run(t, false)
		if !errors.Is(err, rewrap.ErrCommitOutcomeUnknown) {
			t.Fatalf("err=%v", err)
		}
		if !errors.Is(err, commitErr) {
			t.Fatalf("commit error not wrapped: %v", err)
		}
		if errors.Is(err, rewrap.ErrCommittedReportFailed) {
			t.Fatal("uncertain commit reported as committed")
		}
		assertUnknownCommitGuidance(t, err.Error())
		if out != "" {
			t.Fatalf("report written despite uncertain commit: %q", out)
		}
		if f.store.commits != 0 || f.store.updates == 0 {
			t.Fatalf("commits=%d updates=%d", f.store.commits, f.store.updates)
		}
		assertSame(t, f.store, before)
	})

	t.Run("dry-run", func(t *testing.T) {
		f := newFixture(t)
		f.store.commitErr = commitErr
		if _, err := f.run(t, true); err != nil {
			t.Fatalf("dry-run err=%v", err)
		}
		if f.store.commits != 0 {
			t.Fatal("dry-run committed")
		}
	})

	t.Run("decrypt failure", func(t *testing.T) {
		f := newFixture(t)
		f.corrupt("kv2")
		_, err := f.run(t, false)
		if err == nil || errors.Is(err, rewrap.ErrCommitOutcomeUnknown) {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestReportWriteFailure(t *testing.T) {
	sinkErr := errors.New("report sink failed")

	t.Run("commit", func(t *testing.T) {
		f := newFixture(t)
		err := rewrap.Run(context.Background(), f.store, rewrap.Options{
			OldKey:  f.oldKey,
			NewKey:  f.newKey,
			DryRun:  false,
			Confirm: true,
		}, failWriter{err: sinkErr})
		if !errors.Is(err, rewrap.ErrCommittedReportFailed) {
			t.Fatalf("err=%v", err)
		}
		if !errors.Is(err, sinkErr) {
			t.Fatalf("write error not wrapped: %v", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "COMMITTED") || !strings.Contains(msg, "miniKMS must now be started with the new root key") {
			t.Fatalf("err=%v", err)
		}
		assertNoKeyHex(t, msg, f.oldKey, f.newKey)
		if f.store.commits != 1 || f.store.updates == 0 {
			t.Fatalf("commits=%d updates=%d", f.store.commits, f.store.updates)
		}
		for id, plain := range f.plains {
			ct := f.store.ciphertext(id)
			if bytes.Equal(ct, f.original[id]) {
				t.Fatalf("%s was not committed", id)
			}
			got := mustOpen(t, f.newKey, f.orgOf[id], ct, f.aads[id])
			if !bytes.Equal(got, plain) {
				t.Fatalf("%s plaintext mismatch after commit", id)
			}
			crypto.ZeroizeBytes(got)
			mustNotOpen(t, f.oldKey, f.orgOf[id], ct, f.aads[id])
		}
	})

	t.Run("dry-run", func(t *testing.T) {
		f := newFixture(t)
		before := f.store.snapshot()
		err := rewrap.Run(context.Background(), f.store, rewrap.Options{
			OldKey: f.oldKey,
			NewKey: f.newKey,
			DryRun: true,
		}, failWriter{err: sinkErr})
		if err == nil {
			t.Fatal("expected report write error")
		}
		if errors.Is(err, rewrap.ErrCommittedReportFailed) {
			t.Fatal("dry-run report failure reported as committed")
		}
		if !errors.Is(err, sinkErr) {
			t.Fatalf("err=%v", err)
		}
		if strings.Contains(err.Error(), "COMMITTED") {
			t.Fatalf("dry-run err=%v", err)
		}
		assertNoKeyHex(t, err.Error(), f.oldKey, f.newKey)
		if f.store.commits != 0 || f.store.updates != 0 {
			t.Fatalf("commits=%d updates=%d", f.store.commits, f.store.updates)
		}
		assertSame(t, f.store, before)
	})

	t.Run("decrypt failure", func(t *testing.T) {
		f := newFixture(t)
		f.corrupt("kv2")
		before := f.store.snapshot()
		err := rewrap.Run(context.Background(), f.store, rewrap.Options{
			OldKey:  f.oldKey,
			NewKey:  f.newKey,
			DryRun:  false,
			Confirm: true,
		}, failWriter{err: sinkErr})
		if err == nil {
			t.Fatal("expected report write error")
		}
		if errors.Is(err, rewrap.ErrCommittedReportFailed) {
			t.Fatal("rolled-back rewrap reported as committed")
		}
		if !errors.Is(err, sinkErr) {
			t.Fatalf("err=%v", err)
		}
		assertNoKeyHex(t, err.Error(), f.oldKey, f.newKey)
		if f.store.commits != 0 || f.store.updates != 0 {
			t.Fatalf("commits=%d updates=%d", f.store.commits, f.store.updates)
		}
		assertSame(t, f.store, before)
	})
}

type failWriter struct {
	err error
}

func (w failWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestRewrapRefusesUnconfirmedWrite(t *testing.T) {
	oldKey := randomBytes(t, 32)
	newKey := randomBytes(t, 32)
	t.Cleanup(func() {
		crypto.ZeroizeBytes(oldKey)
		crypto.ZeroizeBytes(newKey)
	})
	var buf bytes.Buffer
	err := rewrap.Run(context.Background(), denyStore{}, rewrap.Options{
		OldKey: oldKey,
		NewKey: newKey,
		DryRun: false,
	}, &buf)
	if !errors.Is(err, rewrap.ErrConfirmRequired) {
		t.Fatalf("err=%v", err)
	}
	if buf.Len() != 0 {
		t.Fatal("unconfirmed run produced output")
	}
	assertNoKeyHex(t, err.Error(), oldKey, newKey)
}

func TestLoadNewRootKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	other := bytes.Repeat([]byte{0xab}, 32)
	t.Cleanup(func() {
		crypto.ZeroizeBytes(key)
		crypto.ZeroizeBytes(other)
	})
	keyHex := hex.EncodeToString(key)
	t.Setenv("MINIKMS_ROOT_KEY", hex.EncodeToString(other))
	t.Setenv("MINIKMS_NEW_ROOT_KEY", hex.EncodeToString(other))

	if _, err := rewrap.LoadNewRootKey(""); err == nil {
		t.Fatal("empty path accepted")
	}
	missing := filepath.Join(t.TempDir(), "missing.key")
	_, err := rewrap.LoadNewRootKey(missing)
	if err == nil {
		t.Fatal("missing file accepted")
	}
	assertNoKeyHex(t, err.Error(), key, other)

	path := filepath.Join(t.TempDir(), "new.key")
	if err := os.WriteFile(path, []byte(keyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rewrap.LoadNewRootKey(path); err == nil {
		t.Fatal("loose permissions accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := rewrap.LoadNewRootKey(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { crypto.ZeroizeBytes(got) })
	if subtle.ConstantTimeCompare(got, key) != 1 {
		t.Fatal("new key bytes mismatch")
	}
	if subtle.ConstantTimeCompare(got, other) == 1 {
		t.Fatal("new key followed an environment variable")
	}

	bad := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(bad, []byte("zzzz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rewrap.LoadNewRootKey(bad); err == nil {
		t.Fatal("invalid hex accepted")
	}
	shortPath := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(shortPath, []byte(hex.EncodeToString(key[:16])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rewrap.LoadNewRootKey(shortPath); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestLoadCurrentRootKey(t *testing.T) {
	key := randomBytes(t, 32)
	t.Cleanup(func() { crypto.ZeroizeBytes(key) })
	keyHex := hex.EncodeToString(key)
	got, err := rewrap.LoadCurrentRootKey(keyHex, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { crypto.ZeroizeBytes(got) })
	if subtle.ConstantTimeCompare(got, key) != 1 {
		t.Fatal("current key bytes mismatch")
	}

	path := filepath.Join(t.TempDir(), "current.key")
	if err := os.WriteFile(path, []byte(keyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rewrap.LoadCurrentRootKey(keyHex, path); err == nil {
		t.Fatal("two sources accepted")
	}
	if _, err := rewrap.LoadCurrentRootKey("", ""); err == nil {
		t.Fatal("empty source accepted")
	}
}

func wantReport(mode string, kvRewrapped, kvFailed, certRewrapped, certFailed, memberScanned, memberRewrapped, memberFailed int) string {
	total := 3 + 2 + memberScanned
	return fmt.Sprintf("mode=%s orgs=2\ntotal scanned=%d\nkey_versions scanned=3 rewrapped=%d failed=%d\ncertificates cert_type=%s scanned=2 rewrapped=%d failed=%d\ncertificates cert_type=%s scanned=%d rewrapped=%d failed=%d\norg_wrap_keys scanned=0 rewrapped=0 failed=0\norg_bootstrap_grants scanned=0 rewrapped=0 failed=0\n",
		mode, total, kvRewrapped, kvFailed, rewrap.CertTypeOrgIntermediateCA, certRewrapped, certFailed, rewrap.CertTypeMember, memberScanned, memberRewrapped, memberFailed)
}

func assertUnknownCommitGuidance(t *testing.T, text string) {
	t.Helper()
	if !strings.Contains(strings.ToLower(text), "keep minikms stopped") {
		t.Fatalf("text=%q missing keep miniKMS stopped", text)
	}
	for _, phrase := range []string{
		"distinct trial key",
		"MINIKMS_ROOT_KEY_FILE",
		"--new-key-file",
		"Check A",
		"Check B",
		"conclusive only if it exits 0",
		"reports zero failures",
		"scanned at least one in-scope row",
		"key_versions + certificates + org_wrap_keys + org_bootstrap_grants scanned > 0",
		"total scanned",
		"the commit did not land",
		"the commit landed",
		"both checks scan zero rows",
		"neither is conclusive",
		"the outcome stays unknown",
		"restore from the pre-rotation DB dump with the old key",
		"or investigate",
		"Delete the trial key file afterwards",
	} {
		if !strings.Contains(text, phrase) {
			t.Fatalf("text=%q missing %q", text, phrase)
		}
	}
	for _, phrase := range []string{
		"otherwise it did not",
		"any different file",
		"Only if Check A exits 0 with zero failures",
		"Only if Check B exits 0 with zero failures",
	} {
		if strings.Contains(text, phrase) {
			t.Fatalf("text=%q contains %q", text, phrase)
		}
	}
}

func assertNoKeyHex(t *testing.T, text string, keys ...[]byte) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, key := range keys {
		encoded := hex.EncodeToString(key)
		if encoded != "" && strings.Contains(lower, encoded) {
			t.Fatal("output contains root key hex")
		}
	}
}

func assertSame(t *testing.T, store *memStore, before map[string][]byte) {
	t.Helper()
	after := store.snapshot()
	if len(after) != len(before) {
		t.Fatal("row set changed")
	}
	for id, ct := range before {
		if !bytes.Equal(after[id], ct) {
			t.Fatalf("row %s was written", id)
		}
	}
}

func assertScope(t *testing.T, f *fixture, readInScope bool) {
	t.Helper()
	if readInScope && (!f.store.read["ca1"] || !f.store.read["ca2"] || !f.store.read[f.memberID]) {
		t.Fatal("in-scope certificates were not read")
	}
	if f.store.read[f.leafID] {
		t.Fatal("out-of-scope certificate was read")
	}
	if len(f.store.listedTypes) != 2 || f.store.listedTypes[0] != rewrap.CertTypeOrgIntermediateCA || f.store.listedTypes[1] != rewrap.CertTypeMember {
		t.Fatalf("listed types = %v", f.store.listedTypes)
	}
}

func mustOpen(t *testing.T, root []byte, orgID string, ciphertext, aad []byte) []byte {
	t.Helper()
	orgKey, err := crypto.DeriveOrgMasterKey(root, orgID)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	t.Cleanup(func() { crypto.ZeroizeBytes(orgKey) })
	plain, err := crypto.Decrypt(orgKey, ciphertext, aad)
	if err != nil {
		t.Fatal("decrypt failed")
	}
	return plain
}

func mustNotOpen(t *testing.T, root []byte, orgID string, ciphertext, aad []byte) {
	t.Helper()
	orgKey, err := crypto.DeriveOrgMasterKey(root, orgID)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	t.Cleanup(func() { crypto.ZeroizeBytes(orgKey) })
	plain, err := crypto.Decrypt(orgKey, ciphertext, aad)
	crypto.ZeroizeBytes(plain)
	if err == nil {
		t.Fatal("decrypt succeeded")
	}
}

func mustSeal(t *testing.T, root []byte, orgID string, plain, aad []byte) []byte {
	t.Helper()
	orgKey, err := crypto.DeriveOrgMasterKey(root, orgID)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	defer crypto.ZeroizeBytes(orgKey)
	ciphertext, err := crypto.Encrypt(orgKey, plain, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return ciphertext
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

type fixture struct {
	oldKey   []byte
	newKey   []byte
	store    *memStore
	plains   map[string][]byte
	aads     map[string][]byte
	orgOf    map[string]string
	original map[string][]byte
	memberID string
	leafID   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	oldKey, newKey := twoKeys(t)
	f := &fixture{
		oldKey:   oldKey,
		newKey:   newKey,
		store:    newMemStore(),
		plains:   map[string][]byte{},
		aads:     map[string][]byte{},
		orgOf:    map[string]string{},
		original: map[string][]byte{},
		memberID: "mem1",
		leafID:   "leaf1",
	}
	t.Cleanup(func() {
		crypto.ZeroizeBytes(f.oldKey)
		crypto.ZeroizeBytes(f.newKey)
		for _, plain := range f.plains {
			crypto.ZeroizeBytes(plain)
		}
	})
	f.addKV(t, "kv1", "org-a")
	f.addKV(t, "kv2", "org-a")
	f.addKV(t, "kv3", "org-b")
	f.addCert(t, "ca1", "org-a", "11aa", rewrap.CertTypeOrgIntermediateCA, true)
	f.addCert(t, "ca2", "org-b", "pending-orgb0001", rewrap.CertTypeOrgIntermediateCA, true)
	f.addCert(t, f.memberID, "org-a", "mem-serial", "member", true)
	f.aads[f.memberID] = []byte(keys.MemberKeyAAD("org-a", "mem-serial"))
	f.store.certs[f.memberID] = rewrap.CertificateRow{
		ID:                  f.memberID,
		OrgID:               "org-a",
		SerialNumber:        "mem-serial",
		CertType:            "member",
		EncryptedPrivateKey: mustSeal(t, f.oldKey, "org-a", f.plains[f.memberID], f.aads[f.memberID]),
	}
	f.original[f.memberID] = append([]byte(nil), f.store.certs[f.memberID].EncryptedPrivateKey...)
	f.addCert(t, f.leafID, "org-d", "leaf-serial", "leaf", false)
	return f
}

func twoKeys(t *testing.T) ([]byte, []byte) {
	t.Helper()
	for {
		oldKey := randomBytes(t, 32)
		newKey := randomBytes(t, 32)
		if subtle.ConstantTimeCompare(oldKey, newKey) != 1 {
			return oldKey, newKey
		}
		crypto.ZeroizeBytes(oldKey)
		crypto.ZeroizeBytes(newKey)
	}
}

func (f *fixture) addKV(t *testing.T, id, orgID string) {
	t.Helper()
	plain := randomBytes(t, 32)
	aad := []byte("dek:" + orgID)
	ct := mustSeal(t, f.oldKey, orgID, plain, aad)
	f.store.kvs[id] = rewrap.KeyVersionRow{ID: id, OrgID: orgID, EncryptedKey: ct}
	f.plains[id] = plain
	f.aads[id] = aad
	f.orgOf[id] = orgID
	f.original[id] = append([]byte(nil), ct...)
}

func (f *fixture) addCert(t *testing.T, id, orgID, serial, certType string, seal bool) {
	t.Helper()
	var ct []byte
	if seal {
		plain := randomBytes(t, 48)
		aad := []byte("org-ca-key:" + orgID + ":" + serial)
		ct = mustSeal(t, f.oldKey, orgID, plain, aad)
		f.plains[id] = plain
		f.aads[id] = aad
		f.orgOf[id] = orgID
		f.original[id] = append([]byte(nil), ct...)
	} else {
		ct = []byte("out-of-scope:" + id)
	}
	f.store.certs[id] = rewrap.CertificateRow{
		ID:                  id,
		OrgID:               orgID,
		SerialNumber:        serial,
		CertType:            certType,
		EncryptedPrivateKey: ct,
	}
}

func (f *fixture) corrupt(id string) {
	row := f.store.kvs[id]
	row.EncryptedKey = []byte("not-ciphertext")
	f.store.kvs[id] = row
}

func (f *fixture) run(t *testing.T, dryRun bool) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	err := rewrap.Run(context.Background(), f.store, rewrap.Options{
		OldKey:  f.oldKey,
		NewKey:  f.newKey,
		DryRun:  dryRun,
		Confirm: !dryRun,
	}, &buf)
	assertNoKeyHex(t, buf.String(), f.oldKey, f.newKey)
	if err != nil {
		assertNoKeyHex(t, err.Error(), f.oldKey, f.newKey)
	}
	return buf.String(), err
}

type denyStore struct{}

func (denyStore) HasActiveRootEscrow(context.Context) (bool, error) {
	return false, errors.New("store used")
}

func (denyStore) Begin(context.Context, bool) (rewrap.Tx, error) {
	return nil, errors.New("store used")
}

type memStore struct {
	kvs          map[string]rewrap.KeyVersionRow
	certs        map[string]rewrap.CertificateRow
	wrapKeys     map[string]rewrap.OrgWrapKeyRow
	grants       map[string]rewrap.BootstrapGrantRow
	lateWrapKeys []rewrap.OrgWrapKeyRow
	read         map[string]bool
	listedTypes  []string
	active       bool
	begins       []bool
	updates      int
	commits      int
	rollbacks    int
	wrapLocks    int
	commitErr    error
}

func newMemStore() *memStore {
	return &memStore{
		kvs:      map[string]rewrap.KeyVersionRow{},
		certs:    map[string]rewrap.CertificateRow{},
		wrapKeys: map[string]rewrap.OrgWrapKeyRow{},
		grants:   map[string]rewrap.BootstrapGrantRow{},
		read:     map[string]bool{},
	}
}

func (s *memStore) HasActiveRootEscrow(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.active, nil
}

func (s *memStore) Begin(ctx context.Context, readOnly bool) (rewrap.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.begins = append(s.begins, readOnly)
	return &memTx{
		store:        s,
		readOnly:     readOnly,
		kvs:          cloneKeyVersions(s.kvs),
		certs:        cloneCerts(s.certs),
		wrapKeys:     cloneWrapKeys(s.wrapKeys),
		grants:       cloneGrants(s.grants),
		kvOverlay:    map[string][]byte{},
		certOverlay:  map[string][]byte{},
		wrapOverlay:  map[string][]byte{},
		grantOverlay: map[string][]byte{},
	}, nil
}

func (s *memStore) ciphertext(id string) []byte {
	if row, ok := s.kvs[id]; ok {
		return append([]byte(nil), row.EncryptedKey...)
	}
	if row, ok := s.certs[id]; ok {
		return append([]byte(nil), row.EncryptedPrivateKey...)
	}
	if strings.HasPrefix(id, "wrap:") {
		if row, ok := s.wrapKeys[strings.TrimPrefix(id, "wrap:")]; ok {
			return append([]byte(nil), row.EncryptedPrivateKey...)
		}
	}
	if strings.HasPrefix(id, "grant:") {
		if row, ok := s.grants[strings.TrimPrefix(id, "grant:")]; ok {
			return append([]byte(nil), row.SessionToken...)
		}
	}
	return nil
}

func (s *memStore) snapshot() map[string][]byte {
	out := make(map[string][]byte, len(s.kvs)+len(s.certs)+len(s.wrapKeys)+len(s.grants))
	for id := range s.kvs {
		out[id] = s.ciphertext(id)
	}
	for id := range s.certs {
		out[id] = s.ciphertext(id)
	}
	for id := range s.wrapKeys {
		out["wrap:"+id] = s.ciphertext("wrap:" + id)
	}
	for id := range s.grants {
		out["grant:"+id] = s.ciphertext("grant:" + id)
	}
	return out
}

type memTx struct {
	store         *memStore
	readOnly      bool
	kvs           map[string]rewrap.KeyVersionRow
	certs         map[string]rewrap.CertificateRow
	wrapKeys      map[string]rewrap.OrgWrapKeyRow
	grants        map[string]rewrap.BootstrapGrantRow
	kvOverlay     map[string][]byte
	certOverlay   map[string][]byte
	wrapOverlay   map[string][]byte
	grantOverlay  map[string][]byte
	listWrapCalls int
	closed        bool
}

func (t *memTx) LockOrgWrapKeys(context.Context) error {
	if t.readOnly {
		return nil
	}
	t.store.wrapLocks++
	return nil
}

func (t *memTx) ListKeyVersions(context.Context) ([]rewrap.KeyVersionRow, error) {
	ids := sortedIDs(t.kvs)
	out := make([]rewrap.KeyVersionRow, 0, len(ids))
	for _, id := range ids {
		row := t.kvs[id]
		row.EncryptedKey = append([]byte(nil), row.EncryptedKey...)
		out = append(out, row)
	}
	return out, nil
}

func (t *memTx) ListCertificates(_ context.Context, certTypes []string) ([]rewrap.CertificateRow, error) {
	if len(certTypes) == 0 {
		return nil, fmt.Errorf("certificate allowlist is empty")
	}
	t.store.listedTypes = append([]string(nil), certTypes...)
	allowed := make(map[string]struct{}, len(certTypes))
	for _, certType := range certTypes {
		allowed[certType] = struct{}{}
	}
	ids := make([]string, 0, len(t.certs))
	for id := range t.certs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []rewrap.CertificateRow
	for _, id := range ids {
		row := t.certs[id]
		if _, ok := allowed[row.CertType]; !ok {
			continue
		}
		t.store.read[id] = true
		row.EncryptedPrivateKey = append([]byte(nil), row.EncryptedPrivateKey...)
		out = append(out, row)
	}
	return out, nil
}

func (t *memTx) UpdateKeyVersion(_ context.Context, id string, encryptedKey []byte) error {
	t.store.updates++
	if _, ok := t.kvs[id]; !ok {
		return fmt.Errorf("key version not in transaction")
	}
	t.kvOverlay[id] = append([]byte(nil), encryptedKey...)
	return nil
}

func (t *memTx) UpdateCertificate(_ context.Context, id string, encryptedPrivateKey []byte) error {
	t.store.updates++
	row, ok := t.certs[id]
	if !ok {
		return fmt.Errorf("certificate not in transaction")
	}
	if row.CertType != rewrap.CertTypeOrgIntermediateCA && row.CertType != rewrap.CertTypeMember {
		return fmt.Errorf("refusing update outside allowlist")
	}
	t.certOverlay[id] = append([]byte(nil), encryptedPrivateKey...)
	return nil
}

func (t *memTx) ReadKeyVersion(_ context.Context, id string) ([]byte, error) {
	if ct, ok := t.kvOverlay[id]; ok {
		return append([]byte(nil), ct...), nil
	}
	row, ok := t.kvs[id]
	if !ok {
		return nil, fmt.Errorf("key version not in transaction")
	}
	return append([]byte(nil), row.EncryptedKey...), nil
}

func (t *memTx) ReadCertificate(_ context.Context, id string) ([]byte, error) {
	if ct, ok := t.certOverlay[id]; ok {
		return append([]byte(nil), ct...), nil
	}
	row, ok := t.certs[id]
	if !ok {
		return nil, fmt.Errorf("certificate not in transaction")
	}
	return append([]byte(nil), row.EncryptedPrivateKey...), nil
}

func (t *memTx) ListOrgWrapKeys(context.Context) ([]rewrap.OrgWrapKeyRow, error) {
	t.listWrapCalls++
	ids := make([]string, 0, len(t.wrapKeys))
	for id := range t.wrapKeys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]rewrap.OrgWrapKeyRow, 0, len(ids))
	for _, id := range ids {
		row := t.wrapKeys[id]
		t.store.read["wrap:"+id] = true
		if ct, ok := t.wrapOverlay[id]; ok {
			row.EncryptedPrivateKey = append([]byte(nil), ct...)
		} else {
			row.EncryptedPrivateKey = append([]byte(nil), row.EncryptedPrivateKey...)
		}
		out = append(out, row)
	}
	if t.listWrapCalls > 1 {
		for _, row := range t.store.lateWrapKeys {
			cp := row
			cp.EncryptedPrivateKey = append([]byte(nil), row.EncryptedPrivateKey...)
			out = append(out, cp)
		}
	}
	return out, nil
}

func (t *memTx) UpdateOrgWrapKey(_ context.Context, orgID string, encryptedPrivateKey []byte) error {
	t.store.updates++
	if _, ok := t.wrapKeys[orgID]; !ok {
		return fmt.Errorf("org wrap key not in transaction")
	}
	t.wrapOverlay[orgID] = append([]byte(nil), encryptedPrivateKey...)
	return nil
}

func (t *memTx) ReadOrgWrapKey(_ context.Context, orgID string) ([]byte, error) {
	if ct, ok := t.wrapOverlay[orgID]; ok {
		return append([]byte(nil), ct...), nil
	}
	row, ok := t.wrapKeys[orgID]
	if !ok {
		return nil, fmt.Errorf("org wrap key not in transaction")
	}
	return append([]byte(nil), row.EncryptedPrivateKey...), nil
}

func (t *memTx) ListBootstrapGrants(context.Context) ([]rewrap.BootstrapGrantRow, error) {
	ids := make([]string, 0, len(t.grants))
	for id := range t.grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]rewrap.BootstrapGrantRow, 0, len(ids))
	for _, id := range ids {
		row := t.grants[id]
		t.store.read["grant:"+id] = true
		row.SessionToken = append([]byte(nil), row.SessionToken...)
		out = append(out, row)
	}
	return out, nil
}

func (t *memTx) UpdateBootstrapGrant(_ context.Context, orgID string, sessionToken []byte) error {
	t.store.updates++
	if _, ok := t.grants[orgID]; !ok {
		return fmt.Errorf("bootstrap grant not in transaction")
	}
	t.grantOverlay[orgID] = append([]byte(nil), sessionToken...)
	return nil
}

func (t *memTx) ReadBootstrapGrant(_ context.Context, orgID string) ([]byte, error) {
	if ct, ok := t.grantOverlay[orgID]; ok {
		return append([]byte(nil), ct...), nil
	}
	row, ok := t.grants[orgID]
	if !ok {
		return nil, fmt.Errorf("bootstrap grant not in transaction")
	}
	return append([]byte(nil), row.SessionToken...), nil
}

func (t *memTx) Commit(context.Context) error {
	if t.closed {
		return fmt.Errorf("transaction is closed")
	}
	if t.store.commitErr != nil {
		return t.store.commitErr
	}
	if t.readOnly {
		t.closed = true
		return fmt.Errorf("read-only transaction cannot commit")
	}
	for id, ct := range t.kvOverlay {
		row := t.store.kvs[id]
		row.EncryptedKey = append([]byte(nil), ct...)
		t.store.kvs[id] = row
	}
	for id, ct := range t.certOverlay {
		row := t.store.certs[id]
		row.EncryptedPrivateKey = append([]byte(nil), ct...)
		t.store.certs[id] = row
	}
	for id, ct := range t.wrapOverlay {
		row := t.store.wrapKeys[id]
		row.EncryptedPrivateKey = append([]byte(nil), ct...)
		t.store.wrapKeys[id] = row
	}
	for id, ct := range t.grantOverlay {
		row := t.store.grants[id]
		row.SessionToken = append([]byte(nil), ct...)
		t.store.grants[id] = row
	}
	t.closed = true
	t.store.commits++
	return nil
}

func (t *memTx) Rollback(context.Context) error {
	if t.closed {
		return nil
	}
	t.closed = true
	t.store.rollbacks++
	return nil
}

func cloneKeyVersions(in map[string]rewrap.KeyVersionRow) map[string]rewrap.KeyVersionRow {
	out := make(map[string]rewrap.KeyVersionRow, len(in))
	for id, row := range in {
		row.EncryptedKey = append([]byte(nil), row.EncryptedKey...)
		out[id] = row
	}
	return out
}

func cloneCerts(in map[string]rewrap.CertificateRow) map[string]rewrap.CertificateRow {
	out := make(map[string]rewrap.CertificateRow, len(in))
	for id, row := range in {
		row.EncryptedPrivateKey = append([]byte(nil), row.EncryptedPrivateKey...)
		out[id] = row
	}
	return out
}

func cloneWrapKeys(in map[string]rewrap.OrgWrapKeyRow) map[string]rewrap.OrgWrapKeyRow {
	out := make(map[string]rewrap.OrgWrapKeyRow, len(in))
	for id, row := range in {
		row.EncryptedPrivateKey = append([]byte(nil), row.EncryptedPrivateKey...)
		out[id] = row
	}
	return out
}

func cloneGrants(in map[string]rewrap.BootstrapGrantRow) map[string]rewrap.BootstrapGrantRow {
	out := make(map[string]rewrap.BootstrapGrantRow, len(in))
	for id, row := range in {
		row.SessionToken = append([]byte(nil), row.SessionToken...)
		out[id] = row
	}
	return out
}

func sortedIDs(rows map[string]rewrap.KeyVersionRow) []string {
	ids := make([]string, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

var _ rewrap.Store = (*memStore)(nil)
var _ rewrap.Tx = (*memTx)(nil)
