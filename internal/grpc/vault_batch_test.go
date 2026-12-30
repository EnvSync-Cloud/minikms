package grpc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/internal/authn"
	"github.com/envsync-cloud/minikms/internal/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestBatchReadMachineBindingShortCircuits(t *testing.T) {
	adapter := NewVaultAdapter(nil)
	ctx := authn.WithPrincipal(context.Background(), authn.Principal{
		Kind:  authn.KindMachine,
		AppID: "app-1",
		EnvID: "prod",
	})
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer token"))
	_, err := adapter.BatchRead(ctx, &pb.VaultBatchReadRequest{
		OrgId: "org-1", ScopeId: "app-other", EnvTypeId: "prod", Keys: []string{"A"},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %s, want PermissionDenied (%v)", status.Code(err), err)
	}
}

func TestBatchItemToProtoHidesCause(t *testing.T) {
	item := batchItemToProto(service.VaultBatchReadItem{
		Key: "SECRET",
		Err: service.NewDomainError(service.ErrorNotFound, "vault entry not found", errors.New("org-OTHER other-org-marker-value")),
	})
	if item.ErrorCode != string(service.ErrorNotFound) || item.ErrorMessage != "vault entry not found" {
		t.Fatalf("item = %+v", item)
	}
	if item.Entry != nil {
		t.Fatal("error item included an entry")
	}
	if strings.Contains(item.ErrorMessage, "org-OTHER") || strings.Contains(item.ErrorMessage, "marker") {
		t.Fatalf("message leaked cause: %s", item.ErrorMessage)
	}

	ok := batchItemToProto(service.VaultBatchReadItem{
		Key: "SECRET",
		Entry: &service.VaultReadResponse{
			ID: "id", OrgID: "org-1", ScopeID: "app", EntryType: "secret", Key: "SECRET",
			EncryptedValue: []byte("blob"), KeyVersionID: "kv", Version: 2, CreatedAt: time.Unix(0, 0),
		},
	})
	if ok.ErrorCode != "" || ok.Entry == nil || ok.Entry.OrgId != "org-1" || string(ok.Entry.EncryptedValue) != "blob" {
		t.Fatalf("success item = %+v", ok)
	}
}
