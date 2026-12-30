package intercept

import (
	"context"
	"testing"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/internal/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRequestCost(t *testing.T) {
	keys := make([]string, service.MaxVaultBatchReadKeys+10)
	batch := &pb.VaultBatchReadRequest{Keys: []string{"a", "b", "c"}}
	rpc := &chain{batchAccounting: BatchAccountingRPC}
	if rpc.requestCost(pb.VaultService_BatchRead_FullMethodName, batch) != 1 {
		t.Fatal("rpc accounting charged more than one token")
	}
	perKey := &chain{batchAccounting: BatchAccountingKeys}
	if perKey.requestCost(pb.VaultService_BatchRead_FullMethodName, batch) != 3 {
		t.Fatalf("keys cost = %d, want 3", perKey.requestCost(pb.VaultService_BatchRead_FullMethodName, batch))
	}
	if perKey.requestCost(pb.VaultService_Read_FullMethodName, batch) != 1 {
		t.Fatal("Read was charged as a batch")
	}
	huge := &pb.VaultBatchReadRequest{Keys: keys}
	if perKey.requestCost(pb.VaultService_BatchRead_FullMethodName, huge) != service.MaxVaultBatchReadKeys {
		t.Fatalf("capped cost = %d", perKey.requestCost(pb.VaultService_BatchRead_FullMethodName, huge))
	}
}

type recordingLimiter struct {
	allowN []int
}

func (r *recordingLimiter) Allow(context.Context, string) (bool, error) {
	r.allowN = append(r.allowN, 1)
	return true, nil
}

func (r *recordingLimiter) AllowN(_ context.Context, _ string, n int) (bool, error) {
	r.allowN = append(r.allowN, n)
	return true, nil
}

func TestAllowUsesSingleTokenPath(t *testing.T) {
	lim := &recordingLimiter{}
	c := &chain{limiter: lim, batchAccounting: BatchAccountingKeys}
	if err := c.allow(context.Background(), pb.VaultService_Read_FullMethodName, 1); err != nil {
		t.Fatal(err)
	}
	if len(lim.allowN) != 1 || lim.allowN[0] != 1 {
		t.Fatalf("charges = %v", lim.allowN)
	}
}

func TestAllowKeysUsesAllowN(t *testing.T) {
	lim := &recordingLimiter{}
	c := &chain{limiter: lim, batchAccounting: BatchAccountingKeys}
	if err := c.allow(context.Background(), pb.VaultService_BatchRead_FullMethodName, 4); err != nil {
		t.Fatal(err)
	}
	if len(lim.allowN) != 1 || lim.allowN[0] != 4 {
		t.Fatalf("charges = %v", lim.allowN)
	}
}

func TestAllowKeysWithoutAllowNFailsClosed(t *testing.T) {
	c := &chain{limiter: &fakeLimiter{allow: true}, batchAccounting: BatchAccountingKeys}
	err := c.allow(context.Background(), pb.VaultService_BatchRead_FullMethodName, 4)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("code = %s, want Unavailable", status.Code(err))
	}
}
