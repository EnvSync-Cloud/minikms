package grpc

import (
	"context"
	"testing"

	"github.com/envsync-cloud/minikms/internal/authn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMachineBindingRejectsUnscopedEnvironment(t *testing.T) {
	ctx := authn.WithPrincipal(context.Background(), authn.Principal{
		Kind:  authn.KindMachine,
		AppID: "app-1",
		EnvID: "prod",
	})
	if err := machineBinding(ctx, "app-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("empty environment code = %s", status.Code(err))
	}
	if err := machineBinding(ctx, "app-1", "prod"); err != nil {
		t.Fatal(err)
	}
	open := authn.WithPrincipal(context.Background(), authn.Principal{
		Kind:  authn.KindMachine,
		AppID: "app-1",
	})
	if err := machineBinding(open, "app-1", ""); err != nil {
		t.Fatal(err)
	}
	if err := machineBinding(open, "app-1", "prod"); err != nil {
		t.Fatal(err)
	}
	if err := machineBinding(ctx, "app-1", "staging"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("mismatched environment code = %s", status.Code(err))
	}
}
