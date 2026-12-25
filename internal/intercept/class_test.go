package intercept

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/internal/authn"
	"github.com/envsync-cloud/minikms/internal/dpop"
)

func TestFixtureMachineCannotCallPKI(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":  "jti-machine",
		"sub":  "workload",
		"org":  "org-1",
		"kind": authn.KindMachine,
		"app":  "app-1",
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	checker := &dpop.Checker{Mode: dpop.ModeOff}
	link := &chain{validator: &fakeValidator{scopes: []string{"vault:read"}}, limiter: &fakeLimiter{allow: true}, proofs: checker}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.PKIService_IssueMemberCert_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("machine principal reached a PKI method")
		return nil, nil
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %s", status.Code(err))
	}
	_, err = link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_RotateDataKey_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("machine principal reached key rotation")
		return nil, nil
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("rotate code = %s", status.Code(err))
	}
}

func TestFixtureServiceReadDeniedInEnforce(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":  "jti-service",
		"sub":  "bootstrap-admin-org-1",
		"org":  "org-1",
		"role": "admin",
		"kind": authn.KindService,
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	off := &dpop.Checker{Mode: dpop.ModeOff}
	link := &chain{validator: &fakeValidator{scopes: []string{"vault:read", "vault:write"}}, limiter: &fakeLimiter{allow: true}, proofs: off}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	if _, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_Decrypt_FullMethodName}, func(context.Context, any) (any, error) {
		return nil, nil
	}); err != nil {
		t.Fatalf("off mode denied a service read: %v", err)
	}
	link.proofs = &dpop.Checker{Mode: dpop.ModeEnforce}
	_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_Decrypt_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("service principal read user data in enforce")
		return nil, nil
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %s", status.Code(err))
	}
	_, err = link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_Encrypt_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("service principal wrote user data in enforce")
		return nil, nil
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("encrypt code = %s", status.Code(err))
	}
	_, err = link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_ReEncrypt_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("service principal re-encrypted user data in enforce")
		return nil, nil
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("reencrypt code = %s", status.Code(err))
	}
}

func TestFixtureMachineDecryptAllowedInEnforce(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":         "jti-machine-decrypt",
		"sub":         "workload:org-1:flagsmith-server-key",
		"org":         "org-1",
		"kind":        authn.KindMachine,
		"app":         "flagsmith-server-key",
		"cert_serial": "abc123",
		"exp":         time.Now().Add(time.Hour).Unix(),
	})
	link := &chain{
		validator: &fakeValidator{scopes: []string{"vault:read"}},
		limiter:   &fakeLimiter{allow: true},
		proofs:    &dpop.Checker{Mode: dpop.ModeEnforce},
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	var got authn.Principal
	_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_Decrypt_FullMethodName}, func(ctx context.Context, _ any) (any, error) {
		got, _ = authn.FromContext(ctx)
		return nil, nil
	})
	if err != nil {
		t.Fatalf("machine decrypt in enforce: %v", err)
	}
	if got.Kind != authn.KindMachine || got.AppID != "flagsmith-server-key" || got.CertSerial != "abc123" {
		t.Fatalf("principal = %+v", got)
	}
}

func TestFixtureMemberReadDeniedInEnforce(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":  "jti-member",
		"sub":  "member-1",
		"org":  "org-1",
		"role": "admin",
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	link := &chain{
		validator: &fakeValidator{scopes: []string{"vault:read"}},
		limiter:   &fakeLimiter{allow: true},
		proofs:    &dpop.Checker{Mode: dpop.ModeEnforce},
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.KMSService_Decrypt_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("member principal read user data in enforce without DPoP")
		return nil, nil
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code = %s", status.Code(err))
	}
}

func TestFixtureEnvBoundMachineRejectedOnRawKMS(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":         "jti-env-machine",
		"sub":         "workload:org-1:app-1:prod",
		"org":         "org-1",
		"kind":        authn.KindMachine,
		"app":         "app-1",
		"env":         "prod",
		"cert_serial": "abc123",
		"exp":         time.Now().Add(time.Hour).Unix(),
	})
	link := &chain{
		validator: &fakeValidator{scopes: []string{"vault:read", "vault:write"}},
		limiter:   &fakeLimiter{allow: true},
		proofs:    &dpop.Checker{Mode: dpop.ModeEnforce},
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	kmsMethods := []string{
		pb.KMSService_Encrypt_FullMethodName,
		pb.KMSService_Decrypt_FullMethodName,
		pb.KMSService_BatchEncrypt_FullMethodName,
		pb.KMSService_BatchDecrypt_FullMethodName,
		pb.KMSService_ReEncrypt_FullMethodName,
	}
	for _, method := range kmsMethods {
		_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
			t.Fatalf("env-bound machine principal reached %s", method)
			return nil, nil
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s code = %s", method, status.Code(err))
		}
	}
	called := false
	_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.VaultService_Read_FullMethodName}, func(context.Context, any) (any, error) {
		called = true
		return nil, nil
	})
	if err != nil {
		t.Fatalf("vault read for env-bound machine: %v", err)
	}
	if !called {
		t.Fatal("vault read handler was not called")
	}
}

func TestFixtureAppBoundMachineAllowedOnRawKMS(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":         "jti-app-machine",
		"sub":         "workload:org-1:flagsmith-server-key",
		"org":         "org-1",
		"kind":        authn.KindMachine,
		"app":         "flagsmith-server-key",
		"cert_serial": "abc123",
		"exp":         time.Now().Add(time.Hour).Unix(),
	})
	link := &chain{
		validator: &fakeValidator{scopes: []string{"vault:read", "vault:write"}},
		limiter:   &fakeLimiter{allow: true},
		proofs:    &dpop.Checker{Mode: dpop.ModeEnforce},
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	for _, method := range []string{
		pb.KMSService_Encrypt_FullMethodName,
		pb.KMSService_Decrypt_FullMethodName,
		pb.KMSService_BatchEncrypt_FullMethodName,
		pb.KMSService_BatchDecrypt_FullMethodName,
		pb.KMSService_ReEncrypt_FullMethodName,
	} {
		called := false
		_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
			called = true
			return nil, nil
		})
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if !called {
			t.Fatalf("%s handler was not called", method)
		}
	}
}

func TestFixtureServiceCanIssueMachineSessionInEnforce(t *testing.T) {
	raw := signToken(t, jwt.MapClaims{
		"jti":         "jti-service-issue",
		"sub":         "bootstrap-admin-org-1",
		"org":         "org-1",
		"role":        "admin",
		"kind":        authn.KindService,
		"cert_serial": "abc123",
		"exp":         time.Now().Add(time.Hour).Unix(),
	})
	link := &chain{
		validator: &fakeValidator{scopes: []string{"vault:read", "vault:write"}},
		limiter:   &fakeLimiter{allow: true},
		proofs:    &dpop.Checker{Mode: dpop.ModeEnforce},
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	var got authn.Principal
	_, err := link.authUnary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.SessionService_IssueMachineSession_FullMethodName}, func(ctx context.Context, _ any) (any, error) {
		got, _ = authn.FromContext(ctx)
		return nil, nil
	})
	if err != nil {
		t.Fatalf("service IssueMachineSession in enforce: %v", err)
	}
	if got.Kind != authn.KindService || got.CertSerial != "abc123" {
		t.Fatalf("principal = %+v", got)
	}
}
