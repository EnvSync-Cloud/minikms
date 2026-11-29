package intercept

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
)

func TestFixtureCreateOrgCARequiresServiceCert(t *testing.T) {
	link := &chain{validator: &fakeValidator{}, limiter: &fakeLimiter{allow: true}}
	info := &grpc.UnaryServerInfo{FullMethod: pb.PKIService_CreateOrgCA_FullMethodName}
	handler := func(context.Context, any) (any, error) { return nil, nil }

	_, err := link.authUnary(context.Background(), nil, info, func(context.Context, any) (any, error) {
		t.Fatal("CreateOrgCA ran without a service certificate")
		return nil, nil
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing cert code = %s", status.Code(err))
	}

	wrong := peer.NewContext(context.Background(), servicePeer(t, "other"))
	_, err = link.authUnary(wrong, nil, info, func(context.Context, any) (any, error) {
		t.Fatal("CreateOrgCA ran for a different client")
		return nil, nil
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong client code = %s", status.Code(err))
	}

	okCtx := peer.NewContext(context.Background(), servicePeer(t, "envsync-api"))
	if _, err := link.authUnary(okCtx, nil, info, handler); err != nil {
		t.Fatal(err)
	}
}

func servicePeer(t *testing.T, cn string) *peer.Peer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{cert}},
	}}}
}
