package dpop

import (
	"testing"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
)

func TestUserDataMethodIncludesReEncrypt(t *testing.T) {
	if !userDataMethod(pb.KMSService_ReEncrypt_FullMethodName) {
		t.Fatal("ReEncrypt must require a user proof in enforce mode")
	}
}

func TestHTMAllowsReEncryptOnWrite(t *testing.T) {
	method := pb.KMSService_ReEncrypt_FullMethodName
	if htmAllows("GET", method) {
		t.Fatal("GET must not authorize ReEncrypt")
	}
	if htmAllows("HEAD", method) {
		t.Fatal("HEAD must not authorize ReEncrypt")
	}
	if htmAllows("DELETE", method) {
		t.Fatal("DELETE must not authorize ReEncrypt")
	}
	for _, htm := range []string{"POST", "PUT", "PATCH"} {
		if !htmAllows(htm, method) {
			t.Fatalf("%s must authorize ReEncrypt", htm)
		}
	}
}
