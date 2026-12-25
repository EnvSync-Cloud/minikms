package service

import (
	"testing"

	"github.com/envsync-cloud/minikms/internal/authn"
)

func TestRequireMachineBinding_RejectsEnvBoundOnKMS(t *testing.T) {
	if err := requireMachineBinding(authn.Principal{
		Kind:  authn.KindMachine,
		AppID: "app-1",
		EnvID: "prod",
	}, "app-1"); err == nil {
		t.Fatal("env-bound machine principal was accepted on KMS")
	} else {
		assertErrorKind(t, err, ErrorPermissionDenied)
	}
	if err := requireMachineBinding(authn.Principal{
		Kind:  authn.KindMachine,
		AppID: "app-1",
	}, "app-1"); err != nil {
		t.Fatalf("app-bound machine principal: %v", err)
	}
	if err := requireMachineBinding(authn.Principal{
		Kind: authn.KindUser,
	}, "app-1"); err != nil {
		t.Fatalf("non-machine principal: %v", err)
	}
}
