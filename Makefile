.PHONY: build run test test-unit test-e2e cover cover-html proto clean docker migrate lint fmt bump

BINARY_NAME=minikms
GO=go

build:
	$(GO) build -o bin/$(BINARY_NAME) ./cmd/minikms
	$(GO) build -o bin/minikms-escrow ./cmd/minikms-escrow
	$(GO) build -o bin/minikms-wrap-member-keys ./cmd/minikms-wrap-member-keys
	$(GO) build -o bin/minikms-rewrap ./cmd/minikms-rewrap
	$(GO) build -o bin/minikms-backfill ./cmd/minikms-backfill

run: build
	./bin/$(BINARY_NAME)

test:
	$(GO) test ./... -v -race

test-unit:
	$(GO) test ./internal/... -v -race -count=1

test-e2e:
	./scripts/e2e-test.sh

cover:
	$(GO) test ./internal/... -race -coverprofile=coverage.out -covermode=atomic
	$(GO) tool cover -func=coverage.out

cover-html: cover
	$(GO) tool cover -html=coverage.out -o coverage.html

proto:
	protoc --go_out=. --go_opt=paths=source_relative \
		--go-grpc_out=. --go-grpc_opt=paths=source_relative \
		api/proto/minikms/v1/*.proto

clean:
	rm -rf bin/

docker:
	docker build -t minikms:latest .

migrate:
	@echo "Run: psql \$$MINIKMS_DB_URL -f migrations/001_initial_schema.sql"

lint:
	golangci-lint run ./...

fmt:
	gofmt -s -w .

# SPEC is patch, minor, major, rc, stable, or an explicit X.Y.Z / X.Y.Z-rc.N.
bump:
	@test -n "$(SPEC)" || { echo "usage: make bump SPEC=patch|minor|major|rc|stable|X.Y.Z|X.Y.Z-rc.N"; exit 1; }
	$(GO) run ./cmd/release-bump -file VERSION $(SPEC)
