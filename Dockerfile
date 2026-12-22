FROM golang:1.26-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /minikms ./cmd/minikms \
 && CGO_ENABLED=0 GOOS=linux go build -o /minikms-escrow ./cmd/minikms-escrow \
 && CGO_ENABLED=0 GOOS=linux go build -o /minikms-rewrap ./cmd/minikms-rewrap \
 && CGO_ENABLED=0 GOOS=linux go build -o /minikms-backfill ./cmd/minikms-backfill

FROM alpine:3.21

LABEL org.opencontainers.image.description="A lightweight, tenant-aware Key Management Service built in Go"

RUN apk add --no-cache ca-certificates tzdata netcat-openbsd
RUN adduser -D -g '' minikms

COPY --from=builder /minikms /usr/local/bin/minikms
COPY --from=builder /minikms-escrow /usr/local/bin/minikms-escrow
COPY --from=builder /minikms-rewrap /usr/local/bin/minikms-rewrap
COPY --from=builder /minikms-backfill /usr/local/bin/minikms-backfill
COPY migrations/ /migrations/

USER minikms

EXPOSE 50051

ENTRYPOINT ["minikms"]
