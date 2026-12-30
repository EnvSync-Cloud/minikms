package grpc

import (
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

// LocalTransportOptions tunes the gRPC server for a co-located API on one pod.
// The TCP listen address is unchanged. Clients that do not send keepalive pings
// behave as before. A client may ping every 10s, including when no stream is
// open, which the default 5-minute enforcement policy would GOAWAY.
// Concurrent streams are capped at 4096 per connection.
func LocalTransportOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    20 * time.Second,
			Timeout: 5 * time.Second,
		}),
		grpc.MaxConcurrentStreams(4096),
		grpc.InitialWindowSize(1 << 20),
		grpc.InitialConnWindowSize(1 << 20),
	}
}
