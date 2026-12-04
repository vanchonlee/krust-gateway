package xds

import (
	"time"

	"context"
	"google.golang.org/grpc/keepalive"

	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
)

// NewServer returns a gRPC server that serves delta ADS from c.
//
// Authentication of proxies comes in opts: TLS credentials and the stream
// interceptor of xdsauth, which checks each proxy's ServiceAccount token and
// binds it to the node ID. Without them the server is open to anyone who can
// reach it, which only static mode (no cluster) and tests should allow.
func NewServer(ctx context.Context, c *GatewayCache, opts ...grpc.ServerOption) *grpc.Server {
	opts = append([]grpc.ServerOption{
		// Proxies ping every 10s to notice a lost controller; allow it.
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 5 * time.Second, PermitWithoutStream: true}),
		// And ping proxies, so streams of vanished proxies are released.
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
	}, opts...)
	s := grpc.NewServer(opts...)
	xs := serverv3.NewServer(ctx, c, serverv3.CallbackFuncs{})
	discoverygrpc.RegisterAggregatedDiscoveryServiceServer(s, xs)
	return s
}
