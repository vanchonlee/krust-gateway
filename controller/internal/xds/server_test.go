package xds

import (
	"context"
	"net"
	"sort"
	"strconv"
	"testing"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func listener(port uint32) *gwv1alpha1.Listener {
	return &gwv1alpha1.Listener{
		Name:     strconv.FormatUint(uint64(port), 10),
		Port:     port,
		Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP,
	}
}

func listeners(ports ...uint32) map[string]types.Resource {
	out := map[string]types.Resource{}
	for _, p := range ports {
		l := listener(p)
		out[l.Name] = l
	}
	return out
}

// serve starts a delta ADS server for c and returns a client connection.
func serve(t *testing.T, c *GatewayCache) *grpc.ClientConn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	lis := bufconn.Listen(1 << 20)
	srv := NewServer(ctx, c)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		cancel()
	})
	return conn
}

type stream = grpc.BidiStreamingClient[discovery.DeltaDiscoveryRequest, discovery.DeltaDiscoveryResponse]

func subscribe(t *testing.T, conn *grpc.ClientConn, node, typeURL string) stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	s, err := discovery.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// An empty subscribe list on the first request is a wildcard subscription.
	if err := s.Send(&discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: node}, TypeUrl: typeURL}); err != nil {
		t.Fatal(err)
	}
	return s
}

// recv reads one response, ACKs it, and returns the names it carried and the
// version of each.
func recv(t *testing.T, s stream) (names []string, versions map[string]string, removed []string) {
	t.Helper()
	resp, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	versions = map[string]string{}
	for _, r := range resp.GetResources() {
		var l gwv1alpha1.Listener
		if err := r.GetResource().UnmarshalTo(&l); err != nil {
			t.Fatalf("resource %q: %v", r.GetName(), err)
		}
		if l.GetName() != r.GetName() {
			t.Fatalf("resource name %q, payload name %q", r.GetName(), l.GetName())
		}
		names = append(names, r.GetName())
		versions[r.GetName()] = r.GetVersion()
	}
	sort.Strings(names)
	if err := s.Send(&discovery.DeltaDiscoveryRequest{TypeUrl: resp.GetTypeUrl(), ResponseNonce: resp.GetNonce()}); err != nil {
		t.Fatal(err)
	}
	return names, versions, resp.GetRemovedResources()
}

func TestEachProxyGetsOnlyItsGateway(t *testing.T) {
	c := NewGatewayCache()
	mustSet(t, c, "ns/a", listeners(443))
	mustSet(t, c, "ns/b", listeners(80))
	conn := serve(t, c)

	if names, _, _ := recv(t, subscribe(t, conn, "ns/a", ListenerType)); !equal(names, "443") {
		t.Errorf("ns/a got %v, want [443]", names)
	}
	if names, _, _ := recv(t, subscribe(t, conn, "ns/b", ListenerType)); !equal(names, "80") {
		t.Errorf("ns/b got %v, want [80]", names)
	}
}

func TestUpdatesSendOnlyTheDifference(t *testing.T) {
	c := NewGatewayCache()
	mustSet(t, c, "ns/a", listeners(80, 443))
	s := subscribe(t, serve(t, c), "ns/a", ListenerType)
	if names, _, _ := recv(t, s); !equal(names, "443", "80") {
		t.Fatalf("initial got %v", names)
	}

	if err := c.UpdateResources("ns/a", ListenerType, listeners(8443), []string{"80"}); err != nil {
		t.Fatal(err)
	}
	names, _, removed := recv(t, s)
	if !equal(names, "8443") || !equal(removed, "80") {
		t.Errorf("update sent %v and removed %v, want [8443] and [80]", names, removed)
	}
}

// Every controller replica must report the same version for the same
// resource, so a proxy that reconnects to another replica is sent nothing.
func TestVersionsDependOnlyOnContent(t *testing.T) {
	var got []map[string]string
	for range 2 {
		c := NewGatewayCache()
		mustSet(t, c, "ns/a", listeners(80, 443))
		_, versions, _ := recv(t, subscribe(t, serve(t, c), "ns/a", ListenerType))
		got = append(got, versions)
	}
	for name, v := range got[0] {
		if v == "" || got[1][name] != v {
			t.Errorf("%s: versions %q and %q differ between replicas", name, v, got[1][name])
		}
	}
}

func TestRejectsUnknownTypeAndBadNodeID(t *testing.T) {
	c := NewGatewayCache()
	if err := c.SetResources("ns/a", "type.googleapis.com/envoy.config.listener.v3.Listener", nil); err == nil {
		t.Error("SetResources accepted an Envoy type")
	}
	for _, id := range []string{"", "a", "/a", "ns/", "ns/a/b"} {
		if _, err := gatewayOf(&core.Node{Id: id}); err == nil {
			t.Errorf("node ID %q accepted", id)
		}
	}
}

func mustSet(t *testing.T, c *GatewayCache, gateway string, r map[string]types.Resource) {
	t.Helper()
	if err := c.SetResources(gateway, ListenerType, r); err != nil {
		t.Fatal(err)
	}
}

func equal(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
