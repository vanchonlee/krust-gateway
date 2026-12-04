package xdsauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	authnv1 "k8s.io/api/authentication/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
	"github.com/vanchonlee/pingora-gateway/controller/internal/xds"
)

// reviewer knows a fixed set of tokens.
type reviewer map[string]Identity

func (r reviewer) Review(_ context.Context, token string) (Identity, error) {
	if token == "unavailable" {
		return Identity{}, errors.New("API server down")
	}
	id, ok := r[token]
	if !ok {
		return Identity{}, rejected("unknown token")
	}
	return id, nil
}

var tokens = reviewer{
	"edge":       {Namespace: "web", Name: "pingora-edge"},
	"other-ns":   {Namespace: "shop", Name: "pingora-edge"},
	"default-sa": {Namespace: "web", Name: "default"},
}

const serverName = "pingora-gateway-controller.pingora-gateway-system"

// serve starts an xDS server with TLS and token checks, holding one
// listener for Gateway web/edge and one for web/admin. It returns a client
// connection that trusts the server's CA.
func serve(t *testing.T) *grpc.ClientConn {
	t.Helper()
	conn, _ := serveWithDial(t)
	return conn
}

func serveWithDial(t *testing.T) (*grpc.ClientConn, func(context.Context, string) (net.Conn, error)) {
	t.Helper()
	c := xds.NewGatewayCache()
	for gw, name := range map[string]string{"web/edge": "80", "web/admin": "9000"} {
		l := &gwv1alpha1.Listener{Name: name, Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}
		if err := c.SetResources(gw, xds.ListenerType, map[string]types.Resource{name: l}); err != nil {
			t.Fatal(err)
		}
	}
	ca := newTestCA(t)
	tlsCfg, err := ServerTLS(ca, serverName)
	if err != nil {
		t.Fatal(err)
	}
	auth := &Authenticator{Reviewer: tokens, ServiceAccount: func(gw string) string { return "pingora-" + gw }}
	ctx, cancel := context.WithCancel(context.Background())
	srv := xds.NewServer(ctx, c, grpc.Creds(credentials.NewTLS(tlsCfg)), grpc.StreamInterceptor(auth.Stream))
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()

	dial := func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	conn, err := grpc.NewClient("passthrough:///"+serverName,
		grpc.WithContextDialer(dial),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: serverName})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		cancel()
	})
	return conn, dial
}

type stream = grpc.BidiStreamingClient[discovery.DeltaDiscoveryRequest, discovery.DeltaDiscoveryResponse]

// open opens a delta ADS stream with the given authorization header (none
// when empty) and subscribes to listeners as node.
func open(t *testing.T, conn *grpc.ClientConn, authorization, node string) stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	if authorization != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization)
	}
	s, err := discovery.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A refused stream may already be closed; Recv reports why.
	_ = s.Send(&discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: node}, TypeUrl: xds.ListenerType})
	return s
}

func TestStreamAuthentication(t *testing.T) {
	conn := serve(t)
	for _, tc := range []struct {
		name          string
		authorization string
		node          string
		want          codes.Code
		listener      string
	}{
		{"the Gateway's own ServiceAccount", "Bearer edge", "web/edge", codes.OK, "80"},
		{"bearer scheme in any case", "bearer edge", "web/edge", codes.OK, "80"},
		{"no token", "", "web/edge", codes.Unauthenticated, ""},
		{"not a bearer token", "Basic ZWRnZTo=", "web/edge", codes.Unauthenticated, ""},
		{"unknown token", "Bearer forged", "web/edge", codes.Unauthenticated, ""},
		{"token check unavailable", "Bearer unavailable", "web/edge", codes.Unavailable, ""},
		{"same ServiceAccount name in another namespace", "Bearer other-ns", "web/edge", codes.PermissionDenied, ""},
		{"another ServiceAccount of the namespace", "Bearer default-sa", "web/edge", codes.PermissionDenied, ""},
		{"another Gateway of the namespace", "Bearer edge", "web/admin", codes.PermissionDenied, ""},
		{"malformed node ID", "Bearer edge", "edge", codes.PermissionDenied, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := open(t, conn, tc.authorization, tc.node).Recv()
			if got := status.Code(err); got != tc.want {
				t.Fatalf("status %v (%v), want %v", got, err, tc.want)
			}
			if tc.want != codes.OK {
				return
			}
			if len(resp.GetResources()) != 1 || resp.GetResources()[0].GetName() != tc.listener {
				t.Errorf("got %v, want listener %s", resp.GetResources(), tc.listener)
			}
		})
	}
}

// A later request naming another Gateway is refused before the xDS server
// sees it: go-control-plane would otherwise switch the stream's node.
func TestNodeCannotChangeOnAnAuthenticatedStream(t *testing.T) {
	s := open(t, serve(t), "Bearer edge", "web/edge")
	resp, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&discovery.DeltaDiscoveryRequest{TypeUrl: xds.ListenerType, ResponseNonce: resp.GetNonce()}); err != nil {
		t.Fatal(err)
	}
	_ = s.Send(&discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: "web/admin"}, TypeUrl: xds.EndpointSetType})
	for {
		resp, err := s.Recv()
		if err != nil {
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("status %v, want PermissionDenied", err)
			}
			return
		}
		for _, r := range resp.GetResources() {
			if r.GetName() == "9000" {
				t.Fatal("served web/admin's listener to web/edge's proxy")
			}
		}
	}
}

// Only a client that trusts the CA gets a stream; the token is never sent
// over plaintext or to a server it cannot verify.
func TestClientsThatCannotVerifyTheServerGetNothing(t *testing.T) {
	_, dial := serveWithDial(t)
	for name, creds := range map[string]grpc.DialOption{
		"plaintext":             grpc.WithTransportCredentials(insecure.NewCredentials()),
		"does not trust the CA": grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{ServerName: serverName})),
	} {
		conn, err := grpc.NewClient("passthrough:///"+serverName, grpc.WithContextDialer(dial), creds)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer edge"), 5*time.Second)
		defer cancel()
		s, err := discovery.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
		if err == nil {
			_ = s.Send(&discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: "web/edge"}, TypeUrl: xds.ListenerType})
			_, err = s.Recv()
		}
		if status.Code(err) != codes.Unavailable {
			t.Errorf("%s: %v, want Unavailable", name, err)
		}
	}
}

func TestTokenReviewer(t *testing.T) {
	answer := func(st authnv1.TokenReviewStatus) client.Client {
		return fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
			Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
				tr := obj.(*authnv1.TokenReview)
				if tr.Spec.Token != "t" || len(tr.Spec.Audiences) != 1 || tr.Spec.Audiences[0] != "gw-xds" {
					t.Errorf("review sent %+v", tr.Spec)
				}
				tr.Status = st
				return nil
			},
		}).Build()
	}
	sa := authnv1.UserInfo{Username: "system:serviceaccount:web:pingora-edge"}
	ok := authnv1.TokenReviewStatus{Authenticated: true, User: sa, Audiences: []string{"gw-xds"}}
	id, err := TokenReviewer{Client: answer(ok), Audience: "gw-xds"}.Review(context.Background(), "t")
	if err != nil || id != (Identity{Namespace: "web", Name: "pingora-edge"}) {
		t.Errorf("valid token: %v, %v", id, err)
	}

	for name, st := range map[string]authnv1.TokenReviewStatus{
		"not authenticated": {Authenticated: false, Error: "expired"},
		"other audience":    {Authenticated: true, User: sa, Audiences: []string{"https://kubernetes.default.svc"}},
		"no audience":       {Authenticated: true, User: sa},
		"a user, not a ServiceAccount": {Authenticated: true, Audiences: []string{"gw-xds"},
			User: authnv1.UserInfo{Username: "alice@example.com"}},
	} {
		_, err := TokenReviewer{Client: answer(st), Audience: "gw-xds"}.Review(context.Background(), "t")
		if !errors.Is(err, ErrRejected) {
			t.Errorf("%s: %v, want a rejection", name, err)
		}
	}

	broken := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return errors.New("connection refused")
		},
	}).Build()
	_, err = TokenReviewer{Client: broken, Audience: "gw-xds"}.Review(context.Background(), "t")
	if err == nil || errors.Is(err, ErrRejected) {
		t.Errorf("API failure: %v, want an error that is not a rejection", err)
	}
}

func TestServiceAccountUsername(t *testing.T) {
	for user, want := range map[string]bool{
		"system:serviceaccount:web:pingora-edge": true,
		"system:serviceaccount:web":              false,
		"system:serviceaccount::x":               false,
		"system:serviceaccount:web:a:b":          false,
		"system:node:worker-1":                   false,
	} {
		if _, ok := serviceAccount(user); ok != want {
			t.Errorf("%q: %v, want %v", user, ok, want)
		}
	}
}
