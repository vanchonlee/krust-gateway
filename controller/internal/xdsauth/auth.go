package xdsauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authnv1 "k8s.io/api/authentication/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vanchonlee/pingora-gateway/controller/internal/xds"
)

// Identity is the ServiceAccount a token was issued to.
type Identity struct {
	Namespace string
	Name      string
}

func (id Identity) String() string { return id.Namespace + "/" + id.Name }

// Reviewer says whose token it is. A token that is not valid gives an error
// wrapping ErrRejected; any other error means the check could not be made.
type Reviewer interface {
	Review(ctx context.Context, token string) (Identity, error)
}

// ErrRejected marks a token that is not valid for xDS.
var ErrRejected = errors.New("token rejected")

func rejected(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRejected, fmt.Sprintf(format, args...))
}

// TokenReviewer checks tokens with the API server (TokenReview), for one
// audience, and accepts only ServiceAccount tokens.
type TokenReviewer struct {
	Client   client.Client
	Audience string
}

// Review implements Reviewer.
func (r TokenReviewer) Review(ctx context.Context, token string) (Identity, error) {
	tr := &authnv1.TokenReview{Spec: authnv1.TokenReviewSpec{Token: token, Audiences: []string{r.Audience}}}
	if err := r.Client.Create(ctx, tr); err != nil {
		return Identity{}, fmt.Errorf("TokenReview: %w", err)
	}
	st := tr.Status
	if !st.Authenticated {
		return Identity{}, rejected("not authenticated: %s", st.Error)
	}
	// With audiences in the request, the API server answers the ones the
	// token is valid for.
	if !slices.Contains(st.Audiences, r.Audience) {
		return Identity{}, rejected("token is not for audience %q", r.Audience)
	}
	id, ok := serviceAccount(st.User.Username)
	if !ok {
		return Identity{}, rejected("%q is not a ServiceAccount", st.User.Username)
	}
	return id, nil
}

// serviceAccount parses "system:serviceaccount:<namespace>:<name>".
func serviceAccount(user string) (Identity, bool) {
	rest, ok := strings.CutPrefix(user, "system:serviceaccount:")
	if !ok {
		return Identity{}, false
	}
	ns, name, ok := strings.Cut(rest, ":")
	if !ok || ns == "" || name == "" || strings.Contains(name, ":") {
		return Identity{}, false
	}
	return Identity{Namespace: ns, Name: name}, true
}

// Authenticator admits an xDS stream only with a valid bearer token, and
// lets each request on it name only the Gateway the token's ServiceAccount
// serves: the one in its own namespace whose proxies run as that
// ServiceAccount.
type Authenticator struct {
	Reviewer Reviewer
	// ServiceAccount names the ServiceAccount the proxies of a Gateway run as.
	ServiceAccount func(gateway string) string
}

// Stream is a grpc.StreamServerInterceptor.
//
// The token is checked once, when the stream opens. The node ID comes in the
// requests, and go-control-plane takes a node from any request that carries
// one, not only the first, so every request is checked before the xDS server
// sees it.
func (a *Authenticator) Stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	token, err := bearer(ss.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, err.Error())
	}
	id, err := a.Reviewer.Review(ss.Context(), token)
	if errors.Is(err, ErrRejected) {
		slog.Warn("xDS stream refused", "method", info.FullMethod, "err", err)
		return status.Error(codes.Unauthenticated, err.Error())
	}
	if err != nil {
		slog.Error("xDS stream: checking the token", "err", err)
		return status.Error(codes.Unavailable, "cannot check the token now")
	}
	cs := &checkedStream{ServerStream: ss, check: func(node string) error { return a.authorize(id, node) }}
	err = handler(srv, cs)
	// go-control-plane ends a stream whose Recv fails with status OK; the
	// refusal is what the proxy must see.
	if denied := cs.deniedErr(); denied != nil {
		return denied
	}
	return err
}

func (a *Authenticator) authorize(id Identity, node string) error {
	ns, gateway, err := xds.ParseNodeID(node)
	if err != nil {
		return err
	}
	if id.Namespace != ns || id.Name != a.ServiceAccount(gateway) {
		return fmt.Errorf("ServiceAccount %s may not read the configuration of Gateway %s", id, node)
	}
	return nil
}

// checkedStream refuses any request whose node ID the stream's ServiceAccount
// may not use, before the xDS server reads it.
type checkedStream struct {
	grpc.ServerStream
	check func(node string) error

	mu     sync.Mutex
	denied error
}

func (s *checkedStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	req, ok := m.(interface{ GetNode() *core.Node })
	if !ok || req.GetNode() == nil {
		// The xDS server keeps the node of an earlier request, which was
		// checked; with none at all, the cache refuses the request.
		return nil
	}
	if err := s.check(req.GetNode().GetId()); err != nil {
		slog.Warn("xDS request refused", "err", err)
		s.mu.Lock()
		s.denied = status.Error(codes.PermissionDenied, err.Error())
		s.mu.Unlock()
		return s.deniedErr()
	}
	return nil
}

func (s *checkedStream) deniedErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.denied
}

// bearer reads the token from the stream's "authorization: Bearer <token>".
func bearer(ctx context.Context) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("authorization")
	if len(values) != 1 {
		return "", errors.New("want one authorization header with a bearer token")
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || strings.TrimSpace(token) == "" {
		return "", errors.New("the authorization header is not a bearer token")
	}
	return strings.TrimSpace(token), nil
}
