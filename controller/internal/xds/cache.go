// Package xds serves gw.v1alpha1 resources to proxies over delta xDS.
package xds

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"google.golang.org/protobuf/proto"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// Type URLs of the resources in api/gw/v1alpha1.
var (
	ListenerType       = typeURL(&gwv1alpha1.Listener{})
	HTTPRouteTableType = typeURL(&gwv1alpha1.HttpRouteTable{})
	TLSRouteTableType  = typeURL(&gwv1alpha1.TlsRouteTable{})
	L4RouteTableType   = typeURL(&gwv1alpha1.L4RouteTable{})
	BackendType        = typeURL(&gwv1alpha1.Backend{})
	EndpointSetType    = typeURL(&gwv1alpha1.EndpointSet{})
	CertType           = typeURL(&gwv1alpha1.Cert{})
)

var knownTypes = map[string]bool{
	ListenerType:       true,
	HTTPRouteTableType: true,
	TLSRouteTableType:  true,
	L4RouteTableType:   true,
	BackendType:        true,
	EndpointSetType:    true,
	CertType:           true,
}

func typeURL(m proto.Message) string {
	return "type.googleapis.com/" + string(m.ProtoReflect().Descriptor().FullName())
}

// GatewayCache serves each proxy only the resources of its own Gateway.
//
// go-control-plane's SnapshotCache rejects resource types it does not know,
// so resources live in one LinearCache per (Gateway, type URL). LinearCache
// versions each resource by hashing its deterministic serialization, so every
// controller replica given the same input reports the same versions.
//
// A proxy's node ID names its Gateway as "<namespace>/<name>". The node ID is
// not trusted here: in a cluster, the gRPC server binds it to the proxy's
// ServiceAccount token before a request reaches this cache (see xdsauth).
type GatewayCache struct {
	mu     sync.Mutex
	caches map[cacheKey]*cache.LinearCache
}

type cacheKey struct {
	gateway string
	typeURL string
}

var _ cache.Cache = (*GatewayCache)(nil)

// NewGatewayCache returns an empty cache.
func NewGatewayCache() *GatewayCache {
	return &GatewayCache{caches: map[cacheKey]*cache.LinearCache{}}
}

// SetResources replaces every resource of one type for one Gateway. Proxies
// receive only what changed.
func (c *GatewayCache) SetResources(gateway, typeURL string, resources map[string]types.Resource) error {
	lc, err := c.get(gateway, typeURL)
	if err != nil {
		return err
	}
	lc.SetResources(resources)
	return nil
}

// UpdateResources adds or replaces some resources of one type for one
// Gateway, and removes others.
func (c *GatewayCache) UpdateResources(gateway, typeURL string, update map[string]types.Resource, remove []string) error {
	lc, err := c.get(gateway, typeURL)
	if err != nil {
		return err
	}
	return lc.UpdateResources(update, remove)
}

// Resources returns every resource of one type for one Gateway.
func (c *GatewayCache) Resources(gateway, typeURL string) (map[string]types.Resource, error) {
	lc, err := c.get(gateway, typeURL)
	if err != nil {
		return nil, err
	}
	return lc.GetResources(), nil
}

// CreateDeltaWatch implements cache.ConfigWatcher.
func (c *GatewayCache) CreateDeltaWatch(req *cache.DeltaRequest, sub cache.Subscription, out chan cache.DeltaResponse) (func(), error) {
	gateway, err := gatewayOf(req.GetNode())
	if err != nil {
		return nil, err
	}
	lc, err := c.get(gateway, req.GetTypeUrl())
	if err != nil {
		return nil, err
	}
	return lc.CreateDeltaWatch(req, sub, out)
}

// CreateWatch implements cache.ConfigWatcher. Proxies use delta xDS only.
func (c *GatewayCache) CreateWatch(*cache.Request, cache.Subscription, chan cache.Response) (func(), error) {
	return nil, errors.New("state-of-the-world xDS is not served; use delta xDS")
}

// Fetch implements cache.ConfigFetcher. Proxies use delta xDS only.
func (c *GatewayCache) Fetch(context.Context, *cache.Request) (cache.Response, error) {
	return nil, errors.New("REST xDS is not served; use delta xDS")
}

func (c *GatewayCache) get(gateway, typeURL string) (*cache.LinearCache, error) {
	if !knownTypes[typeURL] {
		return nil, fmt.Errorf("unknown resource type %q", typeURL)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := cacheKey{gateway: gateway, typeURL: typeURL}
	lc, ok := c.caches[k]
	if !ok {
		lc = cache.NewLinearCache(typeURL)
		c.caches[k] = lc
	}
	return lc, nil
}

func gatewayOf(node *core.Node) (string, error) {
	id := node.GetId()
	if _, _, err := ParseNodeID(id); err != nil {
		return "", err
	}
	return id, nil
}

// ParseNodeID splits a proxy's node ID, "<namespace>/<gateway>".
func ParseNodeID(id string) (namespace, gateway string, err error) {
	ns, name, ok := strings.Cut(id, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return "", "", fmt.Errorf("node ID %q is not <namespace>/<gateway>", id)
	}
	return ns, name, nil
}
