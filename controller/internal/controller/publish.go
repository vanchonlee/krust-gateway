// Package controller runs the Kubernetes side: it watches Gateway API
// objects, compiles each Gateway, serves the result over xDS, runs a proxy
// Deployment per Gateway and writes status.
package controller

import (
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
	"github.com/vanchonlee/pingora-gateway/controller/internal/compile"
	"github.com/vanchonlee/pingora-gateway/controller/internal/xds"
)

// Publish replaces everything the cache holds for one Gateway, identified by
// its node ID "<namespace>/<name>". Every type is set, empty or not, so a
// resource that disappears from the output is removed from proxies.
func Publish(c *xds.GatewayCache, node string, out compile.Output, eps []*gwv1alpha1.EndpointSet) error {
	sets := map[string]map[string]types.Resource{
		xds.ListenerType:       {},
		xds.HTTPRouteTableType: {},
		xds.TLSRouteTableType:  {},
		xds.L4RouteTableType:   {},
		xds.BackendType:        {},
		xds.EndpointSetType:    {},
		xds.CertType:           {},
	}
	for _, r := range out.Listeners {
		sets[xds.ListenerType][r.Name] = r
	}
	for _, r := range out.HTTPRouteTables {
		sets[xds.HTTPRouteTableType][r.Name] = r
	}
	for _, r := range out.TLSRouteTables {
		sets[xds.TLSRouteTableType][r.Name] = r
	}
	for _, r := range out.L4RouteTables {
		sets[xds.L4RouteTableType][r.Name] = r
	}
	for _, r := range out.Backends {
		sets[xds.BackendType][r.Name] = r
	}
	for _, r := range eps {
		sets[xds.EndpointSetType][r.Name] = r
	}
	for _, r := range out.Certs {
		sets[xds.CertType][r.Name] = r
	}
	for typeURL, resources := range sets {
		if err := c.SetResources(node, typeURL, resources); err != nil {
			return err
		}
	}
	return nil
}
