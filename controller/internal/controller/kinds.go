package controller

import (
	"fmt"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
)

// Kinds says which Gateway API kinds the cluster serves, and in which
// version. Clusters often carry older Gateway API CRDs than the ones this
// controller is built against, sometimes managed by someone else, so a
// missing optional kind is skipped rather than fatal. Installing a CRD later
// needs a controller restart to be picked up.
type Kinds struct {
	GRPCRoute bool
	TLSRoute  bool
	TCPRoute  bool
	UDPRoute  bool
	// ListenerSet also brings status.attachedListenerSets on Gateways,
	// which older Gateway CRDs do not have.
	ListenerSet bool
	// BackendTLSPolicy: its CA bundles are in ConfigMaps, always watched.
	BackendTLSPolicy bool
	// ReferenceGrant is "v1", "v1beta1", or "" when not served. Without
	// it, every cross-namespace reference is refused.
	ReferenceGrant string
	// GatewayParameters is this controller's own CRD (gateway.krust.io);
	// without it a parametersRef to it is refused.
	GatewayParameters bool
	// WAFPolicy is this controller's own CRD too.
	WAFPolicy bool
}

// Required kinds; the controller cannot work without them.
var requiredKinds = []string{"gatewayclasses", "gateways", "httproutes"}

// DetectKinds asks the API server's discovery which Gateway API resources
// it serves.
func DetectKinds(d discovery.DiscoveryInterface) (Kinds, error) {
	served := func(version string) ([]string, error) {
		list, err := d.ServerResourcesForGroupVersion(gwv1.GroupName + "/" + version)
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("discovering %s/%s: %w", gwv1.GroupName, version, err)
		}
		var names []string
		for _, r := range list.APIResources {
			names = append(names, r.Name)
		}
		return names, nil
	}
	v1, err := served("v1")
	if err != nil {
		return Kinds{}, err
	}
	for _, r := range requiredKinds {
		if !slices.Contains(v1, r) {
			return Kinds{}, fmt.Errorf("the cluster does not serve %s.%s/v1: install the Gateway API CRDs", r, gwv1.GroupName)
		}
	}
	k := Kinds{
		GRPCRoute:        slices.Contains(v1, "grpcroutes"),
		TLSRoute:         slices.Contains(v1, "tlsroutes"),
		ListenerSet:      slices.Contains(v1, "listenersets"),
		TCPRoute:         slices.Contains(v1, "tcproutes"),
		UDPRoute:         slices.Contains(v1, "udproutes"),
		BackendTLSPolicy: slices.Contains(v1, "backendtlspolicies"),
	}
	if slices.Contains(v1, "referencegrants") {
		k.ReferenceGrant = "v1"
	} else {
		v1beta1, err := served("v1beta1")
		if err != nil {
			return Kinds{}, err
		}
		if slices.Contains(v1beta1, "referencegrants") {
			k.ReferenceGrant = "v1beta1"
		}
	}
	params, err := d.ServerResourcesForGroupVersion(paramsv1.GroupVersion.String())
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return Kinds{}, fmt.Errorf("discovering %s: %w", paramsv1.GroupVersion, err)
	default:
		for _, r := range params.APIResources {
			k.GatewayParameters = k.GatewayParameters || r.Name == "gatewayparameters"
			k.WAFPolicy = k.WAFPolicy || r.Name == "wafpolicies"
		}
	}
	return k, nil
}

// watched lists the objects the reconciler watches and lists, given the
// kinds the cluster serves.
func (k Kinds) watched() []client.Object {
	objs := []client.Object{&gwv1.GatewayClass{}, &gwv1.Gateway{}, &gwv1.HTTPRoute{}}
	if k.GRPCRoute {
		objs = append(objs, &gwv1.GRPCRoute{})
	}
	if k.TLSRoute {
		objs = append(objs, &gwv1.TLSRoute{})
	}
	if k.ListenerSet {
		objs = append(objs, &gwv1.ListenerSet{})
	}
	if k.TCPRoute {
		objs = append(objs, &gwv1.TCPRoute{})
	}
	if k.UDPRoute {
		objs = append(objs, &gwv1.UDPRoute{})
	}
	if rg := k.referenceGrant(); rg != nil {
		objs = append(objs, rg)
	}
	if k.BackendTLSPolicy {
		objs = append(objs, &gwv1.BackendTLSPolicy{})
	}
	if k.GatewayParameters {
		objs = append(objs, &paramsv1.GatewayParameters{})
	}
	if k.WAFPolicy {
		objs = append(objs, &paramsv1.WAFPolicy{})
	}
	// ConfigMaps hold the CA bundles of BackendTLSPolicies and of Gateway
	// client certificate validation.
	return append(objs, &corev1.ConfigMap{}, &corev1.Service{}, &corev1.Namespace{}, &discoveryv1.EndpointSlice{}, &appsv1.Deployment{}, &corev1.Secret{},
		&corev1.ServiceAccount{})
}

func (k Kinds) referenceGrant() client.Object {
	switch k.ReferenceGrant {
	case "v1":
		return &gwv1.ReferenceGrant{}
	case "v1beta1":
		return &gwv1beta1.ReferenceGrant{}
	}
	return nil
}

// CacheOptions limits what the manager caches.
//
// Secrets: only kubernetes.io/tls, the only type a listener may reference.
// ServiceAccounts: only the proxies' (see ProxySACache).
//
// With gatewayNamespaces set, the controller works in those namespaces only:
// Gateways, ListenerSets, routes, Secrets and proxy Deployments are read
// there.
// Services, EndpointSlices, ReferenceGrants, BackendTLSPolicies and
// ConfigMaps (their CA bundles) are also read in backendNamespaces, so
// routes can send traffic there (with a ReferenceGrant). RBAC can then be Roles in those namespaces instead of a
// ClusterRole; only GatewayClasses and Namespaces stay cluster-wide.
// Without gatewayNamespaces, everything is read cluster-wide.
func (k Kinds) CacheOptions(gatewayNamespaces, backendNamespaces []string) cache.Options {
	if len(gatewayNamespaces) == 0 {
		return cache.Options{ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}:         SecretCache,
			&corev1.ServiceAccount{}: ProxySACache,
		}}
	}
	nsConfig := func(names ...[]string) map[string]cache.Config {
		m := map[string]cache.Config{}
		for _, list := range names {
			for _, n := range list {
				m[n] = cache.Config{}
			}
		}
		return m
	}
	gw := nsConfig(gatewayNamespaces)
	opts := cache.Options{
		// Services, EndpointSlices, ReferenceGrants, BackendTLSPolicies,
		// ConfigMaps.
		DefaultNamespaces: nsConfig(gatewayNamespaces, backendNamespaces),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}:         {Namespaces: gw, Field: SecretCache.Field},
			&gwv1.Gateway{}:          {Namespaces: gw},
			&gwv1.HTTPRoute{}:        {Namespaces: gw},
			&appsv1.Deployment{}:     {Namespaces: gw},
			&corev1.ServiceAccount{}: {Namespaces: gw, Label: ProxySACache.Label},
		},
	}
	if k.GRPCRoute {
		opts.ByObject[&gwv1.GRPCRoute{}] = cache.ByObject{Namespaces: gw}
	}
	if k.TLSRoute {
		opts.ByObject[&gwv1.TLSRoute{}] = cache.ByObject{Namespaces: gw}
	}
	if k.ListenerSet {
		opts.ByObject[&gwv1.ListenerSet{}] = cache.ByObject{Namespaces: gw}
	}
	if k.TCPRoute {
		opts.ByObject[&gwv1.TCPRoute{}] = cache.ByObject{Namespaces: gw}
	}
	if k.UDPRoute {
		opts.ByObject[&gwv1.UDPRoute{}] = cache.ByObject{Namespaces: gw}
	}
	// WAFPolicies are in the namespaces of what they target.
	if k.WAFPolicy {
		opts.ByObject[&paramsv1.WAFPolicy{}] = cache.ByObject{Namespaces: gw}
	}
	return opts
}
