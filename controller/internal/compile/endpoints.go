package compile

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/types"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// EndpointSets returns one EndpointSet per Backend, from the EndpointSlices
// of its Service. A Backend names a Service port; endpoints are found through
// that port's name, as EndpointSlices list target ports by name.
//
// Endpoints change far more often than routes, so this is separate from
// Compile and can run alone on EndpointSlice events.
func EndpointSets(backends []*gwv1alpha1.Backend, services map[types.NamespacedName]*corev1.Service,
	endpointSlices []*discoveryv1.EndpointSlice) []*gwv1alpha1.EndpointSet {
	byService := map[types.NamespacedName][]*discoveryv1.EndpointSlice{}
	for _, s := range endpointSlices {
		name := s.Labels[discoveryv1.LabelServiceName]
		if name == "" {
			continue
		}
		key := types.NamespacedName{Namespace: s.Namespace, Name: name}
		byService[key] = append(byService[key], s)
	}

	var out []*gwv1alpha1.EndpointSet
	for _, b := range backends {
		set := &gwv1alpha1.EndpointSet{Name: b.Name}
		out = append(out, set)
		key, port, ok := parseBackendName(b.Name)
		if !ok {
			continue
		}
		svc := services[key]
		if svc == nil {
			continue
		}
		var portName string
		found := false
		for _, p := range svc.Spec.Ports {
			if p.Port == port {
				portName, found = p.Name, true
				break
			}
		}
		if !found {
			continue
		}
		seen := map[string]bool{}
		for _, s := range byService[key] {
			if s.AddressType != discoveryv1.AddressTypeIPv4 && s.AddressType != discoveryv1.AddressTypeIPv6 {
				continue
			}
			var target int32
			for _, p := range s.Ports {
				if p.Name != nil && *p.Name == portName && p.Port != nil {
					target = *p.Port
				}
			}
			if target == 0 {
				continue
			}
			for _, e := range s.Endpoints {
				for _, addr := range e.Addresses {
					// A pod can appear in two slices while it moves.
					id := addr + ":" + strconv.Itoa(int(target))
					if seen[id] {
						continue
					}
					seen[id] = true
					set.Endpoints = append(set.Endpoints, endpoint(addr, target, e))
				}
			}
		}
		slices.SortFunc(set.Endpoints, func(a, b *gwv1alpha1.Endpoint) int {
			return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port))
		})
	}
	return out
}

func endpoint(addr string, port int32, e discoveryv1.Endpoint) *gwv1alpha1.Endpoint {
	// Per the EndpointSlice API, unset ready and serving mean true, unset
	// terminating means false.
	ready := e.Conditions.Ready == nil || *e.Conditions.Ready
	serving := e.Conditions.Serving == nil || *e.Conditions.Serving
	terminating := e.Conditions.Terminating != nil && *e.Conditions.Terminating
	out := &gwv1alpha1.Endpoint{
		Address:     addr,
		Port:        uint32(port),
		Ready:       ready,
		Serving:     serving,
		Terminating: terminating,
	}
	if e.Zone != nil {
		out.Zone = *e.Zone
	}
	return out
}

// parseBackendName splits "<namespace>/<service>:<port>".
func parseBackendName(name string) (types.NamespacedName, int32, bool) {
	ns, rest, ok := strings.Cut(name, "/")
	if !ok {
		return types.NamespacedName{}, 0, false
	}
	i := strings.LastIndexByte(rest, ':')
	if i < 0 {
		return types.NamespacedName{}, 0, false
	}
	port, err := strconv.ParseInt(rest[i+1:], 10, 32)
	if err != nil {
		return types.NamespacedName{}, 0, false
	}
	return types.NamespacedName{Namespace: ns, Name: rest[:i]}, int32(port), true
}
