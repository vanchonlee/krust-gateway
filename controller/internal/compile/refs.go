package compile

import (
	"fmt"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// Kinds that appear as the source or target of references.
var (
	gatewayKind     = groupKind{gwv1.GroupName, "Gateway"}
	listenerSetKind = groupKind{gwv1.GroupName, "ListenerSet"}
	httpRouteKind   = groupKind{gwv1.GroupName, "HTTPRoute"}
	grpcRouteKind   = groupKind{gwv1.GroupName, "GRPCRoute"}
	tlsRouteKind    = groupKind{gwv1.GroupName, "TLSRoute"}
	tcpRouteKind    = groupKind{gwv1.GroupName, "TCPRoute"}
	udpRouteKind    = groupKind{gwv1.GroupName, "UDPRoute"}
	serviceKind     = groupKind{"", "Service"}
	secretKind      = groupKind{"", "Secret"}
)

type groupKind struct {
	group string
	kind  string
}

func (gk groupKind) String() string {
	if gk.group == "" {
		return gk.kind
	}
	return gk.kind + "." + gk.group
}

// Grants answers whether a ReferenceGrant allows a cross-namespace reference.
type Grants struct {
	grants []*gwv1.ReferenceGrant
}

// NewGrants indexes the ReferenceGrants of the cluster.
func NewGrants(grants []*gwv1.ReferenceGrant) Grants {
	return Grants{grants: grants}
}

// Allowed reports whether an object of kind from in namespace fromNS may
// refer to the object to/toNS/toName. References within one namespace are
// always allowed.
func (g Grants) Allowed(from groupKind, fromNS string, to groupKind, toNS, toName string) bool {
	if fromNS == toNS {
		return true
	}
	for _, rg := range g.grants {
		if rg.Namespace != toNS {
			continue
		}
		fromOK := false
		for _, f := range rg.Spec.From {
			if string(f.Group) == from.group && string(f.Kind) == from.kind && string(f.Namespace) == fromNS {
				fromOK = true
				break
			}
		}
		if !fromOK {
			continue
		}
		for _, t := range rg.Spec.To {
			if string(t.Group) == to.group && string(t.Kind) == to.kind && (t.Name == nil || string(*t.Name) == toName) {
				return true
			}
		}
	}
	return false
}

// refProblem is why a backend reference did not resolve.
type refProblem struct {
	Reason  gwv1.RouteConditionReason
	Message string
}

// resolver turns backendRefs into Backend resources for one route.
type resolver struct {
	routeKind groupKind
	routeNS   string
	services  map[types.NamespacedName]*corev1.Service
	grants    Grants
	// backends collects every Backend resolved so far, by name.
	backends map[string]*gwv1alpha1.Backend
	// forceH2C marks resolved Backends as HTTP/2 cleartext, for gRPC.
	forceH2C bool
	// tls gives Backends their BackendTLSPolicy; tlsUsed collects the
	// Service ports resolved, for policy status.
	tls     *backendTLS
	tlsUsed map[tlsTarget]bool
}

// backend resolves one reference to a Service port. On success it returns the
// Backend name and records the Backend; otherwise it says why not.
func (r *resolver) backend(ref gwv1.BackendObjectReference) (string, *refProblem) {
	gk := groupKind{kind: "Service"}
	if ref.Group != nil {
		gk.group = string(*ref.Group)
	}
	if ref.Kind != nil {
		gk.kind = string(*ref.Kind)
	}
	if gk != serviceKind {
		return "", &refProblem{gwv1.RouteReasonInvalidKind, fmt.Sprintf("backendRef %s: kind %s is not supported", ref.Name, gk)}
	}
	ns := r.routeNS
	if ref.Namespace != nil {
		ns = string(*ref.Namespace)
	}
	if !r.grants.Allowed(r.routeKind, r.routeNS, serviceKind, ns, string(ref.Name)) {
		return "", &refProblem{gwv1.RouteReasonRefNotPermitted, fmt.Sprintf("backendRef %s/%s: no ReferenceGrant allows it", ns, ref.Name)}
	}
	svc := r.services[types.NamespacedName{Namespace: ns, Name: string(ref.Name)}]
	if svc == nil {
		return "", &refProblem{gwv1.RouteReasonBackendNotFound, fmt.Sprintf("Service %s/%s not found", ns, ref.Name)}
	}
	if ref.Port == nil {
		return "", &refProblem{gwv1.RouteReasonUnsupportedValue, fmt.Sprintf("backendRef %s/%s has no port", ns, ref.Name)}
	}
	var port *corev1.ServicePort
	for i := range svc.Spec.Ports {
		if svc.Spec.Ports[i].Port == int32(*ref.Port) {
			port = &svc.Spec.Ports[i]
			break
		}
	}
	if port == nil {
		return "", &refProblem{gwv1.RouteReasonBackendNotFound, fmt.Sprintf("Service %s/%s has no port %d", ns, ref.Name, *ref.Port)}
	}

	name := ns + "/" + string(ref.Name) + ":" + strconv.Itoa(int(port.Port))
	svcKey := types.NamespacedName{Namespace: ns, Name: string(ref.Name)}
	b, ok := r.backends[name]
	if !ok {
		b = &gwv1alpha1.Backend{
			Name:          name,
			AppProtocol:   appProtocol(port.AppProtocol),
			LoadBalancing: gwv1alpha1.LoadBalancing_LOAD_BALANCING_ROUND_ROBIN,
		}
		if r.tls != nil {
			if p := r.tls.forPort(svcKey, port.Name); p != nil {
				b.Tls = p.tls
			}
		}
		r.backends[name] = b
	}
	if r.tlsUsed != nil {
		r.tlsUsed[tlsTarget{service: svcKey, section: port.Name}] = true
	}
	// gRPC needs HTTP/2; a Service port used by any GRPCRoute is spoken to
	// with HTTP/2 prior knowledge, whatever its appProtocol says.
	if r.forceH2C && b.AppProtocol != gwv1alpha1.AppProtocol_APP_PROTOCOL_H2 {
		b.AppProtocol = gwv1alpha1.AppProtocol_APP_PROTOCOL_H2C
	}
	return name, nil
}

// appProtocol maps a Service port's appProtocol. Values Gateway API does not
// define are treated as HTTP/1.1, the safe default for an HTTP backend.
func appProtocol(p *string) gwv1alpha1.AppProtocol {
	if p == nil {
		return gwv1alpha1.AppProtocol_APP_PROTOCOL_HTTP1
	}
	switch *p {
	case "kubernetes.io/h2c":
		return gwv1alpha1.AppProtocol_APP_PROTOCOL_H2C
	case "kubernetes.io/ws", "kubernetes.io/wss":
		return gwv1alpha1.AppProtocol_APP_PROTOCOL_WEBSOCKET
	}
	return gwv1alpha1.AppProtocol_APP_PROTOCOL_HTTP1
}
