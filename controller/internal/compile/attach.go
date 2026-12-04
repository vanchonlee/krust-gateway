package compile

import (
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// listenerInfo is one Gateway listener that routes can attach to.
type listenerInfo struct {
	index    int
	spec     *gwv1.Listener
	port     uint32
	hostname string // "*" when the listener has none
}

// hostPair is one route hostname and its intersection with a listener's.
type hostPair struct {
	original  string // "*" when the route has no hostnames
	effective string
}

// attachment is a route attached to one listener, with every route hostname
// that intersects the listener's.
type attachment struct {
	listener *listenerInfo
	hosts    []hostPair
}

// routeInfo is what attachment needs to know about a route.
type routeInfo struct {
	kind      groupKind
	namespace string
	hostnames []gwv1.Hostname
}

// defaultKinds lists the route kinds a listener accepts when its
// allowedRoutes.kinds is empty, and the only kinds it may accept at all.
var defaultKinds = map[gwv1.ProtocolType][]groupKind{
	gwv1.HTTPProtocolType:  {httpRouteKind, {gwv1.GroupName, "GRPCRoute"}},
	gwv1.HTTPSProtocolType: {httpRouteKind, {gwv1.GroupName, "GRPCRoute"}},
	gwv1.TLSProtocolType:   {tlsRouteKind},
	gwv1.TCPProtocolType:   {{gwv1.GroupName, "TCPRoute"}},
	gwv1.UDPProtocolType:   {{gwv1.GroupName, "UDPRoute"}},
}

// targetsGateway reports whether a parentRef names this Gateway.
func targetsGateway(ref gwv1.ParentReference, routeNS string, gw *gwv1.Gateway) bool {
	gk := gatewayKind
	if ref.Group != nil {
		gk.group = string(*ref.Group)
	}
	if ref.Kind != nil {
		gk.kind = string(*ref.Kind)
	}
	ns := routeNS
	if ref.Namespace != nil {
		ns = string(*ref.Namespace)
	}
	return gk == gatewayKind && ns == gw.Namespace && string(ref.Name) == gw.Name
}

// attach finds the listeners a route attaches to through one parentRef that
// targets the Gateway. attachable holds the listeners routes can attach to.
func attach(gw *gwv1.Gateway, attachable map[int]*listenerInfo, nsLabels map[string]map[string]string,
	route routeInfo, ref gwv1.ParentReference) ([]attachment, *RouteCondition) {
	var matched, allowed []*listenerInfo
	for i := range gw.Spec.Listeners {
		l := &gw.Spec.Listeners[i]
		if ref.SectionName != nil && *ref.SectionName != l.Name {
			continue
		}
		if ref.Port != nil && *ref.Port != l.Port {
			continue
		}
		info, ok := attachable[i]
		if !ok {
			continue
		}
		matched = append(matched, info)
		if kindAllowed(l, route.kind) && namespaceAllowed(l, gw.Namespace, route.namespace, nsLabels) {
			allowed = append(allowed, info)
		}
	}
	if len(matched) == 0 {
		return nil, &RouteCondition{Type: gwv1.RouteConditionAccepted, Reason: gwv1.RouteReasonNoMatchingParent,
			Message: "no ready listener matches the parentRef's sectionName and port"}
	}
	if len(allowed) == 0 {
		return nil, &RouteCondition{Type: gwv1.RouteConditionAccepted, Reason: gwv1.RouteReasonNotAllowedByListeners,
			Message: fmt.Sprintf("no listener allows %s routes from namespace %s", route.kind.kind, route.namespace)}
	}

	var out []attachment
	for _, l := range allowed {
		var hosts []hostPair
		if len(route.hostnames) == 0 {
			hosts = append(hosts, hostPair{original: "*", effective: l.hostname})
		}
		for _, h := range route.hostnames {
			if e := intersect(l.hostname, string(h)); e != "" {
				hosts = append(hosts, hostPair{original: string(h), effective: e})
			}
		}
		if len(hosts) > 0 {
			out = append(out, attachment{listener: l, hosts: hosts})
		}
	}
	if len(out) == 0 {
		return nil, &RouteCondition{Type: gwv1.RouteConditionAccepted, Reason: gwv1.RouteReasonNoMatchingListenerHostname,
			Message: "no route hostname intersects a listener hostname"}
	}
	return out, nil
}

func kindAllowed(l *gwv1.Listener, kind groupKind) bool {
	supported := false
	for _, k := range defaultKinds[l.Protocol] {
		if k == kind {
			supported = true
		}
	}
	if !supported {
		return false
	}
	if l.AllowedRoutes == nil || len(l.AllowedRoutes.Kinds) == 0 {
		return true
	}
	for _, k := range l.AllowedRoutes.Kinds {
		gk := groupKind{gwv1.GroupName, string(k.Kind)}
		if k.Group != nil {
			gk.group = string(*k.Group)
		}
		if gk == kind {
			return true
		}
	}
	return false
}

func namespaceAllowed(l *gwv1.Listener, gatewayNS, routeNS string, nsLabels map[string]map[string]string) bool {
	from := gwv1.NamespacesFromSame
	var selector *metav1.LabelSelector
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
		if l.AllowedRoutes.Namespaces.From != nil {
			from = *l.AllowedRoutes.Namespaces.From
		}
		selector = l.AllowedRoutes.Namespaces.Selector
	}
	switch from {
	case gwv1.NamespacesFromAll:
		return true
	case gwv1.NamespacesFromSame:
		return routeNS == gatewayNS
	case gwv1.NamespacesFromSelector:
		if selector == nil {
			return false
		}
		sel, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			return false
		}
		return sel.Matches(labels.Set(nsLabels[routeNS]))
	}
	return false
}
