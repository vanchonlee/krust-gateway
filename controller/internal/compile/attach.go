package compile

import (
	"cmp"
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// parentKey names a Gateway or a ListenerSet: an object that defines
// listeners and that routes name in their parentRefs.
type parentKey struct {
	kind groupKind
	key  types.NamespacedName
}

// listenerInfo is one listener of the Gateway or of a ListenerSet merged
// into it.
type listenerInfo struct {
	// index is the listener's place in merge precedence order.
	index    int
	parent   parentKey
	spec     *gwv1.Listener
	status   *ListenerStatus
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

// parentOf returns the Gateway or ListenerSet a parentRef names.
func parentOf(ref gwv1.ParentReference, routeNS string) parentKey {
	p := parentKey{kind: gatewayKind, key: types.NamespacedName{Namespace: routeNS, Name: string(ref.Name)}}
	if ref.Group != nil {
		p.kind.group = string(*ref.Group)
	}
	if ref.Kind != nil {
		p.kind.kind = string(*ref.Kind)
	}
	if ref.Namespace != nil {
		p.key.Namespace = string(*ref.Namespace)
	}
	return p
}

// attachedListenerSets returns the ListenerSets whose parentRef names gw:
// those its allowedListeners selects, in merge precedence order (oldest
// first, then by namespace/name), and the others.
func attachedListenerSets(gw *gwv1.Gateway, all []*gwv1.ListenerSet,
	nsLabels map[string]map[string]string) (allowed []*gwv1.ListenerSet, notAllowed []types.NamespacedName) {
	from, selector := gwv1.NamespacesFromNone, (*metav1.LabelSelector)(nil)
	if a := gw.Spec.AllowedListeners; a != nil && a.Namespaces != nil {
		if a.Namespaces.From != nil {
			from = *a.Namespaces.From
		}
		selector = a.Namespaces.Selector
	}
	self := parentKey{gatewayKind, types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}}
	for _, ls := range all {
		ref := ls.Spec.ParentRef
		if parentOf(gwv1.ParentReference{Group: ref.Group, Kind: ref.Kind, Namespace: ref.Namespace, Name: ref.Name}, ls.Namespace) != self {
			continue
		}
		if namespaceSelected(from, selector, gw.Namespace, ls.Namespace, nsLabels) {
			allowed = append(allowed, ls)
		} else {
			notAllowed = append(notAllowed, types.NamespacedName{Namespace: ls.Namespace, Name: ls.Name})
		}
	}
	slices.SortFunc(allowed, func(a, b *gwv1.ListenerSet) int {
		return cmp.Or(a.CreationTimestamp.Compare(b.CreationTimestamp.Time),
			cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	return allowed, notAllowed
}

// attach finds the listeners a route attaches to through one parentRef.
// listeners holds the attachable listeners of the parent it names, in spec
// order: a Gateway parentRef reaches only the Gateway's own listeners, a
// ListenerSet parentRef only that ListenerSet's.
func attach(listeners []*listenerInfo, nsLabels map[string]map[string]string,
	route routeInfo, ref gwv1.ParentReference) ([]attachment, *RouteCondition) {
	var matched, allowed []*listenerInfo
	for _, info := range listeners {
		l := info.spec
		if ref.SectionName != nil && *ref.SectionName != l.Name {
			continue
		}
		if ref.Port != nil && *ref.Port != l.Port {
			continue
		}
		matched = append(matched, info)
		if kindAllowed(l, route.kind) && namespaceAllowed(l, info.parent.key.Namespace, route.namespace, nsLabels) {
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

// namespaceAllowed reports whether a listener's allowedRoutes admits routes
// from routeNS. "Same" is the namespace of the listener's parent: the
// Gateway's, or the ListenerSet's.
func namespaceAllowed(l *gwv1.Listener, parentNS, routeNS string, nsLabels map[string]map[string]string) bool {
	from := gwv1.NamespacesFromSame
	var selector *metav1.LabelSelector
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
		if l.AllowedRoutes.Namespaces.From != nil {
			from = *l.AllowedRoutes.Namespaces.From
		}
		selector = l.AllowedRoutes.Namespaces.Selector
	}
	return namespaceSelected(from, selector, parentNS, routeNS, nsLabels)
}

// namespaceSelected applies a "from" namespace rule, as in allowedRoutes and
// allowedListeners, to an object in namespace ns.
func namespaceSelected(from gwv1.FromNamespaces, selector *metav1.LabelSelector, ownNS, ns string,
	nsLabels map[string]map[string]string) bool {
	switch from {
	case gwv1.NamespacesFromAll:
		return true
	case gwv1.NamespacesFromSame:
		return ns == ownNS
	case gwv1.NamespacesFromSelector:
		if selector == nil {
			return false
		}
		sel, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			return false
		}
		return sel.Matches(labels.Set(nsLabels[ns]))
	}
	return false
}
