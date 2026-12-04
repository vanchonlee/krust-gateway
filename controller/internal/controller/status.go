package controller

import (
	"cmp"
	"reflect"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/vanchonlee/pingora-gateway/controller/internal/compile"
)

// setCondition sets a condition, keeping its transition time when the status
// does not change, so an unchanged object compares equal and is not written.
func setCondition(conds *[]metav1.Condition, typ string, ok bool, reason, message string, generation int64) {
	status := metav1.ConditionFalse
	if ok {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(conds, metav1.Condition{
		Type:               typ,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: generation,
	})
}

// kindsFor returns the route kinds a listener supports and whether its
// allowedRoutes.kinds names any kind it cannot support.
func kindsFor(l *gwv1.Listener) (supported []gwv1.RouteGroupKind, invalid bool) {
	group := gwv1.Group(gwv1.GroupName)
	var valid []gwv1.Kind
	switch l.Protocol {
	case gwv1.HTTPProtocolType, gwv1.HTTPSProtocolType:
		valid = []gwv1.Kind{"HTTPRoute", "GRPCRoute"}
	case gwv1.TLSProtocolType:
		valid = []gwv1.Kind{"TLSRoute"}
	case gwv1.TCPProtocolType:
		valid = []gwv1.Kind{"TCPRoute"}
	case gwv1.UDPProtocolType:
		valid = []gwv1.Kind{"UDPRoute"}
	}

	if l.AllowedRoutes == nil || len(l.AllowedRoutes.Kinds) == 0 {
		for _, k := range valid {
			supported = append(supported, gwv1.RouteGroupKind{Group: &group, Kind: k})
		}
		return supported, false
	}
	for _, k := range l.AllowedRoutes.Kinds {
		g := gwv1.Group(gwv1.GroupName)
		if k.Group != nil {
			g = *k.Group
		}
		if g == gwv1.GroupName && containsKind(valid, k.Kind) {
			supported = append(supported, gwv1.RouteGroupKind{Group: &group, Kind: k.Kind})
		} else {
			invalid = true
		}
	}
	return supported, invalid
}

func containsKind(ks []gwv1.Kind, k gwv1.Kind) bool {
	for _, x := range ks {
		if x == k {
			return true
		}
	}
	return false
}

// gatewayStatus builds a Gateway's status from its compiled output and the
// state of its proxy.
func gatewayStatus(gw *gwv1.Gateway, out compile.Output, dep *appsv1.Deployment, svc *corev1.Service) gwv1.GatewayStatus {
	gen := gw.Generation
	st := *gw.Status.DeepCopy()

	st.Addresses = nil
	if svc != nil && svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != corev1.ClusterIPNone {
		st.Addresses = []gwv1.GatewayStatusAddress{{Type: ptr(gwv1.IPAddressType), Value: svc.Spec.ClusterIP}}
	}
	ready := dep != nil && dep.Status.AvailableReplicas > 0 && len(st.Addresses) > 0

	previous := map[gwv1.SectionName]gwv1.ListenerStatus{}
	for _, l := range st.Listeners {
		previous[l.Name] = l
	}
	st.Listeners = nil
	served := 0
	for i := range gw.Spec.Listeners {
		l := &gw.Spec.Listeners[i]
		cs := out.ListenerStatuses[i]
		ls := previous[l.Name]
		ls.Name = l.Name
		ls.AttachedRoutes = cs.AttachedRoutes
		var invalidKinds bool
		ls.SupportedKinds, invalidKinds = kindsFor(l)
		// A listener refused for its protocol or TLS mode serves no kind.
		if slices.ContainsFunc(cs.Problems, func(p compile.Problem) bool {
			return p.Condition == gwv1.ListenerConditionAccepted &&
				(p.Reason == gwv1.ListenerReasonUnsupportedProtocol || p.Reason == gwv1.ListenerReasonUnsupportedValue)
		}) {
			ls.SupportedKinds = nil
		}
		if ls.SupportedKinds == nil {
			ls.SupportedKinds = []gwv1.RouteGroupKind{}
		}

		accepted, conflicted, resolved := true, false, true
		acceptedReason, conflictReason, resolvedReason := string(gwv1.ListenerReasonAccepted), string(gwv1.ListenerReasonNoConflicts), string(gwv1.ListenerReasonResolvedRefs)
		var acceptedMsg, conflictMsg, resolvedMsg string
		for _, p := range cs.Problems {
			switch p.Condition {
			case gwv1.ListenerConditionAccepted:
				accepted, acceptedReason, acceptedMsg = false, string(p.Reason), p.Message
			case gwv1.ListenerConditionConflicted:
				conflicted, conflictReason, conflictMsg = true, string(p.Reason), p.Message
			case gwv1.ListenerConditionResolvedRefs:
				resolved, resolvedReason, resolvedMsg = false, string(p.Reason), p.Message
			}
		}
		if invalidKinds {
			resolved, resolvedReason, resolvedMsg = false, string(gwv1.ListenerReasonInvalidRouteKinds), "allowedRoutes.kinds names a kind this listener cannot serve"
		}
		setCondition(&ls.Conditions, string(gwv1.ListenerConditionAccepted), accepted, acceptedReason, acceptedMsg, gen)
		setCondition(&ls.Conditions, string(gwv1.ListenerConditionConflicted), conflicted, conflictReason, conflictMsg, gen)
		setCondition(&ls.Conditions, string(gwv1.ListenerConditionResolvedRefs), resolved, resolvedReason, resolvedMsg, gen)
		switch {
		case !cs.Served:
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), false, string(gwv1.ListenerReasonInvalid), "listener is not served", gen)
		case !ready:
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), false, string(gwv1.ListenerReasonPending), "proxy is not ready", gen)
		default:
			served++
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), true, string(gwv1.ListenerReasonProgrammed), "", gen)
		}
		st.Listeners = append(st.Listeners, ls)
	}

	anyServed, allServed := false, true
	for _, s := range out.ListenerStatuses {
		anyServed = anyServed || s.Served
		allServed = allServed && s.Served
	}
	switch {
	case anyServed && allServed:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), true, string(gwv1.GatewayReasonAccepted), "", gen)
	case anyServed:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), true, string(gwv1.GatewayReasonListenersNotValid), "some listeners are not valid", gen)
	default:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), false, string(gwv1.GatewayReasonListenersNotValid), "no listener is valid", gen)
	}
	if ready && served > 0 {
		setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), true, string(gwv1.GatewayReasonProgrammed), "", gen)
	} else {
		setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), false, string(gwv1.GatewayReasonPending), "waiting for the proxy", gen)
	}
	return st
}

// routeParents merges this controller's parent statuses into a route's
// status, keeping the entries of other controllers.
func routeParents(existing []gwv1.RouteParentStatus, ours []compile.ParentStatus, controllerName gwv1.GatewayController,
	generation int64) []gwv1.RouteParentStatus {
	// Not nil: the API rejects a null status.parents.
	out := []gwv1.RouteParentStatus{}
	for _, p := range existing {
		if p.ControllerName != controllerName {
			out = append(out, p)
		}
	}
	for _, p := range ours {
		ps := gwv1.RouteParentStatus{ParentRef: p.ParentRef, ControllerName: controllerName}
		for _, e := range existing {
			if e.ControllerName == controllerName && reflect.DeepEqual(e.ParentRef, p.ParentRef) {
				// A copy: setCondition changes conditions in place, and the
				// caller compares the result with existing to skip no-op writes.
				ps.Conditions = slices.Clone(e.Conditions)
			}
		}
		for _, c := range p.Conditions {
			setCondition(&ps.Conditions, string(c.Type), c.Status, string(c.Reason), c.Message, generation)
		}
		out = append(out, ps)
	}
	return out
}

// policyAncestor is a policy's status for one Gateway it applies through.
type policyAncestor struct {
	gateway    *gwv1.Gateway
	conditions []compile.PolicyCondition
}

// maxAncestors is the API's limit on status.ancestors.
const maxAncestors = 16

// policyAncestors merges our ancestor statuses into a policy's existing
// ones, keeping entries of other controllers, like routeParents.
func policyAncestors(existing []gwv1.PolicyAncestorStatus, ours []policyAncestor, controllerName gwv1.GatewayController,
	generation int64) []gwv1.PolicyAncestorStatus {
	out := []gwv1.PolicyAncestorStatus{}
	for _, a := range existing {
		if a.ControllerName != controllerName {
			out = append(out, a)
		}
	}
	slices.SortFunc(ours, func(a, b policyAncestor) int {
		return cmp.Or(cmp.Compare(a.gateway.Namespace, b.gateway.Namespace), cmp.Compare(a.gateway.Name, b.gateway.Name))
	})
	group, kind := gwv1.Group(gwv1.GroupName), gwv1.Kind("Gateway")
	for _, a := range ours {
		if len(out) >= maxAncestors {
			break
		}
		ns := gwv1.Namespace(a.gateway.Namespace)
		ref := gwv1.ParentReference{Group: &group, Kind: &kind, Namespace: &ns, Name: gwv1.ObjectName(a.gateway.Name)}
		as := gwv1.PolicyAncestorStatus{AncestorRef: ref, ControllerName: controllerName}
		for _, e := range existing {
			if e.ControllerName == controllerName && reflect.DeepEqual(e.AncestorRef, ref) {
				as.Conditions = slices.Clone(e.Conditions)
			}
		}
		for _, c := range a.conditions {
			setCondition(&as.Conditions, string(c.Type), c.Status, string(c.Reason), c.Message, generation)
		}
		out = append(out, as)
	}
	return out
}
