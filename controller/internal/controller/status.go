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

// gatewayAddresses are the addresses a Gateway reports: its proxy Service's
// cluster IP.
func gatewayAddresses(svc *corev1.Service) []gwv1.GatewayStatusAddress {
	if svc == nil || svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return nil
	}
	return []gwv1.GatewayStatusAddress{{Type: ptr(gwv1.IPAddressType), Value: svc.Spec.ClusterIP}}
}

// proxyReady reports whether a Gateway's proxy serves traffic.
func proxyReady(dep *appsv1.Deployment, svc *corev1.Service) bool {
	return dep != nil && dep.Status.AvailableReplicas > 0 && len(gatewayAddresses(svc)) > 0
}

// servedCount reports whether any and all of a parent's listeners are
// served, which decides its Accepted condition.
func servedCount(statuses []compile.ListenerStatus) (anyServed, allServed bool) {
	allServed = true
	for _, s := range statuses {
		anyServed = anyServed || s.Served
		allServed = allServed && s.Served
	}
	return anyServed, allServed
}

// gatewayStatus builds a Gateway's status from its compiled output and the
// state of its proxy. listenerSets is whether the cluster serves
// ListenerSets; without them status.attachedListenerSets is left unset.
func gatewayStatus(gw *gwv1.Gateway, out compile.Output, dep *appsv1.Deployment, svc *corev1.Service,
	listenerSets bool) gwv1.GatewayStatus {
	gen := gw.Generation
	st := *gw.Status.DeepCopy()
	st.Addresses = gatewayAddresses(svc)
	ready := proxyReady(dep, svc)
	st.Listeners = listenerStatuses(gw.Spec.Listeners, out.ListenerStatuses, st.Listeners, ready, gen)

	anyServed, allServed := servedCount(out.ListenerStatuses)
	switch {
	case anyServed && allServed:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), true, string(gwv1.GatewayReasonAccepted), "", gen)
	case anyServed:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), true, string(gwv1.GatewayReasonListenersNotValid), "some listeners are not valid", gen)
	default:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), false, string(gwv1.GatewayReasonListenersNotValid), "no listener is valid", gen)
	}
	if ready && anyServed {
		setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), true, string(gwv1.GatewayReasonProgrammed), "", gen)
	} else {
		setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), false, string(gwv1.GatewayReasonPending), "waiting for the proxy", gen)
	}
	// ResolvedRefs covers the Gateway's own references; listener ones are
	// on the listeners. Only the backend client certificate is one.
	switch {
	case out.BackendClientCert != nil:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionResolvedRefs), false, string(out.BackendClientCert.Reason), out.BackendClientCert.Message, gen)
	case gw.Spec.TLS != nil && gw.Spec.TLS.Backend != nil && gw.Spec.TLS.Backend.ClientCertificateRef != nil:
		setCondition(&st.Conditions, string(gwv1.GatewayConditionResolvedRefs), true, string(gwv1.GatewayReasonResolvedRefs), "", gen)
	default:
		meta.RemoveStatusCondition(&st.Conditions, string(gwv1.GatewayConditionResolvedRefs))
	}
	if out.InsecureFrontend {
		setCondition(&st.Conditions, string(gwv1.GatewayConditionInsecureFrontendValidationMode), true,
			string(gwv1.GatewayReasonConfigurationChanged), "a port accepts clients without a valid certificate (AllowInsecureFallback)", gen)
	} else {
		meta.RemoveStatusCondition(&st.Conditions, string(gwv1.GatewayConditionInsecureFrontendValidationMode))
	}

	st.AttachedListenerSets = nil
	if listenerSets {
		var n int32
		for _, s := range out.ListenerSetStatuses {
			if s.Accepted() {
				n++
			}
		}
		st.AttachedListenerSets = &n
	}
	return st
}

// listenerSetStatus builds the status of a ListenerSet from the compiled
// output of its Gateway and whether the Gateway's proxy is ready.
func listenerSetStatus(ls *gwv1.ListenerSet, cs compile.ListenerSetStatus, ready bool) gwv1.ListenerSetStatus {
	gen := ls.Generation
	st := *ls.Status.DeepCopy()
	if cs.Rejected != "" {
		msg := "the Gateway's allowedListeners does not select this ListenerSet"
		if cs.Rejected == gwv1.ListenerSetReasonParentNotAccepted {
			msg = "the Gateway is not accepted"
		}
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionAccepted), false, string(cs.Rejected), msg, gen)
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionProgrammed), false, string(cs.Rejected), msg, gen)
		st.Listeners = nil
		return st
	}

	// A ListenerEntry and its status have the same fields as a Gateway
	// Listener and its status.
	specs := make([]gwv1.Listener, len(ls.Spec.Listeners))
	for i, e := range ls.Spec.Listeners {
		specs[i] = gwv1.Listener(e)
	}
	existing := make([]gwv1.ListenerStatus, len(st.Listeners))
	for i, e := range st.Listeners {
		existing[i] = gwv1.ListenerStatus(e)
	}
	st.Listeners = nil
	for _, l := range listenerStatuses(specs, cs.Listeners, existing, ready, gen) {
		st.Listeners = append(st.Listeners, gwv1.ListenerEntryStatus(l))
	}

	anyServed, allServed := servedCount(cs.Listeners)
	switch {
	case anyServed && allServed:
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionAccepted), true, string(gwv1.ListenerSetReasonAccepted), "", gen)
	case anyServed:
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionAccepted), true, string(gwv1.ListenerSetReasonListenersNotValid), "some listeners are not valid", gen)
	default:
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionAccepted), false, string(gwv1.ListenerSetReasonListenersNotValid), "no listener is valid", gen)
	}
	switch {
	case !anyServed:
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionProgrammed), false, string(gwv1.ListenerSetReasonListenersNotValid), "no listener is valid", gen)
	case !ready:
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionProgrammed), false, string(gwv1.ListenerSetReasonPending), "waiting for the proxy", gen)
	default:
		setCondition(&st.Conditions, string(gwv1.ListenerSetConditionProgrammed), true, string(gwv1.ListenerSetReasonProgrammed), "", gen)
	}
	return st
}

// listenerStatuses builds the status of a Gateway's or ListenerSet's
// listeners from their compiled statuses, keeping the transition times of
// existing conditions.
func listenerStatuses(specs []gwv1.Listener, compiled []compile.ListenerStatus, existing []gwv1.ListenerStatus,
	ready bool, gen int64) []gwv1.ListenerStatus {
	previous := map[gwv1.SectionName]gwv1.ListenerStatus{}
	for _, l := range existing {
		previous[l.Name] = l
	}
	var out []gwv1.ListenerStatus
	for i := range specs {
		l := &specs[i]
		cs := compiled[i]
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
		// A conflicted listener is not accepted, and says why in both.
		if conflicted {
			accepted, acceptedReason, acceptedMsg = false, conflictReason, conflictMsg
		}
		setCondition(&ls.Conditions, string(gwv1.ListenerConditionAccepted), accepted, acceptedReason, acceptedMsg, gen)
		setCondition(&ls.Conditions, string(gwv1.ListenerConditionConflicted), conflicted, conflictReason, conflictMsg, gen)
		setCondition(&ls.Conditions, string(gwv1.ListenerConditionResolvedRefs), resolved, resolvedReason, resolvedMsg, gen)
		switch {
		case conflicted:
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), false, conflictReason, conflictMsg, gen)
		case !cs.Served:
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), false, string(gwv1.ListenerReasonInvalid), "listener is not served", gen)
		case !ready:
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), false, string(gwv1.ListenerReasonPending), "proxy is not ready", gen)
		default:
			setCondition(&ls.Conditions, string(gwv1.ListenerConditionProgrammed), true, string(gwv1.ListenerReasonProgrammed), "", gen)
		}
		out = append(out, ls)
	}
	return out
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
