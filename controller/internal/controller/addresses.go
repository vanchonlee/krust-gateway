package controller

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// addressPlan is what a Gateway's spec.addresses ask of its proxy Service.
//
// An IPAddress with a value is a static address: it is set as one of the
// Service's externalIPs, so kube-proxy sends traffic for it to the proxies.
// An address without a value asks for any address of its type, which the
// Service's cluster IP is. Other types are not supported.
type addressPlan struct {
	// static are the usable static addresses, in spec order.
	static []string
	// unsupported, when set, is why the Gateway is not accepted
	// (UnsupportedAddress).
	unsupported string
	// unusable, when set, is why the Gateway is not programmed
	// (AddressNotUsable): an address another Service already uses.
	unusable string
}

// planAddresses checks a Gateway's addresses. services are every Service the
// controller sees; the Gateway's own proxy Service is skipped.
func planAddresses(gw *gwv1.Gateway, services []corev1.Service) addressPlan {
	var p addressPlan
	var unsupported, unusable []string
	own := types.NamespacedName{Namespace: gw.Namespace, Name: ProxyName(gw.Name)}
	for _, a := range gw.Spec.Addresses {
		typ := gwv1.IPAddressType
		if a.Type != nil {
			typ = *a.Type
		}
		if typ != gwv1.IPAddressType {
			unsupported = append(unsupported, fmt.Sprintf("type %s", typ))
			continue
		}
		if a.Value == "" {
			continue
		}
		ip, err := netip.ParseAddr(a.Value)
		if err != nil {
			unsupported = append(unsupported, fmt.Sprintf("%q is not an IP address", a.Value))
			continue
		}
		value := ip.String()
		if slices.Contains(p.static, value) {
			continue
		}
		if user := ipUser(services, own, ip); user != "" {
			unusable = append(unusable, fmt.Sprintf("%s is used by Service %s", value, user))
			continue
		}
		p.static = append(p.static, value)
	}
	if len(unsupported) > 0 {
		p.unsupported = "unsupported addresses: " + strings.Join(unsupported, ", ") + "; only IPAddress is supported"
	}
	if len(unusable) > 0 {
		p.unusable = strings.Join(unusable, "; ")
	}
	return p
}

// ipUser names the Service, other than own, that holds an IP as a cluster
// IP, an external IP or a load balancer address.
func ipUser(services []corev1.Service, own types.NamespacedName, ip netip.Addr) string {
	for i := range services {
		s := &services[i]
		if s.Namespace == own.Namespace && s.Name == own.Name {
			continue
		}
		held := append(slices.Clone(s.Spec.ClusterIPs), s.Spec.ExternalIPs...)
		held = append(held, s.Spec.ClusterIP)
		for _, in := range s.Status.LoadBalancer.Ingress {
			held = append(held, in.IP)
		}
		for _, h := range held {
			if a, err := netip.ParseAddr(h); err == nil && a == ip {
				return s.Namespace + "/" + s.Name
			}
		}
	}
	return ""
}

// applyAddresses reports the addresses a Gateway is reachable at, and the
// conditions its addresses decide. ready is whether its proxies serve.
func applyAddresses(st *gwv1.GatewayStatus, gw *gwv1.Gateway, p addressPlan, ready bool) {
	gen := gw.Generation
	if len(p.static) > 0 {
		st.Addresses = nil
		if ready {
			for _, a := range p.static {
				st.Addresses = append(st.Addresses, gwv1.GatewayStatusAddress{Type: ptr(gwv1.IPAddressType), Value: a})
			}
		}
	}
	switch {
	case p.unsupported != "":
		st.Addresses = nil
		setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), false, string(gwv1.GatewayReasonUnsupportedAddress), p.unsupported, gen)
		setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), false, string(gwv1.GatewayReasonInvalid), p.unsupported, gen)
	case p.unusable != "":
		setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), false, string(gwv1.GatewayReasonAddressNotUsable), p.unusable, gen)
	}
}

// invalidParameters is why a Gateway's spec.infrastructure.parametersRef is
// refused, "" when it has none. No parameters kind is supported.
func invalidParameters(gw *gwv1.Gateway) string {
	if gw.Spec.Infrastructure == nil || gw.Spec.Infrastructure.ParametersRef == nil {
		return ""
	}
	ref := gw.Spec.Infrastructure.ParametersRef
	return fmt.Sprintf("parametersRef %s/%s %s: this controller takes no parameters", ref.Group, ref.Kind, ref.Name)
}

// rejectGateway marks a Gateway that is not served at all: not accepted and
// not programmed, with no listener status or address.
func rejectGateway(st *gwv1.GatewayStatus, gw *gwv1.Gateway, reason gwv1.GatewayConditionReason, message string) {
	gen := gw.Generation
	st.Addresses = nil
	setCondition(&st.Conditions, string(gwv1.GatewayConditionAccepted), false, string(reason), message, gen)
	setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), false, string(gwv1.GatewayReasonInvalid), message, gen)
	meta.RemoveStatusCondition(&st.Conditions, string(gwv1.GatewayConditionResolvedRefs))
}
