package controller

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/vanchonlee/pingora-gateway/controller/internal/compile"
)

func testGateway(listeners ...gwv1.Listener) *gwv1.Gateway {
	return &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", Generation: 3},
		Spec:       gwv1.GatewaySpec{GatewayClassName: "pingora", Listeners: listeners},
	}
}

func readyProxy() (*appsv1.Deployment, *corev1.Service) {
	return &appsv1.Deployment{Status: appsv1.DeploymentStatus{AvailableReplicas: 1}},
		&corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10"}}
}

func cond(conds []metav1.Condition, typ string) metav1.Condition {
	c := meta.FindStatusCondition(conds, typ)
	if c == nil {
		return metav1.Condition{}
	}
	return *c
}

func TestGatewayStatusProgrammedWhenProxyIsReady(t *testing.T) {
	gw := testGateway(gwv1.Listener{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType})
	out := compile.Compile(compile.Input{Gateway: gw})

	st := gatewayStatus(gw, out, nil, nil)
	if c := cond(st.Conditions, "Programmed"); c.Status != metav1.ConditionFalse {
		t.Errorf("Programmed without proxy: %+v", c)
	}
	if c := cond(st.Conditions, "Accepted"); c.Status != metav1.ConditionTrue || c.ObservedGeneration != 3 {
		t.Errorf("Accepted: %+v", c)
	}

	dep, svc := readyProxy()
	gw.Status = st
	st = gatewayStatus(gw, out, dep, svc)
	if c := cond(st.Conditions, "Programmed"); c.Status != metav1.ConditionTrue {
		t.Errorf("Programmed with ready proxy: %+v", c)
	}
	if len(st.Addresses) != 1 || st.Addresses[0].Value != "10.96.0.10" {
		t.Errorf("addresses %v", st.Addresses)
	}
	l := st.Listeners[0]
	if len(l.SupportedKinds) != 2 || l.SupportedKinds[0].Kind != "HTTPRoute" || l.SupportedKinds[1].Kind != "GRPCRoute" {
		t.Errorf("supported kinds %v", l.SupportedKinds)
	}
	for _, typ := range []string{"Accepted", "ResolvedRefs", "Programmed"} {
		if c := cond(l.Conditions, typ); c.Status != metav1.ConditionTrue {
			t.Errorf("listener %s: %+v", typ, c)
		}
	}
	if c := cond(l.Conditions, "Conflicted"); c.Status != metav1.ConditionFalse {
		t.Errorf("listener Conflicted: %+v", c)
	}
}

func TestInvalidRouteKinds(t *testing.T) {
	gw := testGateway(gwv1.Listener{
		Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType,
		AllowedRoutes: &gwv1.AllowedRoutes{Kinds: []gwv1.RouteGroupKind{{Kind: "HTTPRoute"}, {Kind: "FooRoute"}}},
	})
	dep, svc := readyProxy()
	st := gatewayStatus(gw, compile.Compile(compile.Input{Gateway: gw}), dep, svc)
	l := st.Listeners[0]
	if c := cond(l.Conditions, "ResolvedRefs"); c.Status != metav1.ConditionFalse || c.Reason != "InvalidRouteKinds" {
		t.Errorf("ResolvedRefs %+v", c)
	}
	if len(l.SupportedKinds) != 1 {
		t.Errorf("supported kinds %v", l.SupportedKinds)
	}
}

func TestRouteParentsKeepOtherControllers(t *testing.T) {
	other := gwv1.RouteParentStatus{ParentRef: gwv1.ParentReference{Name: "theirs"}, ControllerName: "example.com/other"}
	stale := gwv1.RouteParentStatus{ParentRef: gwv1.ParentReference{Name: "gone"}, ControllerName: "github.com/vanchonlee/pingora-gateway"}
	ours := []compile.ParentStatus{{
		ParentRef: gwv1.ParentReference{Name: "edge"},
		Conditions: []compile.RouteCondition{
			{Type: gwv1.RouteConditionAccepted, Status: true, Reason: gwv1.RouteReasonAccepted},
		},
	}}
	got := routeParents([]gwv1.RouteParentStatus{other, stale}, ours, "github.com/vanchonlee/pingora-gateway", 7)
	if len(got) != 2 || got[0].ControllerName != "example.com/other" || got[1].ParentRef.Name != "edge" {
		t.Fatalf("parents %+v", got)
	}
	if c := cond(got[1].Conditions, "Accepted"); c.Status != metav1.ConditionTrue || c.ObservedGeneration != 7 {
		t.Errorf("Accepted %+v", c)
	}
	// Recomputing gives an equal result, so nothing is written again.
	again := routeParents(got, ours, "github.com/vanchonlee/pingora-gateway", 7)
	if !equalParents(got, again) {
		t.Errorf("not stable:\n%+v\n%+v", got, again)
	}
}

func equalParents(a, b []gwv1.RouteParentStatus) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ControllerName != b[i].ControllerName || len(a[i].Conditions) != len(b[i].Conditions) {
			return false
		}
		for j := range a[i].Conditions {
			x, y := a[i].Conditions[j], b[i].Conditions[j]
			if x.Type != y.Type || x.Status != y.Status || x.Reason != y.Reason || !x.LastTransitionTime.Equal(&y.LastTransitionTime) {
				return false
			}
		}
	}
	return true
}

func TestRouteParentsDoNotChangeExistingStatus(t *testing.T) {
	ref := gwv1.ParentReference{Name: "edge"}
	stale := []compile.ParentStatus{{ParentRef: ref, Conditions: []compile.RouteCondition{
		{Type: gwv1.RouteConditionResolvedRefs, Status: false, Reason: gwv1.RouteReasonBackendNotFound},
	}}}
	existing := routeParents(nil, stale, "github.com/vanchonlee/pingora-gateway", 1)

	fixed := []compile.ParentStatus{{ParentRef: ref, Conditions: []compile.RouteCondition{
		{Type: gwv1.RouteConditionResolvedRefs, Status: true, Reason: gwv1.RouteReasonResolvedRefs},
	}}}
	got := routeParents(existing, fixed, "github.com/vanchonlee/pingora-gateway", 2)
	if c := cond(existing[0].Conditions, "ResolvedRefs"); c.Status != metav1.ConditionFalse || c.ObservedGeneration != 1 {
		t.Errorf("existing status was changed: %+v", c)
	}
	if c := cond(got[0].Conditions, "ResolvedRefs"); c.Status != metav1.ConditionTrue || c.ObservedGeneration != 2 {
		t.Errorf("new status: %+v", c)
	}
}

func TestGatewayWithSomeInvalidListenersIsAcceptedWithReason(t *testing.T) {
	gw := testGateway(
		gwv1.Listener{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType},
		gwv1.Listener{Name: "invalid", Port: 1111, Protocol: "INVALID"},
	)
	st := gatewayStatus(gw, compile.Compile(compile.Input{Gateway: gw}), nil, nil)
	if c := cond(st.Conditions, "Accepted"); c.Status != metav1.ConditionTrue || c.Reason != "ListenersNotValid" {
		t.Errorf("Accepted %+v", c)
	}
	if c := cond(st.Listeners[1].Conditions, "Accepted"); c.Status != metav1.ConditionFalse || c.Reason != "UnsupportedProtocol" {
		t.Errorf("listener Accepted %+v", c)
	}
}

func TestTerminatingTLSListenerWithoutCertsIsNotServed(t *testing.T) {
	gw := testGateway(gwv1.Listener{Name: "tls", Port: 443, Protocol: gwv1.TLSProtocolType})
	st := gatewayStatus(gw, compile.Compile(compile.Input{Gateway: gw}), nil, nil)
	l := st.Listeners[0]
	if c := cond(l.Conditions, "ResolvedRefs"); c.Status != metav1.ConditionFalse || c.Reason != "InvalidCertificateRef" {
		t.Errorf("ResolvedRefs %+v", c)
	}
	if c := cond(l.Conditions, "Programmed"); c.Status != metav1.ConditionFalse {
		t.Errorf("Programmed %+v", c)
	}
	if len(l.SupportedKinds) != 1 || l.SupportedKinds[0].Kind != "TLSRoute" {
		t.Errorf("supported kinds %v", l.SupportedKinds)
	}
}
