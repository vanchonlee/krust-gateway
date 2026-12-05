package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/vanchonlee/pingora-gateway/controller/internal/xds"
)

func availableSince(d time.Duration) *appsv1.Deployment {
	return &appsv1.Deployment{Status: appsv1.DeploymentStatus{
		AvailableReplicas: 1,
		Conditions: []appsv1.DeploymentCondition{{
			Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(time.Now().Add(-d)),
		}},
	}}
}

func proxyService(ports ...corev1.ServicePort) *corev1.Service {
	return &corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Ports: ports}}
}

func TestReachable(t *testing.T) {
	refused := errors.New("refused")
	tcp := corev1.ServicePort{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}
	udp := corev1.ServicePort{Name: "dns", Port: 53, Protocol: corev1.ProtocolUDP}
	programmed := testGateway()
	programmed.Status.Conditions = []metav1.Condition{{Type: string(gwv1.GatewayConditionProgrammed), Status: metav1.ConditionTrue}}

	for _, tc := range []struct {
		name  string
		reach func(context.Context, string) error
		gw    *gwv1.Gateway
		dep   *appsv1.Deployment
		svc   *corev1.Service
		want  bool
		dials []string
	}{
		{name: "no check", gw: testGateway(), dep: availableSince(0), svc: proxyService(tcp), want: true},
		{name: "reached", reach: nil, gw: testGateway(), dep: availableSince(0), svc: proxyService(udp, tcp), want: true,
			dials: []string{"10.96.0.10:80"}},
		{name: "not reached yet", reach: func(context.Context, string) error { return refused },
			gw: testGateway(), dep: availableSince(time.Second), svc: proxyService(tcp), want: false,
			dials: []string{"10.96.0.10:80"}},
		{name: "given up", reach: func(context.Context, string) error { return refused },
			gw: testGateway(), dep: availableSince(time.Minute), svc: proxyService(tcp), want: true},
		{name: "already programmed", reach: func(context.Context, string) error { return refused },
			gw: programmed, dep: availableSince(0), svc: proxyService(tcp), want: true},
		{name: "udp only", reach: func(context.Context, string) error { return refused },
			gw: testGateway(), dep: availableSince(0), svc: proxyService(udp), want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dials []string
			r := &Reconciler{}
			if tc.reach != nil || tc.dials != nil {
				r.Reach = func(ctx context.Context, address string) error {
					dials = append(dials, address)
					if tc.reach != nil {
						return tc.reach(ctx, address)
					}
					return nil
				}
			}
			if got := r.reachable(context.Background(), tc.gw, tc.dep, tc.svc); got != tc.want {
				t.Errorf("reachable = %v, want %v", got, tc.want)
			}
			if len(dials) != len(tc.dials) || (len(dials) > 0 && dials[0] != tc.dials[0]) {
				t.Errorf("dialed %v, want %v", dials, tc.dials)
			}
		})
	}
}

// A Gateway whose proxy is available but not reachable through its Service
// stays Pending, and is checked again on a timer until it is reachable.
func TestProgrammedOnceReachable(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gwv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	class := &gwv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "pingora"}, Spec: gwv1.GatewayClassSpec{ControllerName: "example.com/gw"}}
	gw := &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", Generation: 1},
		Spec: gwv1.GatewaySpec{GatewayClassName: "pingora", Listeners: []gwv1.Listener{
			{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType},
		}},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(class, gw).
		WithStatusSubresource(&gwv1.GatewayClass{}, &gwv1.Gateway{}, &appsv1.Deployment{}).Build()
	reachErr := errors.New("i/o timeout")
	var dialed []string
	r := &Reconciler{
		Client: c, Cache: xds.NewGatewayCache(), ControllerName: "example.com/gw", ProxyImage: "proxy:test",
		Reach: func(_ context.Context, address string) error {
			dialed = append(dialed, address)
			return reachErr
		},
	}
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}

	// The proxy comes up: the Deployment is available, the Service has a
	// cluster IP.
	key := types.NamespacedName{Namespace: "web", Name: "pingora-edge"}
	var dep appsv1.Deployment
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatal(err)
	}
	dep.Status = availableSince(time.Second).Status
	if err := c.Status().Update(ctx, &dep); err != nil {
		t.Fatal(err)
	}
	var svc corev1.Service
	if err := c.Get(ctx, key, &svc); err != nil {
		t.Fatal(err)
	}
	svc.Spec.ClusterIP = "10.96.0.20"
	if err := c.Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}

	programmed := func() metav1.Condition {
		var got gwv1.Gateway
		if err := c.Get(ctx, client.ObjectKeyFromObject(gw), &got); err != nil {
			t.Fatal(err)
		}
		return cond(got.Status.Conditions, string(gwv1.GatewayConditionProgrammed))
	}

	res, err := r.Reconcile(ctx, reconcile.Request{})
	if err != nil {
		t.Fatal(err)
	}
	if c := programmed(); c.Status != metav1.ConditionFalse || c.Reason != string(gwv1.GatewayReasonPending) {
		t.Errorf("unreachable proxy: Programmed %s/%s, want False/Pending", c.Status, c.Reason)
	}
	if res.RequeueAfter != reachRetry {
		t.Errorf("unreachable proxy: requeue after %v, want %v", res.RequeueAfter, reachRetry)
	}
	if len(dialed) == 0 || dialed[len(dialed)-1] != "10.96.0.20:80" {
		t.Errorf("dialed %v, want 10.96.0.20:80", dialed)
	}

	reachErr = nil
	res, err = r.Reconcile(ctx, reconcile.Request{})
	if err != nil {
		t.Fatal(err)
	}
	if c := programmed(); c.Status != metav1.ConditionTrue {
		t.Errorf("reachable proxy: Programmed %s/%s, want True", c.Status, c.Reason)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("reachable proxy: requeue after %v, want none", res.RequeueAfter)
	}

	// Once Programmed, it is not checked again.
	n := len(dialed)
	reachErr = errors.New("refused")
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if len(dialed) != n {
		t.Errorf("checked a Programmed Gateway again")
	}
	if c := programmed(); c.Status != metav1.ConditionTrue {
		t.Errorf("programmed Gateway went %s/%s", c.Status, c.Reason)
	}
}
