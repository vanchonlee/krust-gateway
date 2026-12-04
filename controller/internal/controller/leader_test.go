package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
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

// A follower serves xDS like the leader but writes nothing; once it leads
// it writes proxies and status.
func TestOnlyTheLeaderWrites(t *testing.T) {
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
		WithStatusSubresource(&gwv1.GatewayClass{}, &gwv1.Gateway{}).Build()
	leader := false
	r := &Reconciler{
		Client: c, Cache: xds.NewGatewayCache(), ControllerName: "example.com/gw", ProxyImage: "proxy:test",
		Leading: func() bool { return leader },
	}
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	listeners, err := r.Cache.Resources("web/edge", xds.ListenerType)
	if err != nil || len(listeners) != 1 {
		t.Fatalf("follower serves %d listeners (%v), want 1", len(listeners), err)
	}
	var dep appsv1.Deployment
	if err := c.Get(ctx, types.NamespacedName{Namespace: "web", Name: "pingora-edge"}, &dep); err == nil {
		t.Error("follower created the proxy Deployment")
	}
	for _, obj := range []client.Object{&gwv1.Gateway{}, &gwv1.GatewayClass{}} {
		key := client.ObjectKeyFromObject(gw)
		if _, ok := obj.(*gwv1.GatewayClass); ok {
			key = client.ObjectKeyFromObject(class)
		}
		if err := c.Get(ctx, key, obj); err != nil {
			t.Fatal(err)
		}
		if conds := conditionsOf(obj); len(conds) != 0 {
			t.Errorf("follower wrote %T status %v", obj, conds)
		}
	}

	leader = true
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "web", Name: "pingora-edge"}, &dep); err != nil {
		t.Errorf("leader: %v", err)
	}
	var got gwv1.Gateway
	if err := c.Get(ctx, client.ObjectKeyFromObject(gw), &got); err != nil || len(got.Status.Conditions) == 0 {
		t.Errorf("leader wrote no Gateway status (%v)", err)
	}
}

func conditionsOf(obj client.Object) []metav1.Condition {
	switch o := obj.(type) {
	case *gwv1.Gateway:
		return o.Status.Conditions
	case *gwv1.GatewayClass:
		return o.Status.Conditions
	}
	return nil
}
