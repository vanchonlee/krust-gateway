package controller

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	fakediscovery "k8s.io/client-go/discovery/fake"
	k8stesting "k8s.io/client-go/testing"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
)

func discoveryOf(groups map[string][]string) *fakediscovery.FakeDiscovery {
	d := &fakediscovery.FakeDiscovery{Fake: &k8stesting.Fake{}}
	for gv, names := range groups {
		l := &metav1.APIResourceList{GroupVersion: gv}
		for _, n := range names {
			l.APIResources = append(l.APIResources, metav1.APIResource{Name: n})
		}
		d.Resources = append(d.Resources, l)
	}
	return d
}

func TestDetectKinds(t *testing.T) {
	// Gateway API v1.3 standard: no TLSRoute, ReferenceGrant only in v1beta1.
	v13 := discoveryOf(map[string][]string{
		"gateway.networking.k8s.io/v1":      {"gatewayclasses", "gateways", "httproutes", "grpcroutes"},
		"gateway.networking.k8s.io/v1beta1": {"gatewayclasses", "gateways", "httproutes", "referencegrants"},
	})
	k, err := DetectKinds(v13)
	if err != nil || k != (Kinds{GRPCRoute: true, ReferenceGrant: "v1beta1"}) {
		t.Errorf("v1.3: %+v, %v", k, err)
	}

	v17 := discoveryOf(map[string][]string{
		"gateway.networking.k8s.io/v1": {"gatewayclasses", "gateways", "listenersets", "httproutes", "grpcroutes", "tlsroutes",
			"tcproutes", "udproutes", "referencegrants"},
	})
	k, err = DetectKinds(v17)
	if err != nil || k != (Kinds{GRPCRoute: true, TLSRoute: true, TCPRoute: true, UDPRoute: true, ListenerSet: true, ReferenceGrant: "v1"}) {
		t.Errorf("v1.7: %+v, %v", k, err)
	}

	if _, err := DetectKinds(discoveryOf(nil)); err == nil {
		t.Error("no Gateway API at all should be an error")
	}
}

func TestWatchedFollowsKinds(t *testing.T) {
	has := func(k Kinds, want any) bool {
		for _, o := range k.watched() {
			switch o.(type) {
			case *gwv1.TLSRoute:
				if _, ok := want.(*gwv1.TLSRoute); ok {
					return true
				}
			case *gwv1beta1.ReferenceGrant:
				if _, ok := want.(*gwv1beta1.ReferenceGrant); ok {
					return true
				}
			}
		}
		return false
	}
	k := Kinds{ReferenceGrant: "v1beta1"}
	if has(k, &gwv1.TLSRoute{}) || !has(k, &gwv1beta1.ReferenceGrant{}) {
		t.Errorf("watched %T", k.watched())
	}
}

func TestCacheOptionsInNamespaces(t *testing.T) {
	k := Kinds{GRPCRoute: true, ListenerSet: true}
	whole := k.CacheOptions(nil, nil)
	if len(whole.DefaultNamespaces) != 0 || len(whole.ByObject) != 2 {
		t.Errorf("cluster-wide: %+v", whole)
	}

	opts := k.CacheOptions([]string{"bench"}, []string{"search"})
	if len(opts.DefaultNamespaces) != 2 {
		t.Errorf("default namespaces %v", opts.DefaultNamespaces)
	}
	for obj, by := range opts.ByObject {
		if _, ok := by.Namespaces["bench"]; !ok || len(by.Namespaces) != 1 {
			t.Errorf("%T read in %v, want only the gateway namespace", obj, by.Namespaces)
		}
		switch obj.(type) {
		case *corev1.Service, *discoveryv1.EndpointSlice:
			t.Errorf("%T should be read in backend namespaces too", obj)
		case *corev1.Secret:
			if by.Field == nil || by.Field.String() != "type=kubernetes.io/tls" {
				t.Errorf("secret field selector %v", by.Field)
			}
		}
	}
	var deployments, grpcRoutes int
	for obj := range opts.ByObject {
		switch obj.(type) {
		case *appsv1.Deployment:
			deployments++
		case *gwv1.GRPCRoute:
			grpcRoutes++
		}
	}
	if deployments != 1 || grpcRoutes != 1 {
		t.Errorf("Deployments and GRPCRoutes must be limited to the gateway namespace: %v", opts.ByObject)
	}
}
