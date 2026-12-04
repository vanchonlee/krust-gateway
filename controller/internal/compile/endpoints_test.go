package compile

import (
	"testing"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func TestEndpointSetsFollowThePortName(t *testing.T) {
	svcs := services(service("web", "svc",
		corev1.ServicePort{Name: "http", Port: 80},
		corev1.ServicePort{Name: "admin", Port: 9000},
	))
	slice := func(name string, eps ...discoveryv1.Endpoint) *discoveryv1.EndpointSlice {
		return &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Namespace: "web", Name: name, Labels: map[string]string{discoveryv1.LabelServiceName: "svc"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Name: ptr("http"), Port: ptr(int32(8080))}, {Name: ptr("admin"), Port: ptr(int32(9090))}},
			Endpoints:   eps,
		}
	}
	got := EndpointSets(
		[]*gwv1alpha1.Backend{{Name: "web/svc:80"}, {Name: "web/gone:80"}},
		svcs,
		[]*discoveryv1.EndpointSlice{
			slice("a", discoveryv1.Endpoint{Addresses: []string{"10.0.0.2"}},
				discoveryv1.Endpoint{Addresses: []string{"10.0.0.3"}, Conditions: discoveryv1.EndpointConditions{
					Ready: ptr(false), Serving: ptr(true), Terminating: ptr(true)}}),
			// The same pod listed again while it moves between slices.
			slice("b", discoveryv1.Endpoint{Addresses: []string{"10.0.0.1"}, Zone: ptr("z1")},
				discoveryv1.Endpoint{Addresses: []string{"10.0.0.2"}}),
		},
	)
	want := []*gwv1alpha1.EndpointSet{
		{Name: "web/svc:80", Endpoints: []*gwv1alpha1.Endpoint{
			{Address: "10.0.0.1", Port: 8080, Ready: true, Serving: true, Zone: "z1"},
			{Address: "10.0.0.2", Port: 8080, Ready: true, Serving: true},
			{Address: "10.0.0.3", Port: 8080, Serving: true, Terminating: true},
		}},
		{Name: "web/gone:80"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if !proto.Equal(got[i], want[i]) {
			t.Errorf("set %d\n got %v\nwant %v", i, got[i], want[i])
		}
	}
}
