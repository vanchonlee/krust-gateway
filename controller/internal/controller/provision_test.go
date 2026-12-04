package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func provisioned(t *testing.T, ca []byte) (*corev1.ServiceAccount, *appsv1.Deployment) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gwv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	gw := &gwv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", UID: "uid-1"}}
	r := &Reconciler{
		Client:      fake.NewClientBuilder().WithScheme(scheme).WithObjects(gw).Build(),
		ProxyImage:  "proxy:test",
		XDSAddress:  "https://pingora-gateway-controller.pingora-gateway-system:18000",
		XDSCA:       ca,
		XDSAudience: "gw-xds",

		ProxyPullSecrets: []string{"ghcr"},
		ProxyReplicas:    2,
	}
	listeners := []*gwv1alpha1.Listener{{Name: "http", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}}
	dep, _, err := r.provision(context.Background(), gw, listeners, nil, r.defaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	var sa corev1.ServiceAccount
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: "web", Name: "pingora-edge"}, &sa); err != nil {
		t.Fatalf("proxy ServiceAccount: %v", err)
	}
	return &sa, dep
}

func env(c corev1.Container, name string) (string, bool) {
	for _, e := range c.Env {
		if e.Name == name {
			return e.Value, true
		}
	}
	return "", false
}

func TestProxyRunsAsItsGatewayServiceAccountWithAnXDSToken(t *testing.T) {
	sa, dep := provisioned(t, []byte("CA PEM"))
	if len(sa.OwnerReferences) != 1 || sa.OwnerReferences[0].Name != "edge" {
		t.Errorf("ServiceAccount owners %v, want the Gateway", sa.OwnerReferences)
	}
	if sa.Labels["app.kubernetes.io/name"] != "gw-proxy" {
		t.Errorf("ServiceAccount labels %v: the manager caches only labelled ones", sa.Labels)
	}
	spec := dep.Spec.Template.Spec
	if spec.ServiceAccountName != ProxyName("edge") {
		t.Errorf("serviceAccountName %q", spec.ServiceAccountName)
	}
	if len(spec.ImagePullSecrets) != 1 || spec.ImagePullSecrets[0].Name != "ghcr" {
		t.Errorf("imagePullSecrets %v", spec.ImagePullSecrets)
	}
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Error("the proxy must not get an API token")
	}
	if len(spec.Volumes) != 1 || spec.Volumes[0].Projected == nil {
		t.Fatalf("volumes %+v", spec.Volumes)
	}
	tok := spec.Volumes[0].Projected.Sources[0].ServiceAccountToken
	if tok == nil || tok.Audience != "gw-xds" || tok.ExpirationSeconds == nil || *tok.ExpirationSeconds != xdsTokenSeconds {
		t.Errorf("token projection %+v", tok)
	}
	c := spec.Containers[0]
	if len(c.VolumeMounts) != 1 || c.VolumeMounts[0].MountPath != xdsTokenDir || !c.VolumeMounts[0].ReadOnly {
		t.Errorf("mounts %+v", c.VolumeMounts)
	}
	if v, _ := env(c, "GW_XDS_TOKEN_FILE"); v != xdsTokenDir+"/token" {
		t.Errorf("GW_XDS_TOKEN_FILE %q", v)
	}
	if v, _ := env(c, "GW_XDS_CA"); v != "CA PEM" {
		t.Errorf("GW_XDS_CA %q", v)
	}
	if v, _ := env(c, "GW_XDS_ADDRESS"); v != "https://pingora-gateway-controller.pingora-gateway-system:18000" {
		t.Errorf("GW_XDS_ADDRESS %q", v)
	}
}

func TestInsecureXDSGivesNoToken(t *testing.T) {
	_, dep := provisioned(t, nil)
	spec := dep.Spec.Template.Spec
	if len(spec.Volumes) != 0 || len(spec.Containers[0].VolumeMounts) != 0 {
		t.Errorf("token volume without xDS authentication: %+v", spec.Volumes)
	}
	for _, name := range []string{"GW_XDS_TOKEN_FILE", "GW_XDS_CA"} {
		if _, ok := env(spec.Containers[0], name); ok {
			t.Errorf("%s set without xDS authentication", name)
		}
	}
	if spec.ServiceAccountName != ProxyName("edge") {
		t.Errorf("serviceAccountName %q", spec.ServiceAccountName)
	}
}

func TestL4ListenersGetTheirProtocols(t *testing.T) {
	udp := &gwv1alpha1.Listener{Name: "53", Port: 53, Protocol: gwv1alpha1.Protocol_PROTOCOL_UDP}
	tcp := &gwv1alpha1.Listener{Name: "5432", Port: 5432, Protocol: gwv1alpha1.Protocol_PROTOCOL_TCP}
	tls := &gwv1alpha1.Listener{Name: "8443", Port: 8443, Protocol: gwv1alpha1.Protocol_PROTOCOL_TLS}
	if got := listenArg([]*gwv1alpha1.Listener{udp, tcp, tls}); got != "53/udp,5432/tcp,8443/tls" {
		t.Errorf("GW_LISTEN_PORTS %q", got)
	}
	if portProtocol(udp) != corev1.ProtocolUDP || portProtocol(tcp) != corev1.ProtocolTCP {
		t.Error("port protocols")
	}
}

func TestProxiesSurviveRolloutsAndDisruptions(t *testing.T) {
	_, dep := provisioned(t, nil)
	if *dep.Spec.Replicas != 2 {
		t.Errorf("replicas %d", *dep.Spec.Replicas)
	}
	ru := dep.Spec.Strategy.RollingUpdate
	if ru == nil || ru.MaxUnavailable.IntValue() != 0 || ru.MaxSurge.IntValue() != 1 {
		t.Errorf("rollout %+v: must never lower the serving proxies", ru)
	}
	spec := dep.Spec.Template.Spec
	if *spec.TerminationGracePeriodSeconds <= proxyDrainSeconds+proxyGraceSeconds {
		t.Errorf("termination grace %d leaves no room for drain and grace", *spec.TerminationGracePeriodSeconds)
	}
	c := spec.Containers[0]
	if v, _ := env(c, "GW_DRAIN_SECONDS"); v != "5" {
		t.Errorf("GW_DRAIN_SECONDS %q", v)
	}
	if v, _ := env(c, "GW_GRACE_SECONDS"); v != "15" {
		t.Errorf("GW_GRACE_SECONDS %q", v)
	}
	if len(spec.TopologySpreadConstraints) != 2 || spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.ScheduleAnyway {
		t.Errorf("spread %+v", spec.TopologySpreadConstraints)
	}
}

func TestEachGatewayGetsAPodDisruptionBudget(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gwv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	gw := &gwv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", UID: "uid-1"}}
	r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(gw).Build(), ProxyImage: "proxy:test"}
	listeners := []*gwv1alpha1.Listener{{Name: "http", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}}
	dep, _, err := r.provision(context.Background(), gw, listeners, nil, r.defaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if *dep.Spec.Replicas != 1 {
		t.Errorf("replicas unset: want 1, got %d", *dep.Spec.Replicas)
	}
	var pdb policyv1.PodDisruptionBudget
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: "web", Name: "pingora-edge"}, &pdb); err != nil {
		t.Fatal(err)
	}
	if pdb.Spec.MaxUnavailable.IntValue() != 1 || pdb.Spec.Selector.MatchLabels[gatewayLabel] != "edge" {
		t.Errorf("pdb %+v", pdb.Spec)
	}
	if len(pdb.OwnerReferences) != 1 || pdb.OwnerReferences[0].Name != "edge" {
		t.Errorf("pdb owners %v", pdb.OwnerReferences)
	}
}
