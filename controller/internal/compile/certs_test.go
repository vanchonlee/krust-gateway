package compile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// selfSigned returns a PEM certificate and key for the given DNS names.
func selfSigned(t testing.TB, names ...string) (chain, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func tlsSecret(t testing.TB, nsName string, dnsNames ...string) *corev1.Secret {
	ns, name, _ := strings.Cut(nsName, "/")
	if len(dnsNames) == 0 {
		dnsNames = []string{name + ".example.com"}
	}
	chain, key := selfSigned(t, dnsNames...)
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: chain, corev1.TLSPrivateKeyKey: key},
	}
}

func secretMap(ss ...*corev1.Secret) map[types.NamespacedName]*corev1.Secret {
	m := map[types.NamespacedName]*corev1.Secret{}
	for _, s := range ss {
		m[types.NamespacedName{Namespace: s.Namespace, Name: s.Name}] = s
	}
	return m
}

// testSecrets holds a valid certificate for every Secret the tests name.
var testSecrets = func() map[types.NamespacedName]*corev1.Secret {
	var ss []*corev1.Secret
	for _, n := range []string{"web/a-cert", "web/b-cert", "web/a", "web/b", "web/c", "web/own", "web/x", "web/y",
		"other/shared", "certs/shared"} {
		ss = append(ss, tlsSecret(&testing.T{}, n))
	}
	return secretMap(ss...)
}()

func TestCertificateSecretsMustExistAndParse(t *testing.T) {
	good := tlsSecret(t, "web/good", "b.example.com", "a.example.com")
	malformed := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "malformed"},
		Data:       map[string][]byte{corev1.TLSCertKey: []byte("Hello world\n"), corev1.TLSPrivateKeyKey: []byte("Hello world\n")},
	}
	got := Listeners(gateway(
		https("good", 443, "a.example.com", secret("good")),
		https("missing", 8443, "", secret("nope")),
		https("malformed", 9443, "", secret("malformed")),
	), nil, Grants{}, secretMap(good, malformed))

	if len(got.Listeners) != 1 || len(got.Certs) != 1 {
		t.Fatalf("listeners %v certs %d", got.Listeners, len(got.Certs))
	}
	c := got.Certs[0]
	if c.Name != "web/good" || strings.Join(c.DnsNames, ",") != "a.example.com,b.example.com" || len(c.PrivateKeyPem) == 0 {
		t.Errorf("cert %s %v", c.Name, c.DnsNames)
	}
	for _, st := range got.Statuses[1:] {
		if !st.Attachable || st.Served {
			t.Errorf("listener %s: attachable=%v served=%v", st.Name, st.Attachable, st.Served)
		}
		if len(st.Problems) != 1 || st.Problems[0].Reason != gwv1.ListenerReasonInvalidCertificateRef {
			t.Errorf("listener %s: problems %v", st.Name, st.Problems)
		}
	}
}

func TestRoutesCountOnListenersWithUnresolvedCertificates(t *testing.T) {
	out := compile([]gwv1.Listener{https("tls", 443, "", secret("does-not-exist"))}, httpRoute("r"))
	if n := out.ListenerStatuses[0].AttachedRoutes; n != 1 {
		t.Errorf("attachedRoutes = %d, want 1", n)
	}
	if len(out.HTTPRouteTables) != 0 || len(out.Listeners) != 0 {
		t.Errorf("unserved listener produced %v %v", out.Listeners, out.HTTPRouteTables)
	}
	ps := out.HTTPRouteStatuses[types.NamespacedName{Namespace: "web", Name: "r"}]
	if len(ps) != 1 || !ps[0].Conditions[0].Status {
		t.Errorf("route status %+v", ps)
	}
}
