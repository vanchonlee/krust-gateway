package xdsauth

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var caKey = types.NamespacedName{Namespace: "pingora-gateway-system", Name: "gw-xds-ca"}

func scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCreatesTheCAOnceAndReusesIt(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	first, err := LoadOrCreateCA(context.Background(), c, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var s corev1.Secret
	if err := c.Get(context.Background(), caKey, &s); err != nil {
		t.Fatalf("CA secret not created: %v", err)
	}
	if s.Type != corev1.SecretTypeOpaque {
		t.Errorf("type %q: a TLS Secret would be visible to listeners", s.Type)
	}
	again, err := LoadOrCreateCA(context.Background(), c, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Cert.Equal(first.Cert) {
		t.Error("a second start made a new CA")
	}
}

// A replica that loses the race to create the Secret uses the winner's CA.
func TestLosingTheCreateRaceReadsTheWinner(t *testing.T) {
	certPEM, keyPEM, err := NewCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	winner := &corev1.Secret{Data: map[string][]byte{CACertKey: certPEM, CAKeyKey: keyPEM}}
	winner.Namespace, winner.Name = caKey.Namespace, caKey.Name
	created := false
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if !created {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			created = true
			if err := c.Create(ctx, winner.DeepCopy()); err != nil {
				return err
			}
			return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, obj.GetName())
		},
	}).Build()
	ca, err := LoadOrCreateCA(context.Background(), c, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca.PEM) != string(certPEM) {
		t.Error("did not use the CA that won the race")
	}
}

func TestRefusesABrokenCASecret(t *testing.T) {
	certPEM, _, err := NewCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := NewCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]map[string][]byte{
		"empty":        {},
		"key mismatch": {CACertKey: certPEM, CAKeyKey: otherKey},
		"garbage cert": {CACertKey: []byte("x"), CAKeyKey: otherKey},
		"missing key":  {CACertKey: certPEM},
	} {
		s := &corev1.Secret{Data: data}
		s.Namespace, s.Name = caKey.Namespace, caKey.Name
		c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(s).Build()
		if _, err := LoadOrCreateCA(context.Background(), c, caKey); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServerCertificateChainsToTheCAForTheAddressHost(t *testing.T) {
	ca := newTestCA(t)
	name, err := ServerName("https://pingora-gateway-controller.pingora-gateway-system:18000")
	if err != nil || name != "pingora-gateway-controller.pingora-gateway-system" {
		t.Fatalf("server name %q, %v", name, err)
	}
	for _, bad := range []string{"http://gw-controller:18000", "gw-controller:18000", "https://:18000"} {
		if _, err := ServerName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}

	for _, host := range []string{name, "127.0.0.1"} {
		cfg, err := ServerTLS(ca, host)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := cfg.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca.Cert)
		opts := x509.VerifyOptions{DNSName: host, Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if _, err := cert.Leaf.Verify(opts); err != nil {
			t.Errorf("%s: %v", host, err)
		}
		opts.DNSName = "gw-controller.elsewhere"
		if _, err := cert.Leaf.Verify(opts); err == nil {
			t.Errorf("%s: certificate also valid for another name", host)
		}
	}
}

func TestServerCertificateIsRenewedBeforeItExpires(t *testing.T) {
	now := time.Now()
	is := &issuer{ca: newTestCA(t), name: "xds", now: func() time.Time { return now }}
	first, err := is.certificate()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := is.certificate(); again != first {
		t.Error("reissued while still fresh")
	}
	now = now.Add(serverRenewAt)
	renewed, err := is.certificate()
	if err != nil {
		t.Fatal(err)
	}
	if renewed == first || !renewed.Leaf.NotAfter.After(first.Leaf.NotAfter) {
		t.Error("not renewed after two thirds of its life")
	}
}

func newTestCA(t *testing.T) *CA {
	t.Helper()
	certPEM, keyPEM, err := NewCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}
