// Package xdsauth secures the xDS channel between proxies and the
// controller, which carries listener private keys:
//
//   - TLS, with a server certificate signed by a CA the controller keeps in a
//     Secret of its own namespace. Proxies are given the CA certificate and
//     trust nothing else for xDS, so a proxy sends its token only to the real
//     controller.
//   - Each stream must carry the bearer token of a ServiceAccount, checked
//     with TokenReview for one audience, and every request on it may only
//     name the node ID of the Gateway that ServiceAccount serves.
package xdsauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Keys of the CA Secret.
const (
	CACertKey = "ca.crt"
	CAKeyKey  = "ca.key"
)

const (
	caValidity = 10 * 365 * 24 * time.Hour
	// Server certificates are issued in memory and replaced well before they
	// expire, so they can be short-lived.
	serverValidity = 90 * 24 * time.Hour
	serverRenewAt  = serverValidity * 2 / 3
)

// CA signs the xDS server certificate.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	// PEM is the certificate, as handed to proxies.
	PEM []byte
}

// LoadOrCreateCA reads the CA from the Secret key, and creates the Secret
// with a new CA when there is none. Replicas starting at the same time agree
// on one CA: a replica that loses the race to create the Secret reads the one
// that won.
func LoadOrCreateCA(ctx context.Context, c client.Client, key types.NamespacedName) (*CA, error) {
	var s corev1.Secret
	err := c.Get(ctx, key, &s)
	if apierrors.IsNotFound(err) {
		certPEM, keyPEM, genErr := NewCA(time.Now())
		if genErr != nil {
			return nil, genErr
		}
		s = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: key.Namespace,
				Name:      key.Name,
				Labels:    map[string]string{"app.kubernetes.io/name": "gw-controller"},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{CACertKey: certPEM, CAKeyKey: keyPEM},
		}
		err = c.Create(ctx, &s)
		if apierrors.IsAlreadyExists(err) {
			err = c.Get(ctx, key, &s)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("xDS CA secret %s: %w", key, err)
	}
	ca, err := ParseCA(s.Data[CACertKey], s.Data[CAKeyKey])
	if err != nil {
		return nil, fmt.Errorf("xDS CA secret %s: %w", key, err)
	}
	return ca, nil
}

// NewCA returns a new self-signed CA certificate and its key, both PEM.
func NewCA(now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pingora-gw xDS CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// ParseCA reads a CA certificate and its PKCS#8 ECDSA key from PEM.
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New(CACertKey + " holds no PEM certificate")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", CACertKey, err)
	}
	if !cert.IsCA {
		return nil, errors.New(CACertKey + " is not a CA certificate")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New(CAKeyKey + " holds no PEM key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", CAKeyKey, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New(CAKeyKey + " is not an ECDSA key")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New(CAKeyKey + " does not match " + CACertKey)
	}
	return &CA{Cert: cert, Key: key, PEM: pem.EncodeToMemory(cb)}, nil
}

// ServerName is the name proxies check the server certificate against: the
// host of the address they are given, e.g. "pingora-gateway-controller.pingora-gateway-system" for
// "https://pingora-gateway-controller.pingora-gateway-system:18000".
func ServerName(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", fmt.Errorf("xDS address %q: %w", address, err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return "", fmt.Errorf("xDS address %q: want https://<host>:<port>", address)
	}
	return u.Hostname(), nil
}

// ServerTLS returns the TLS configuration of the xDS server: a certificate
// for name (a DNS name or an IP address), signed by ca, issued again in
// memory before it expires.
func ServerTLS(ca *CA, name string) (*tls.Config, error) {
	is := &issuer{ca: ca, name: name, now: time.Now}
	if _, err := is.certificate(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return is.certificate() },
	}, nil
}

type issuer struct {
	ca   *CA
	name string
	now  func() time.Time

	mu      sync.Mutex
	cert    *tls.Certificate
	renewAt time.Time
}

func (is *issuer) certificate() (*tls.Certificate, error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	now := is.now()
	if is.cert != nil && now.Before(is.renewAt) {
		return is.cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: is.name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(serverValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(is.name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{is.name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, is.ca.Cert, &key.PublicKey, is.ca.Key)
	if err != nil {
		return nil, fmt.Errorf("issuing the xDS server certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	is.cert = &tls.Certificate{Certificate: [][]byte{der, is.ca.Cert.Raw}, PrivateKey: key, Leaf: leaf}
	is.renewAt = now.Add(serverRenewAt)
	return is.cert, nil
}

func serialNumber() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}
