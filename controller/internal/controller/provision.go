package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

const gatewayLabel = "gateway.networking.k8s.io/gateway-name"

// ProxyName is the name of the Deployment, Service and ServiceAccount that
// serve the Gateway of that name, in its namespace.
func ProxyName(gateway string) string {
	name := "pingora-" + gateway
	if len(name) > 63 {
		name = name[:63]
	}
	return strings.TrimRight(name, "-")
}

// gatewayLabelValue is the Gateway name as a label value, which may hold at
// most 63 characters: longer names are cut and given a hash suffix.
func gatewayLabelValue(name string) string {
	if len(name) <= 63 {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return strings.TrimRight(name[:54], "-.") + "-" + hex.EncodeToString(sum[:4])
}

// listenArg is the proxy's GW_LISTEN_PORTS value: the served ports in order,
// each followed by what it serves unless it is plain HTTP.
func listenArg(listeners []*gwv1alpha1.Listener) string {
	parts := make([]string, len(listeners))
	for i, l := range listeners {
		parts[i] = strconv.Itoa(int(l.Port))
		switch l.Protocol {
		case gwv1alpha1.Protocol_PROTOCOL_HTTPS:
			parts[i] += "/https"
		case gwv1alpha1.Protocol_PROTOCOL_TLS:
			parts[i] += "/tls"
		case gwv1alpha1.Protocol_PROTOCOL_TCP:
			parts[i] += "/tcp"
		case gwv1alpha1.Protocol_PROTOCOL_UDP:
			parts[i] += "/udp"
		}
	}
	return strings.Join(parts, ",")
}

// portProtocol is the Kubernetes protocol of a listener's port.
func portProtocol(l *gwv1alpha1.Listener) corev1.Protocol {
	if l.Protocol == gwv1alpha1.Protocol_PROTOCOL_UDP {
		return corev1.ProtocolUDP
	}
	return corev1.ProtocolTCP
}

// readinessPort is a TCP port the proxy opens once it has its first
// configuration: the first TCP listener port, else the metrics port, which
// the proxy serves unless a TCP listener takes it.
func readinessPort(listeners []*gwv1alpha1.Listener) int32 {
	for _, l := range listeners {
		if portProtocol(l) == corev1.ProtocolTCP {
			return int32(l.Port)
		}
	}
	return proxyMetricsPort
}

// proxyLabels go on every object made for a Gateway's proxies.
func proxyLabels(gw *gwv1.Gateway) map[string]string {
	return map[string]string{gatewayLabel: gatewayLabelValue(gw.Name), "app.kubernetes.io/name": "gw-proxy"}
}

// Where the proxy finds its xDS token, a projected ServiceAccount token
// for the xDS audience. The kubelet replaces it before it expires.
const (
	xdsTokenDir     = "/var/run/secrets/gw-xds"
	xdsTokenSeconds = 3600
)

// provision creates or updates the proxy ServiceAccount, Deployment and
// Service of a Gateway, listening on the served listeners' ports. All are
// owned by the Gateway, so they go away with it.
func (r *Reconciler) provision(ctx context.Context, gw *gwv1.Gateway, listeners []*gwv1alpha1.Listener) (*appsv1.Deployment, *corev1.Service, error) {
	name := ProxyName(gw.Name)
	labels := proxyLabels(gw)

	// The proxies' identity towards the xDS server: only a token of this
	// ServiceAccount may read this Gateway's configuration. It grants no
	// access to the Kubernetes API.
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, sa, func() error {
		sa.Labels = labels
		sa.AutomountServiceAccountToken = ptr(false)
		return controllerutil.SetControllerReference(gw, sa, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("serviceaccount %s/%s: %w", gw.Namespace, name, err)
	}

	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		dep.Labels = labels
		dep.Spec.Selector = &metav1.LabelSelector{MatchLabels: labels}
		dep.Spec.Template.Labels = labels
		// The usual scrape annotations, for Prometheus setups that read them.
		dep.Spec.Template.Annotations = map[string]string{
			"prometheus.io/scrape": "true",
			"prometheus.io/port":   strconv.Itoa(proxyMetricsPort),
			"prometheus.io/path":   "/metrics",
		}
		spec := &dep.Spec.Template.Spec
		spec.SecurityContext = &corev1.PodSecurityContext{
			RunAsNonRoot: ptr(true),
			// Lets the non-root proxy bind listener ports below 1024.
			Sysctls: []corev1.Sysctl{{Name: "net.ipv4.ip_unprivileged_port_start", Value: "0"}},
		}
		probe := &corev1.Probe{
			ProbeHandler:  corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(readinessPort(listeners))}},
			PeriodSeconds: 2,
		}
		c := corev1.Container{
			Name:            "proxy",
			Image:           r.ProxyImage,
			ImagePullPolicy: corev1.PullIfNotPresent,
			Env: []corev1.EnvVar{
				{Name: "GW_NODE_ID", Value: gw.Namespace + "/" + gw.Name},
				{Name: "GW_XDS_ADDRESS", Value: r.XDSAddress},
				{Name: "GW_LISTEN_PORTS", Value: listenArg(listeners)},
				{Name: "RUST_LOG", Value: "info"},
			},
			ReadinessProbe: probe,
			Resources:      r.ProxyResources,
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptr(false),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		}
		for _, l := range listeners {
			p := int32(l.Port)
			c.Ports = append(c.Ports, corev1.ContainerPort{Name: portName(p), ContainerPort: p, Protocol: portProtocol(l)})
		}
		c.Ports = append(c.Ports, corev1.ContainerPort{Name: "metrics", ContainerPort: proxyMetricsPort})
		spec.ServiceAccountName = name
		spec.AutomountServiceAccountToken = ptr(false)
		spec.Volumes = nil
		if r.XDSCA != nil {
			spec.Volumes = []corev1.Volume{{
				Name: "xds-token",
				VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
						Audience: r.XDSAudience, ExpirationSeconds: ptr(int64(xdsTokenSeconds)), Path: "token",
					}}},
				}},
			}}
			c.VolumeMounts = []corev1.VolumeMount{{Name: "xds-token", MountPath: xdsTokenDir, ReadOnly: true}}
			c.Env = append(c.Env,
				corev1.EnvVar{Name: "GW_XDS_TOKEN_FILE", Value: xdsTokenDir + "/token"},
				corev1.EnvVar{Name: "GW_XDS_CA", Value: string(r.XDSCA)},
			)
		}
		spec.Containers = []corev1.Container{c}
		spec.NodeSelector = r.ProxyNodeSelector
		spec.ImagePullSecrets = nil
		for _, name := range r.ProxyPullSecrets {
			spec.ImagePullSecrets = append(spec.ImagePullSecrets, corev1.LocalObjectReference{Name: name})
		}
		return controllerutil.SetControllerReference(gw, dep, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("deployment %s/%s: %w", gw.Namespace, name, err)
	}

	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		svc.Labels = labels
		svc.Spec.Selector = labels
		svc.Spec.Ports = nil
		for _, l := range listeners {
			p := int32(l.Port)
			svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{
				Name: portName(p), Port: p, TargetPort: intstr.FromInt32(p), Protocol: portProtocol(l),
			})
		}
		return controllerutil.SetControllerReference(gw, svc, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("service %s/%s: %w", gw.Namespace, name, err)
	}
	return dep, svc, nil
}

// proxyMetricsPort is where the proxy serves Prometheus /metrics, its
// GW_METRICS_PORT default. A listener on this port would clash with it.
const proxyMetricsPort = 9091

func portName(p int32) string { return "p" + strconv.Itoa(int(p)) }

func ptr[T any](v T) *T { return &v }
