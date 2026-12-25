package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/krust-gateway/controller/gen/gw/v1alpha1"
)

const gatewayLabel = "gateway.networking.k8s.io/gateway-name"

// ProxyName is the name of the Deployment, Service and ServiceAccount that
// serve the Gateway of that name, in its namespace.
func ProxyName(gateway string) string {
	name := "krust-" + gateway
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

// proxyLabels select a Gateway's proxies.
func proxyLabels(gw *gwv1.Gateway) map[string]string {
	return map[string]string{gatewayLabel: gatewayLabelValue(gw.Name), "app.kubernetes.io/name": "gw-proxy"}
}

// objectLabels go on every object made for a Gateway's proxies: the
// Gateway's spec.infrastructure.labels, then proxyLabels, which win.
func objectLabels(gw *gwv1.Gateway) map[string]string {
	out := map[string]string{}
	if gw.Spec.Infrastructure != nil {
		for k, v := range gw.Spec.Infrastructure.Labels {
			out[string(k)] = string(v)
		}
	}
	maps.Copy(out, proxyLabels(gw))
	return out
}

// objectAnnotations are the Gateway's spec.infrastructure.annotations, then
// extra, which win; nil when there are none.
func objectAnnotations(gw *gwv1.Gateway, extra map[string]string) map[string]string {
	out := map[string]string{}
	if gw.Spec.Infrastructure != nil {
		for k, v := range gw.Spec.Infrastructure.Annotations {
			out[string(k)] = string(v)
		}
	}
	maps.Copy(out, extra)
	if len(out) == 0 {
		return nil
	}
	return out
}

// Shutting a proxy pod down (see the proxy's shutdown module): it keeps
// accepting for proxyDrainSeconds after SIGTERM, while it leaves the
// Service's endpoints, then gives requests in flight proxyGraceSeconds.
// Kubernetes kills it only after terminationGracePeriodSeconds, which
// leaves room for both and for Pingora's runtimes to stop.
const (
	proxyDrainSeconds = 5
	proxyGraceSeconds = 15
	proxyTermination  = proxyDrainSeconds + proxyGraceSeconds + 10
)

// Where the proxy finds its xDS token, a projected ServiceAccount token
// for the xDS audience. The kubelet replaces it before it expires.
const (
	xdsTokenDir     = "/var/run/secrets/gw-xds"
	xdsTokenSeconds = 3600
)

// provision creates or updates the proxy ServiceAccount, Deployment,
// PodDisruptionBudget and Service of a Gateway, listening on the served listeners' ports. All are
// owned by the Gateway, so they go away with it. externalIPs are the
// Gateway's static addresses (see planAddresses).
//
// The Gateway's spec.infrastructure labels and annotations go on all three
// and on the proxy pods. Labels set by others are replaced; annotations are
// added to the ones already there (the Deployment controller keeps its own),
// so one removed from the Gateway stays until the object is recreated.
//
// settings are the controller's flags with the GatewayParameters of the
// Gateway's class and of the Gateway applied (see proxySettings).
func (r *Reconciler) provision(ctx context.Context, gw *gwv1.Gateway, listeners []*gwv1alpha1.Listener,
	externalIPs []string, settings proxySettings) (*appsv1.Deployment, *corev1.Service, error) {
	name := ProxyName(gw.Name)
	selector := proxyLabels(gw)
	labels := objectLabels(gw)
	annotations := objectAnnotations(gw, nil)

	// The proxies' identity towards the xDS server: only a token of this
	// ServiceAccount may read this Gateway's configuration. It grants no
	// access to the Kubernetes API.
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, sa, func() error {
		sa.Labels = labels
		sa.Annotations = withAnnotations(sa.Annotations, annotations)
		sa.AutomountServiceAccountToken = ptr(false)
		return controllerutil.SetControllerReference(gw, sa, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("serviceaccount %s/%s: %w", gw.Namespace, name, err)
	}

	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		dep.Labels = labels
		dep.Annotations = withAnnotations(dep.Annotations, annotations)
		// The selector cannot change once created, so it holds only the
		// labels the controller always sets.
		dep.Spec.Selector = &metav1.LabelSelector{MatchLabels: selector}
		dep.Spec.Replicas = ptr(max(settings.replicas, 1))
		// A new pod is ready before an old one stops: a rollout never
		// lowers the number of serving proxies.
		dep.Spec.Strategy = appsv1.DeploymentStrategy{
			Type: appsv1.RollingUpdateDeploymentStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxUnavailable: ptr(intstr.FromInt32(0)),
				MaxSurge:       ptr(intstr.FromInt32(1)),
			},
		}
		dep.Spec.Template.Labels = labels
		// The usual scrape annotations, for Prometheus setups that read them.
		dep.Spec.Template.Annotations = objectAnnotations(gw, map[string]string{
			"prometheus.io/scrape": "true",
			"prometheus.io/port":   strconv.Itoa(proxyMetricsPort),
			"prometheus.io/path":   "/metrics",
		})
		spec := &dep.Spec.Template.Spec
		spec.TerminationGracePeriodSeconds = ptr(int64(proxyTermination))
		// Spread over nodes and zones where the scheduler can, so that one
		// node going away does not take every proxy of a Gateway with it.
		spec.TopologySpreadConstraints = nil
		for _, key := range []string{corev1.LabelHostname, corev1.LabelTopologyZone} {
			spec.TopologySpreadConstraints = append(spec.TopologySpreadConstraints, corev1.TopologySpreadConstraint{
				MaxSkew: 1, TopologyKey: key, WhenUnsatisfiable: corev1.ScheduleAnyway,
				LabelSelector: &metav1.LabelSelector{MatchLabels: selector},
			})
		}
		// With the container's settings below, what the "restricted" Pod
		// Security Standard asks for.
		spec.SecurityContext = &corev1.PodSecurityContext{
			RunAsNonRoot:   ptr(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			// Lets the non-root proxy bind listener ports below 1024.
			Sysctls: []corev1.Sysctl{{Name: "net.ipv4.ip_unprivileged_port_start", Value: "0"}},
		}
		// The proxy opens every port once it has its first configuration.
		// The metrics port is open even on a Gateway with only UDP
		// listeners, and probing it opens no connection to a TCPRoute
		// backend. A TCP listener on that port serves it instead.
		probe := &corev1.Probe{
			ProbeHandler:  corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(proxyMetricsPort)}},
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
				{Name: "GW_DRAIN_SECONDS", Value: strconv.Itoa(proxyDrainSeconds)},
				{Name: "GW_GRACE_SECONDS", Value: strconv.Itoa(proxyGraceSeconds)},
			},
			ReadinessProbe: probe,
			Resources:      settings.resources,
			// The proxy's configuration and certificates arrive over xDS and
			// stay in memory. The only files it writes are WAF rules it
			// fetched, to a volume of their own (below).
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptr(false),
				ReadOnlyRootFilesystem:   ptr(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		}
		c.Env = append(c.Env, settings.pathEnv()...)
		c.Env = append(c.Env, settings.wafEnv()...)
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
		if settings.wafBundle != nil {
			spec.Volumes = append(spec.Volumes, corev1.Volume{
				Name: "waf-rules",
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
					SizeLimit: ptr(resource.MustParse(wafBundleSize)),
				}},
			})
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "waf-rules", MountPath: wafBundleDir})
		}
		spec.Containers = []corev1.Container{c}
		spec.NodeSelector = settings.nodeSelector
		spec.Tolerations = settings.tolerations
		spec.Affinity = settings.affinity
		spec.PriorityClassName = settings.priorityClassName
		spec.ImagePullSecrets = nil
		for _, name := range r.ProxyPullSecrets {
			spec.ImagePullSecrets = append(spec.ImagePullSecrets, corev1.LocalObjectReference{Name: name})
		}
		return controllerutil.SetControllerReference(gw, dep, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("deployment %s/%s: %w", gw.Namespace, name, err)
	}

	// Voluntary disruptions (node drains, cluster upgrades) take one proxy
	// at a time, and wait for its replacement to be ready.
	pdb := &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, pdb, func() error {
		pdb.Labels = labels
		pdb.Annotations = withAnnotations(pdb.Annotations, annotations)
		pdb.Spec.Selector = &metav1.LabelSelector{MatchLabels: selector}
		pdb.Spec.MinAvailable = nil
		pdb.Spec.MaxUnavailable = ptr(intstr.FromInt32(1))
		return controllerutil.SetControllerReference(gw, pdb, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("poddisruptionbudget %s/%s: %w", gw.Namespace, name, err)
	}

	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		svc.Labels = labels
		svc.Annotations = withAnnotations(withAnnotations(svc.Annotations, annotations), settings.serviceAnnotations)
		svc.Spec.Selector = selector
		svc.Spec.ExternalIPs = externalIPs
		setServiceType(&svc.Spec, settings)
		// Node ports already given keep their numbers: a port left at 0
		// would be given a new one on every update.
		nodePorts := map[string]int32{}
		for _, p := range svc.Spec.Ports {
			nodePorts[p.Name] = p.NodePort
		}
		svc.Spec.Ports = nil
		for _, l := range listeners {
			p := int32(l.Port)
			port := corev1.ServicePort{
				Name: portName(p), Port: p, TargetPort: intstr.FromInt32(p), Protocol: portProtocol(l),
			}
			if svc.Spec.Type != corev1.ServiceTypeClusterIP {
				port.NodePort = nodePorts[port.Name]
			}
			svc.Spec.Ports = append(svc.Spec.Ports, port)
		}
		return controllerutil.SetControllerReference(gw, svc, r.Scheme())
	}); err != nil {
		return nil, nil, fmt.Errorf("service %s/%s: %w", gw.Namespace, name, err)
	}
	return dep, svc, nil
}

// setServiceType sets the proxy Service's type and the fields only some
// types may carry.
func setServiceType(spec *corev1.ServiceSpec, s proxySettings) {
	spec.Type = s.serviceType
	spec.ExternalTrafficPolicy = ""
	if s.serviceType == corev1.ServiceTypeNodePort || s.serviceType == corev1.ServiceTypeLoadBalancer {
		spec.ExternalTrafficPolicy = s.externalTrafficPolicy
		if spec.ExternalTrafficPolicy == "" {
			spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyCluster
		}
	}
	if s.serviceType == corev1.ServiceTypeLoadBalancer {
		// Can only be set when the Service becomes a LoadBalancer; the API
		// server refuses a change later.
		if spec.LoadBalancerClass == nil {
			spec.LoadBalancerClass = s.loadBalancerClass
		}
	} else {
		spec.LoadBalancerClass = nil
		spec.AllocateLoadBalancerNodePorts = nil
	}
	// Only a LoadBalancer keeping client addresses has one.
	if s.serviceType != corev1.ServiceTypeLoadBalancer || spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
		spec.HealthCheckNodePort = 0
	}
}

// proxyMetricsPort is where the proxy serves Prometheus /metrics, its
// GW_METRICS_PORT default. A listener on this port would clash with it.
const proxyMetricsPort = 9091

// withAnnotations adds add to have, which may be nil.
func withAnnotations(have, add map[string]string) map[string]string {
	if len(add) == 0 {
		return have
	}
	if have == nil {
		have = map[string]string{}
	}
	maps.Copy(have, add)
	return have
}

func portName(p int32) string { return "p" + strconv.Itoa(int(p)) }

func ptr[T any](v T) *T { return &v }
