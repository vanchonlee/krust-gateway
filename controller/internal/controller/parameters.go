package controller

import (
	"fmt"
	"maps"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
)

// proxySettings is how a Gateway's proxies run: the controller's flags,
// then its class's GatewayParameters, then its own, each field by field.
type proxySettings struct {
	replicas          int32
	resources         corev1.ResourceRequirements
	nodeSelector      map[string]string
	tolerations       []corev1.Toleration
	affinity          *corev1.Affinity
	priorityClassName string

	serviceType           corev1.ServiceType
	serviceAnnotations    map[string]string
	externalTrafficPolicy corev1.ServiceExternalTrafficPolicy
	loadBalancerClass     *string

	// Unset: the proxy's defaults.
	escapedSlashes      paramsv1.PathEscapedSlashAction
	disableMergeSlashes *bool

	// waf: WAFPolicies apply (spec.waf is set).
	waf bool
}

// escapedSlashesWords are GW_ESCAPED_SLASHES for each action.
var escapedSlashesWords = map[paramsv1.PathEscapedSlashAction]string{
	paramsv1.EscapedSlashesKeepUnchanged:       "keep",
	paramsv1.EscapedSlashesRejectRequest:       "reject",
	paramsv1.EscapedSlashesUnescapeAndRedirect: "redirect",
	paramsv1.EscapedSlashesUnescapeAndForward:  "forward",
}

// pathEnv tells the proxy how to normalize paths, where parameters say.
func (s *proxySettings) pathEnv() []corev1.EnvVar {
	var env []corev1.EnvVar
	if word, ok := escapedSlashesWords[s.escapedSlashes]; ok {
		env = append(env, corev1.EnvVar{Name: "GW_ESCAPED_SLASHES", Value: word})
	}
	if s.disableMergeSlashes != nil {
		env = append(env, corev1.EnvVar{Name: "GW_MERGE_SLASHES", Value: strconv.FormatBool(!*s.disableMergeSlashes)})
	}
	return env
}

// defaultSettings are the controller's flags.
func (r *Reconciler) defaultSettings() proxySettings {
	return proxySettings{
		replicas:     max(r.ProxyReplicas, 1),
		resources:    r.ProxyResources,
		nodeSelector: r.ProxyNodeSelector,
		serviceType:  corev1.ServiceTypeClusterIP,
	}
}

// apply overrides the fields a GatewayParameters sets.
func (s *proxySettings) apply(p *paramsv1.GatewayParametersSpec) {
	if p == nil {
		return
	}
	if p.Replicas != nil {
		s.replicas = *p.Replicas
	}
	if p.Resources != nil {
		s.resources = *p.Resources
	}
	if p.NodeSelector != nil {
		s.nodeSelector = p.NodeSelector
	}
	if p.Tolerations != nil {
		s.tolerations = p.Tolerations
	}
	if p.Affinity != nil {
		s.affinity = p.Affinity
	}
	if p.PriorityClassName != "" {
		s.priorityClassName = p.PriorityClassName
	}
	if svc := p.Service; svc != nil {
		if svc.Type != nil {
			s.serviceType = *svc.Type
		}
		if svc.Annotations != nil {
			s.serviceAnnotations = maps.Clone(s.serviceAnnotations)
			if s.serviceAnnotations == nil {
				s.serviceAnnotations = map[string]string{}
			}
			maps.Copy(s.serviceAnnotations, svc.Annotations)
		}
		if svc.ExternalTrafficPolicy != nil {
			s.externalTrafficPolicy = *svc.ExternalTrafficPolicy
		}
		if svc.LoadBalancerClass != nil {
			s.loadBalancerClass = svc.LoadBalancerClass
		}
	}
	if p.WAF != nil {
		s.waf = true
	}
	if path := p.Path; path != nil {
		if path.EscapedSlashesAction != nil {
			s.escapedSlashes = *path.EscapedSlashesAction
		}
		if path.DisableMergeSlashes != nil {
			s.disableMergeSlashes = path.DisableMergeSlashes
		}
	}
}

// parameters are the GatewayParameters the controller sees, by namespace
// and name. nil when the cluster does not serve the kind.
type parameters map[types.NamespacedName]*paramsv1.GatewayParameters

// isParams reports whether a reference names a GatewayParameters.
func isParams(group gwv1.Group, kind gwv1.Kind) bool {
	return string(group) == paramsv1.GroupVersion.Group && string(kind) == paramsv1.GatewayParametersKind
}

// classParameters resolves a GatewayClass's spec.parametersRef. It returns
// nil and "" without one, and why the class is not accepted
// (InvalidParameters) when it does not name a GatewayParameters that
// exists.
func classParameters(gc *gwv1.GatewayClass, params parameters) (*paramsv1.GatewayParametersSpec, string) {
	ref := gc.Spec.ParametersRef
	if ref == nil {
		return nil, ""
	}
	if !isParams(ref.Group, ref.Kind) {
		return nil, fmt.Sprintf("parametersRef %s/%s %s: only %s %s is supported",
			ref.Group, ref.Kind, ref.Name, paramsv1.GroupVersion.Group, paramsv1.GatewayParametersKind)
	}
	if ref.Namespace == nil {
		return nil, fmt.Sprintf("parametersRef %s: GatewayParameters is namespaced; set its namespace", ref.Name)
	}
	if params == nil {
		return nil, fmt.Sprintf("parametersRef %s: the %s CRD is not installed", ref.Name, paramsv1.GroupVersion.Group)
	}
	p := params[types.NamespacedName{Namespace: string(*ref.Namespace), Name: ref.Name}]
	if p == nil {
		return nil, fmt.Sprintf("GatewayParameters %s/%s not found", *ref.Namespace, ref.Name)
	}
	return &p.Spec, ""
}

// gatewayParameters resolves a Gateway's spec.infrastructure.parametersRef,
// in the Gateway's namespace. It returns nil and "" without one, and why
// the Gateway is not accepted (InvalidParameters) when it does not name a
// GatewayParameters that exists.
func gatewayParameters(gw *gwv1.Gateway, params parameters) (*paramsv1.GatewayParametersSpec, string) {
	if gw.Spec.Infrastructure == nil || gw.Spec.Infrastructure.ParametersRef == nil {
		return nil, ""
	}
	ref := gw.Spec.Infrastructure.ParametersRef
	if !isParams(ref.Group, ref.Kind) {
		return nil, fmt.Sprintf("parametersRef %s/%s %s: only %s %s is supported",
			ref.Group, ref.Kind, ref.Name, paramsv1.GroupVersion.Group, paramsv1.GatewayParametersKind)
	}
	if params == nil {
		return nil, fmt.Sprintf("parametersRef %s: the %s CRD is not installed", ref.Name, paramsv1.GroupVersion.Group)
	}
	p := params[types.NamespacedName{Namespace: gw.Namespace, Name: ref.Name}]
	if p == nil {
		return nil, fmt.Sprintf("GatewayParameters %s/%s not found", gw.Namespace, ref.Name)
	}
	return &p.Spec, ""
}
