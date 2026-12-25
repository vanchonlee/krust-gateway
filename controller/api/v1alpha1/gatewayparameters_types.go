package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GatewayParametersKind is the kind a parametersRef names.
const GatewayParametersKind = "GatewayParameters"

// GatewayParameters configures the proxies the controller runs for a
// Gateway: referenced from a GatewayClass (spec.parametersRef, with a
// namespace) for all its Gateways, or from a Gateway
// (spec.infrastructure.parametersRef, same namespace). A Gateway's
// parameters override its class's field by field; unset fields keep the
// controller's flags.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:categories=gateway-api,shortName=gwparams
// +kubebuilder:printcolumn:name="Replicas",type=integer,JSONPath=`.spec.replicas`
// +kubebuilder:printcolumn:name="Service",type=string,JSONPath=`.spec.service.type`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type GatewayParameters struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec GatewayParametersSpec `json:"spec,omitempty"`
}

// GatewayParametersSpec is how a Gateway's proxies run.
type GatewayParametersSpec struct {
	// Replicas is the number of proxy pods.
	//
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Replicas *int32 `json:"replicas,omitempty"`

	// Resources of the proxy container. The proxy sizes its in-flight limit
	// from the memory limit.
	//
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// NodeSelector of proxy pods. Replaces the controller's.
	//
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// Tolerations of proxy pods.
	//
	// +optional
	// +listType=atomic
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// Affinity of proxy pods. Proxies are spread over nodes and zones
	// anyway, where the scheduler can.
	//
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`

	// PriorityClassName of proxy pods.
	//
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`

	// Service is the proxy Service.
	//
	// +optional
	Service *ProxyService `json:"service,omitempty"`

	// Path is how the proxies normalize the path of a request before they
	// route it. The defaults, and the names, are Envoy Gateway's
	// (ClientTrafficPolicy spec.path).
	//
	// +optional
	Path *PathSettings `json:"path,omitempty"`

	// WAF lets WAFPolicies apply to the Gateway's routes. Without it, the
	// proxies run no rules and a WAFPolicy for the Gateway or its routes is
	// not accepted.
	//
	// +optional
	WAF *WAFSettings `json:"waf,omitempty"`
}

// WAFSettings are the rules a Gateway's proxies can run.
type WAFSettings struct {
	// RuleSet is the set of rules WAFPolicies choose from: CoreRuleSet, the
	// OWASP Core Rule Set version shipped in the proxy image.
	RuleSet WAFRuleSet `json:"ruleSet"`

	// Bundle is where the proxies get newer rules from while they run. The
	// image's rules serve until there is one. Unset: the image's rules only.
	//
	// +optional
	Bundle *WAFBundle `json:"bundle,omitempty"`
}

// WAFBundle is a signed set of rules that the proxies fetch and put in
// force without a restart. A bundle that is not signed by one of the keys,
// is older than the rules in use, or whose rules do not work is refused, and
// the rules in force stay.
type WAFBundle struct {
	// URL of the newest bundle. The signature protects what it says, so http
	// is allowed; https also keeps others from holding a new one back.
	//
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https?://[^\s]+$`
	URL string `json:"url"`

	// PublicKeys are the Ed25519 keys bundles may be signed with, each the
	// Base64 of its 32 bytes, as `gw-waf-bundle keygen` prints it. Whoever
	// has one of the private keys decides what the WAF lets through. More
	// than one while a new key takes over from an old one.
	//
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9+/]{43}=$`
	// +listType=atomic
	PublicKeys []string `json:"publicKeys"`

	// PollInterval is how often each proxy looks for a new bundle. Default
	// 5m, at least 10s.
	//
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('10s')",message="must be at least 10s"
	PollInterval *metav1.Duration `json:"pollInterval,omitempty"`

	// TrialPeriod is how long after it was signed a bundle is only tried
	// out: its rules run on requests the rules in force have decided, and
	// what they would have changed is logged and counted. Then they are put
	// in force. Default 1h; 0s puts every bundle in force at once, as one
	// marked urgent is.
	//
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must not be negative"
	TrialPeriod *metav1.Duration `json:"trialPeriod,omitempty"`
}

// WAFRuleSet names a set of rules shipped in the proxy image.
//
// +kubebuilder:validation:Enum=CoreRuleSet
type WAFRuleSet string

// WAFRuleSetCoreRuleSet is the OWASP Core Rule Set.
const WAFRuleSetCoreRuleSet WAFRuleSet = "CoreRuleSet"

// PathSettings is how the proxies normalize request paths. Whatever is
// set, `.` and `..` segments are resolved and escaped unreserved characters
// decoded before routing, and the backend gets the path that was routed.
type PathSettings struct {
	// EscapedSlashesAction is what becomes of a request with %2F, %2f, %5C
	// or %5c (an escaped `/` or `\`) in its path. Default
	// UnescapeAndRedirect.
	//
	// +optional
	EscapedSlashesAction *PathEscapedSlashAction `json:"escapedSlashesAction,omitempty"`

	// DisableMergeSlashes leaves repeated slashes in paths as they are. By
	// default `//` becomes `/` before routing.
	//
	// +optional
	DisableMergeSlashes *bool `json:"disableMergeSlashes,omitempty"`
}

// PathEscapedSlashAction is what becomes of a request with an escaped
// slash or backslash in its path.
//
// +kubebuilder:validation:Enum=KeepUnchanged;RejectRequest;UnescapeAndForward;UnescapeAndRedirect
type PathEscapedSlashAction string

const (
	// EscapedSlashesKeepUnchanged leaves the escapes as they are. A route
	// for `/public` then takes `/public/..%2Fadmin`, which a backend that
	// decodes the escape first, as nginx does, serves as `/admin`. Only for
	// backends that need `%2F` kept and read it as data.
	EscapedSlashesKeepUnchanged PathEscapedSlashAction = "KeepUnchanged"
	// EscapedSlashesRejectRequest answers 400.
	EscapedSlashesRejectRequest PathEscapedSlashAction = "RejectRequest"
	// EscapedSlashesUnescapeAndRedirect decodes them and answers 307 with
	// the normalized path, so that the client asks again for a path that
	// the gateway and the backend read the same way. A gRPC request, whose
	// client does not follow redirects, is answered 400. The default.
	EscapedSlashesUnescapeAndRedirect PathEscapedSlashAction = "UnescapeAndRedirect"
	// EscapedSlashesUnescapeAndForward decodes them and routes the
	// normalized path. Not where something in front of the gateway allows
	// or denies requests by path: it still reads the escapes.
	EscapedSlashesUnescapeAndForward PathEscapedSlashAction = "UnescapeAndForward"
)

// ProxyService is how the proxies are exposed.
type ProxyService struct {
	// Type of the Service. Default ClusterIP.
	//
	// +optional
	// +kubebuilder:validation:Enum=ClusterIP;NodePort;LoadBalancer
	Type *corev1.ServiceType `json:"type,omitempty"`

	// Annotations added to the Service, e.g. for a cloud load balancer.
	//
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// ExternalTrafficPolicy of a NodePort or LoadBalancer Service. Local
	// keeps the client address.
	//
	// +optional
	// +kubebuilder:validation:Enum=Cluster;Local
	ExternalTrafficPolicy *corev1.ServiceExternalTrafficPolicy `json:"externalTrafficPolicy,omitempty"`

	// LoadBalancerClass of a LoadBalancer Service.
	//
	// +optional
	LoadBalancerClass *string `json:"loadBalancerClass,omitempty"`
}

// GatewayParametersList is a list of GatewayParameters.
//
// +kubebuilder:object:root=true
type GatewayParametersList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatewayParameters `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GatewayParameters{}, &GatewayParametersList{})
}
