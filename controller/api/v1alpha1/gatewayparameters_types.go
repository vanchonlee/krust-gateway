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
}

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
