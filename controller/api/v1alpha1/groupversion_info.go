// Package v1alpha1 holds pingora-gateway's own API, group gateway.krust.io.
//
// +kubebuilder:object:generate=true
// +groupName=gateway.krust.io
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

// GroupVersion is the API group and version of these types.
var GroupVersion = schema.GroupVersion{Group: "gateway.krust.io", Version: "v1alpha1"}

var (
	// SchemeBuilder registers these types with a scheme.
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}
	// AddToScheme adds these types to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)
