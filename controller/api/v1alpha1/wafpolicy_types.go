package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// WAFPolicyKind is the kind of WAFPolicy.
const WAFPolicyKind = "WAFPolicy"

// WAFPolicy chooses the web application firewall rules, from the OWASP
// Core Rule Set, that run on the requests of a Gateway, one of its
// listeners, a route or one of its rules, before they are forwarded.
//
// A policy attaches to objects in its own namespace (GEP-713). Where
// several apply, the most specific wins whole (Atomic defaults): a route
// rule's over its route's, a route's over its listener's, a listener's
// over its Gateway's. Two on the same object: the older wins, the other is
// not accepted (Conflicted). The Gateway's GatewayParameters must have
// spec.waf.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=gateway-api,shortName=wafp
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type WAFPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec WAFPolicySpec `json:"spec"`
	// +optional
	Status gwv1.PolicyStatus `json:"status,omitempty"`
}

// WAFPolicySpec is which rules run, and what a match does.
type WAFPolicySpec struct {
	// TargetRefs are the objects the policy applies to: Gateways (a
	// listener with sectionName), HTTPRoutes and GRPCRoutes (a named rule
	// with sectionName), in the policy's namespace.
	//
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:message="targetRefs must be Gateways, HTTPRoutes or GRPCRoutes of group gateway.networking.k8s.io",rule="self.all(r, r.group == 'gateway.networking.k8s.io' && r.kind in ['Gateway', 'HTTPRoute', 'GRPCRoute'])"
	TargetRefs []gwv1.LocalPolicyTargetReferenceWithSectionName `json:"targetRefs"`

	// Mode is what a match does: Enforce denies the request (403 unless a
	// rule says otherwise), DetectionOnly logs it and forwards it, Disabled runs
	// no rules. Default Enforce.
	//
	// +optional
	// +kubebuilder:default=Enforce
	Mode WAFMode `json:"mode,omitempty"`

	// ParanoiaLevel is the Core Rule Set paranoia level: higher levels run
	// more rules, which find more and deny more clean requests. Default 1.
	//
	// +optional
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4
	ParanoiaLevel int32 `json:"paranoiaLevel,omitempty"`

	// Technologies are what the backend runs. The rules written for a
	// technology not listed are left out; all other rules run. Unset, every
	// rule runs. SQL covers the NoSQL rules too; Unix and Windows are the
	// backend's operating system, for the rules against command injection.
	//
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=6
	Technologies []WAFTechnology `json:"technologies,omitempty"`

	// Exclusions leave rules out, by ID or tag, for the whole request or
	// for one of its parts: the way to stop a rule known to deny a route's
	// clean requests.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=64
	Exclusions []WAFExclusion `json:"exclusions,omitempty"`

	// Scope is which attacks the rules look for. All runs every rule of the
	// paranoia level. RCE runs the rules against remote code execution
	// (command, PHP, Java and generic code injection, Log4Shell), the
	// content type check and the path traversal rules that stop the same
	// exploits, and allows text/plain bodies (browser beacons); it does not
	// look for SQL injection, XSS or file inclusion, and denies far fewer
	// clean requests. Default All.
	//
	// +optional
	// +kubebuilder:default=All
	Scope WAFScope `json:"scope,omitempty"`

	// BodyLimitAction is what Enforce does with a request body longer than
	// the proxy inspects (64 KiB): Reject answers 413, Pass forwards the
	// body uninspected (its headers and query string are still inspected).
	// A body of unknown length (chunked) is inspected; one that turns out
	// longer is answered 413 either way, as the proxy cannot forward a body
	// it has partly read. DetectionOnly always passes. Default Reject.
	//
	// +optional
	BodyLimitAction WAFBodyLimitAction `json:"bodyLimitAction,omitempty"`
}

// WAFScope is which attacks the rules look for.
//
// +kubebuilder:validation:Enum=All;RCE
type WAFScope string

const (
	WAFScopeAll WAFScope = "All"
	WAFScopeRCE WAFScope = "RCE"
)

// WAFBodyLimitAction is what Enforce does with a body too long to inspect.
//
// +kubebuilder:validation:Enum=Reject;Pass
type WAFBodyLimitAction string

const (
	WAFBodyLimitReject WAFBodyLimitAction = "Reject"
	WAFBodyLimitPass   WAFBodyLimitAction = "Pass"
)

// WAFMode is what a rule match does.
//
// +kubebuilder:validation:Enum=Enforce;DetectionOnly;Disabled
type WAFMode string

const (
	WAFModeEnforce       WAFMode = "Enforce"
	WAFModeDetectionOnly WAFMode = "DetectionOnly"
	WAFModeDisabled      WAFMode = "Disabled"
)

// WAFTechnology is something a backend runs that some rules are written for.
//
// +kubebuilder:validation:Enum=SQL;PHP;Java;NodeJS;Unix;Windows
type WAFTechnology string

const (
	WAFTechnologySQL     WAFTechnology = "SQL"
	WAFTechnologyPHP     WAFTechnology = "PHP"
	WAFTechnologyJava    WAFTechnology = "Java"
	WAFTechnologyNodeJS  WAFTechnology = "NodeJS"
	WAFTechnologyUnix    WAFTechnology = "Unix"
	WAFTechnologyWindows WAFTechnology = "Windows"
)

// WAFExclusion leaves rules out.
//
// +kubebuilder:validation:XValidation:message="set ruleIDs, tags or both",rule="has(self.ruleIDs) || has(self.tags)"
type WAFExclusion struct {
	// RuleIDs are the IDs of the rules left out.
	//
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:Minimum=1
	// +kubebuilder:validation:items:Maximum=99999999
	RuleIDs []int32 `json:"ruleIDs,omitempty"`

	// Tags leave out the rules that carry one of them, e.g.
	// "attack-sqli" or "paranoia-level/2".
	//
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9_./-]{1,64}$`
	Tags []string `json:"tags,omitempty"`

	// Target, when set, leaves the rules out for this part of the request
	// only: "ARGS:<name>", "ARGS_NAMES:<name>", "REQUEST_HEADERS:<name>",
	// "REQUEST_COOKIES:<name>" or "REQUEST_COOKIES_NAMES:<name>". Unset,
	// the rules do not run at all.
	//
	// +optional
	// +kubebuilder:validation:Pattern=`^(ARGS|ARGS_NAMES|REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_COOKIES_NAMES):[A-Za-z0-9_.-]{1,128}$`
	Target string `json:"target,omitempty"`
}

// WAFPolicyList is a list of WAFPolicies.
//
// +kubebuilder:object:root=true
type WAFPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WAFPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&WAFPolicy{}, &WAFPolicyList{})
}
