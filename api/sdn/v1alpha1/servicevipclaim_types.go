/*
Copyright 2026 The Cozyplane Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Condition types of a ServiceVIPClaim.
const (
	// ServiceVIPClaimConditionAttached is True while a ServiceVIP fronts the
	// claimed Service in the claimed VPC.
	ServiceVIPClaimConditionAttached = "Attached"
	// ServiceVIPClaimConditionBackendsResolved is True while the ServiceVIP
	// has at least one backend.
	ServiceVIPClaimConditionBackendsResolved = "BackendsResolved"
)

// ServiceVIPConditionMixedBackends is True when a Service has endpoints both
// in the VIP's VPC and on the default network: the VPC ones are served and
// the default-network ones are dropped.
const ServiceVIPConditionMixedBackends = "MixedBackends"

// Backend networks of a ServiceVIP (status.backendNetwork).
const (
	// VIPBackendNetworkVPC: the backends are Ports of the VIP's own VPC and
	// status.backends carries their VPC IPs.
	VIPBackendNetworkVPC = "VPC"
	// VIPBackendNetworkDefault: the backends are default-network pods and
	// status.backends carries their fabric IPs; a VPC client reaches them
	// SNAT'd to its own fabric IP (docs/service-publish.md).
	VIPBackendNetworkDefault = "Default"
)

// ServiceVIPClaimSpec names a Service of the claim's namespace and the VPC to
// attach it to.
type ServiceVIPClaimSpec struct {
	// VPCRef is the VPC the Service is attached to; an empty namespace means
	// the claim's namespace.
	VPCRef VPCRef `json:"vpcRef"`

	// ServiceName is a Service in the claim's namespace.
	ServiceName string `json:"serviceName"`
}

// ServiceVIPClaimStatus reports the attachment.
type ServiceVIPClaimStatus struct {
	// IP is the VIP the Service answers on inside the VPC.
	// +optional
	IP string `json:"ip,omitempty"`

	// BackendNetwork is the network of the VIP's backends: VPC or Default.
	// +optional
	BackendNetwork string `json:"backendNetwork,omitempty"`

	// Conditions represent the latest available observations.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +genclient
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="VPC",type=string,JSONPath=`.spec.vpcRef.name`
// +kubebuilder:printcolumn:name="Service",type=string,JSONPath=`.spec.serviceName`
// +kubebuilder:printcolumn:name="IP",type=string,JSONPath=`.status.ip`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ServiceVIPClaim attaches a Service of its namespace to a VPC, the same
// attachment the sdn.cozystack.io/vpc annotation makes, for a Service whose
// author is not the one attaching it (docs/service-publish.md).
type ServiceVIPClaim struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ServiceVIPClaimSpec   `json:"spec,omitempty"`
	Status ServiceVIPClaimStatus `json:"status,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true

// ServiceVIPClaimList is a list of ServiceVIPClaim objects.
type ServiceVIPClaimList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	Items []ServiceVIPClaim `json:"items"`
}
