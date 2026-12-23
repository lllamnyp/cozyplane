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

// EndpointServiceSpec names a default-network Service offered to VPCs.
type EndpointServiceSpec struct {
	// ServiceRef is the offered Service. Immutable.
	ServiceRef ServiceRef `json:"serviceRef"`
}

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.serviceRef.namespace`
// +kubebuilder:printcolumn:name="Service",type=string,JSONPath=`.spec.serviceRef.name`

// EndpointService offers a default-network Service for VPCEndpoints to connect to.
type EndpointService struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec EndpointServiceSpec `json:"spec,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// EndpointServiceList contains a list of EndpointService.
type EndpointServiceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EndpointService `json:"items"`
}

// VPCEndpointConditionReady is True when the endpoint has an address and at least one backend.
const VPCEndpointConditionReady = "Ready"

// Reasons for the Ready condition of a VPCEndpoint.
const (
	VPCEndpointReasonReady                   = "Ready"
	VPCEndpointReasonVPCNotFound             = "VPCNotFound"
	VPCEndpointReasonVPCNotReady             = "VPCNotReady"
	VPCEndpointReasonEndpointServiceNotFound = "EndpointServiceNotFound"
	VPCEndpointReasonServiceNotFound         = "ServiceNotFound"
	VPCEndpointReasonServiceHeadless         = "ServiceHeadless"
	VPCEndpointReasonAddressPending          = "AddressPending"
	VPCEndpointReasonNoBackends              = "NoBackends"
)

// VPCEndpointSpec places an EndpointService inside a VPC.
type VPCEndpointSpec struct {
	// VPCRef is the VPC the endpoint lives in, in this namespace. Immutable.
	VPCRef LocalVPCRef `json:"vpcRef"`

	// EndpointServiceName names the EndpointService to connect to. Immutable.
	EndpointServiceName string `json:"endpointServiceName"`
}

// VPCEndpointStatus is the observed state of a VPCEndpoint.
type VPCEndpointStatus struct {
	// IP is the endpoint's address in the VPC. Empty means none.
	// +optional
	IP string `json:"ip,omitempty"`
	// Conditions is the detailed state.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +genclient
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="VPC",type=string,JSONPath=`.spec.vpcRef.name`
// +kubebuilder:printcolumn:name="Service",type=string,JSONPath=`.spec.endpointServiceName`
// +kubebuilder:printcolumn:name="IP",type=string,JSONPath=`.status.ip`

// VPCEndpoint is an address in a VPC that reaches an EndpointService's backends on the default network.
type VPCEndpoint struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   VPCEndpointSpec   `json:"spec,omitempty"`
	Status VPCEndpointStatus `json:"status,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// VPCEndpointList contains a list of VPCEndpoint.
type VPCEndpointList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VPCEndpoint `json:"items"`
}
