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

// Condition types surfaced in ProviderNetwork status (docs/vlan-vpc.md §4.1).
const (
	// ProviderNetworkConditionBound is True while the network's vpcRef names
	// a VPC whose providerNetworkRef names the network back (two halves).
	ProviderNetworkConditionBound = "Bound"
	// ProviderNetworkConditionRealized is True when every selected node
	// carries the link (the agents' node labels say so).
	ProviderNetworkConditionRealized = "Realized"
)

// VPCConditionProviderNetworkBound is the VPC condition that reports whether a
// VLAN-backed VPC's two halves agree. A VPC with a providerNetworkRef is not
// Ready until it is True.
const VPCConditionProviderNetworkBound = "ProviderNetworkBound"

// LabelProviderNetworkPrefix prefixes the node label an agent sets on its own
// node once it has realized a provider network there:
// providernetwork.sdn.cozystack.io/<name>: "". The platform that renders a VM
// adds a node affinity on it (docs/vlan-vpc.md §4.5).
const LabelProviderNetworkPrefix = "providernetwork.sdn.cozystack.io/"

// ProviderNetworkLink says where the VLAN is on each selected node.
type ProviderNetworkLink struct {
	// Interface is the parent link on each selected node (bond0, eno1, ...).
	Interface string `json:"interface"`

	// VLANID is the 802.1Q tag, 1..4094. Zero (omitted) means the network is
	// untagged on Interface itself.
	// +optional
	VLANID int32 `json:"vlanID,omitempty"`

	// NodeSelector selects the nodes that carry the VLAN. Empty selects every
	// node.
	// +optional
	NodeSelector metav1.LabelSelector `json:"nodeSelector,omitempty"`
}

// ProviderNetworkRange is an inclusive range of addresses.
type ProviderNetworkRange struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// ProviderNetworkSubnet is the external network's address plan, as far as
// cozyplane needs to know it.
type ProviderNetworkSubnet struct {
	// CIDRs is the subnet of the VLAN. One IPv4 CIDR today.
	CIDRs []string `json:"cidrs"`

	// Gateway is the external network's router on the subnet. It is never
	// allocated and it is the default route handed to pods.
	Gateway string `json:"gateway"`

	// AllocationRanges are where cozyplane may pick an address on its own.
	// Empty means no automatic allocation: every Port must request its
	// address (PortClaim.spec.ip).
	// +optional
	AllocationRanges []ProviderNetworkRange `json:"allocationRanges,omitempty"`

	// ExcludeIPs are never handed out, requested or not.
	// +optional
	ExcludeIPs []string `json:"excludeIPs,omitempty"`
}

// ProviderNetworkSpec declares a physical network segment and the one VPC it
// backs.
type ProviderNetworkSpec struct {
	Link ProviderNetworkLink `json:"link"`

	// MTU of the VLAN link; zero takes the parent's. A VPC on this network
	// may not ask for more.
	// +optional
	MTU int32 `json:"mtu,omitempty"`

	Subnet ProviderNetworkSubnet `json:"subnet"`

	// VPCRef names the one VPC this network backs. The binding is live only
	// while that VPC's spec.providerNetworkRef names this network back.
	// Clearing it revokes the binding.
	// +optional
	VPCRef *VPCRef `json:"vpcRef,omitempty"`
}

// ProviderNetworkNodes counts the nodes a network selects and those that
// realized it.
type ProviderNetworkNodes struct {
	Ready    int32 `json:"ready"`
	Selected int32 `json:"selected"`
}

// ProviderNetworkStatus is the observed state of a ProviderNetwork.
type ProviderNetworkStatus struct {
	// VPCVNI is the network id of the bound VPC. Zero while unbound.
	// +optional
	VPCVNI int32 `json:"vpcVNI,omitempty"`

	// +optional
	Nodes ProviderNetworkNodes `json:"nodes,omitempty"`

	// Conditions represent the latest available observations.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="VLAN",type=integer,JSONPath=`.spec.link.vlanID`
// +kubebuilder:printcolumn:name="VNI",type=integer,JSONPath=`.status.vpcVNI`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ProviderNetwork is the operator's declaration of a physical VLAN that backs
// one VPC (docs/vlan-vpc.md). Cluster-scoped and operator-only: a field on a
// tenant-owned VPC could not be gated by RBAC, so the grant is an object.
type ProviderNetwork struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ProviderNetworkSpec   `json:"spec,omitempty"`
	Status ProviderNetworkStatus `json:"status,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// ProviderNetworkList contains a list of ProviderNetwork.
type ProviderNetworkList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ProviderNetwork `json:"items"`
}
