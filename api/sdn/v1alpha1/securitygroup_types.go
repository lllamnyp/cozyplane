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

// MaxSecurityGroupsPerVPC is the highest SecurityGroup id in a VPC; ids run from 1.
const MaxSecurityGroupsPerVPC = 65534

// MaxSecurityGroupsPerPort is how many SecurityGroups a Port can be attached to.
const MaxSecurityGroupsPerPort = 16

// SecurityGroupIDUnresolved stands in Port.status.groups for a group the Port names that has no id; no rule admits it.
const SecurityGroupIDUnresolved = 65535

// SecurityGroupPhase is the lifecycle phase of a SecurityGroup.
// +kubebuilder:validation:Enum=Pending;Ready
type SecurityGroupPhase string

const (
	// SecurityGroupPhasePending means the group exists but has no allocated id
	// yet (or its VPC is not Ready) — it does not yet affect the datapath.
	SecurityGroupPhasePending SecurityGroupPhase = "Pending"
	// SecurityGroupPhaseReady means the group has an id and its rules are
	// programmed by the agents.
	SecurityGroupPhaseReady SecurityGroupPhase = "Ready"
)

// Condition types surfaced in SecurityGroup status.
const (
	// SecurityGroupConditionVPCReady is True when the local VPC is Ready.
	SecurityGroupConditionVPCReady = "VPCReady"
	// SecurityGroupConditionIDAllocated is True once a per-VPC id is assigned.
	SecurityGroupConditionIDAllocated = "IDAllocated"
)

// SecurityGroupSpec declares which sources may reach the Ports attached to the group and where they may send.
type SecurityGroupSpec struct {
	// VPCRef is the local VPC — it lives in the same namespace as this object,
	// like VPCPeering. A group belongs to exactly one VPC.
	VPCRef LocalVPCRef `json:"vpcRef"`

	// Ingress admits inbound traffic; a Port attached to any group receives only what its groups' ingress rules admit.
	// +optional
	// +listType=atomic
	Ingress []SecurityGroupRule `json:"ingress,omitempty"`

	// Egress admits outbound traffic; a Port attached to any group sends only what its groups' egress rules admit.
	// +optional
	// +listType=atomic
	Egress []SecurityGroupEgressRule `json:"egress,omitempty"`
}

// SecurityGroupEgressRule admits traffic from the group's members to a
// destination, optionally narrowed to specific ports.
type SecurityGroupEgressRule struct {
	// To is the admitted destination.
	To SecurityGroupPeer `json:"to"`

	// Ports narrows the rule to specific destination ports. Empty means every
	// port and protocol.
	// +optional
	// +listType=atomic
	Ports []SecurityGroupPort `json:"ports,omitempty"`
}

// SecurityGroupRule admits traffic from one source to the group's members,
// optionally narrowed to specific ports.
type SecurityGroupRule struct {
	// From is the admitted source.
	From SecurityGroupPeer `json:"from"`

	// Ports narrows the rule to specific destination ports. Empty means every
	// port and protocol.
	// +optional
	// +listType=atomic
	Ports []SecurityGroupPort `json:"ports,omitempty"`
}

// SecurityGroupPeer identifies a rule's peer. Exactly one of Group or CIDR is set.
type SecurityGroupPeer struct {
	// Group is the name of another SecurityGroup — in this VPC, or in the VPC
	// named by VPC.
	// +optional
	Group string `json:"group,omitempty"`

	// VPC, when set, makes Group reference a group in that peered VPC (owner
	// namespace + name). The referenced VPC must be a declared peer.
	// +optional
	VPC *VPCRef `json:"vpc,omitempty"`

	// CIDR admits peers by address: pods of the VPC and its peers by their VPC
	// address, callers from outside by their pre-masquerade client address.
	// +optional
	CIDR string `json:"cidr,omitempty"`
}

// SecurityGroupPort is a protocol/port an ingress rule admits.
type SecurityGroupPort struct {
	// Protocol is TCP or UDP.
	// +kubebuilder:validation:Enum=TCP;UDP
	Protocol string `json:"protocol"`

	// Port is the destination port. Zero (or omitted) means every port for the
	// protocol.
	// +optional
	Port int32 `json:"port,omitempty"`
}

// SecurityGroupStatus is the observed state of a SecurityGroup.
type SecurityGroupStatus struct {
	// ID is the per-VPC numeric identity the datapath keys on, allocated by the
	// controller. Zero means unallocated.
	// +optional
	ID int32 `json:"id,omitempty"`

	// Phase is the current lifecycle phase.
	// +optional
	Phase SecurityGroupPhase `json:"phase,omitempty"`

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
// +kubebuilder:printcolumn:name="ID",type=integer,JSONPath=`.status.id`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SecurityGroup is a set of rules that admit traffic by group or by CIDR; a Port is attached to it by its PortClaim or its pod's annotation.
type SecurityGroup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SecurityGroupSpec   `json:"spec,omitempty"`
	Status SecurityGroupStatus `json:"status,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// SecurityGroupList contains a list of SecurityGroup.
type SecurityGroupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SecurityGroup `json:"items"`
}

// LocalRef returns the group's local VPC as a namespace+name VPCRef.
func (g *SecurityGroup) LocalRef() VPCRef {
	return VPCRef{Namespace: g.Namespace, Name: g.Spec.VPCRef.Name}
}
