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
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EscapeIP encodes an address into the name segment of a claim: `.` and `:`
// both become `-`. (The local group carries its own copy rather than importing
// the sdn group's — the lower layer must not depend on the upper one.)
func EscapeIP(ip string) string {
	return strings.NewReplacer(".", "-", ":", "-").Replace(ip)
}

// The labels every claim carries. Defined here, not at the writers: CNI ADD and
// the agent's heal pass both create claims, and a claim one of them cannot find
// by selector is a claim that leaks. One definition, so the compiler keeps them
// identical.
const (
	// LabelFabricPodUID is the claiming pod's UID (stable across name reuse).
	LabelFabricPodUID = "local.sdn.cozystack.io/pod-uid"
	// LabelFabricPodNamespace is the claiming pod's namespace.
	LabelFabricPodNamespace = "local.sdn.cozystack.io/pod-namespace"
	// LabelFabricNode is the node the claiming pod is scheduled to.
	LabelFabricNode = "local.sdn.cozystack.io/node"

	// LabelFabricClaimNamespace selects a PortClaim's addresses by the claim's namespace; spec.claimRef is the owner.
	LabelFabricClaimNamespace = "local.sdn.cozystack.io/claim-namespace"
	// LabelFabricClaimName selects a PortClaim's addresses by the claim's name.
	LabelFabricClaimName = "local.sdn.cozystack.io/claim-name"
	// LabelFabricClaimUID selects a PortClaim's addresses by the claim's UID.
	LabelFabricClaimUID = "local.sdn.cozystack.io/claim-uid"
)

// FabricIPName is the claim name of the underlay address `ip`. The NAME is the
// claim: creating it is the allocation, and the API server's name uniqueness is
// what makes it atomic cluster-wide. No lock file, no per-node range, no
// double-allocation.
func FabricIPName(ip string) string {
	return fmt.Sprintf("f-%s", EscapeIP(ip))
}

// FabricIPSpec records who holds an underlay address.
type FabricIPSpec struct {
	// Address is the canonical address this object claims (the name is its
	// escaped form). This is the underlay identity of a pod: `status.podIP` for
	// a default-network pod, and the fabric handle of a VPC pod.
	Address string `json:"address"`

	// Node is the node the address is delivered to; empty while a PortClaim's address has no pod.
	// +optional
	Node string `json:"node,omitempty"`

	// PodNamespace, PodName and PodUID identify the pod holding the address; GC keys on the UID.
	// +optional
	PodNamespace string `json:"podNamespace,omitempty"`
	// +optional
	PodName string `json:"podName,omitempty"`
	// +optional
	PodUID string `json:"podUID,omitempty"`

	// MAC is the pod interface MAC pinned by the owning PortClaim.
	// +optional
	MAC string `json:"mac,omitempty"`

	// ClaimRef is the PortClaim that owns the address; nil for an address only its pod holds.
	// +optional
	ClaimRef *PortClaimRef `json:"claimRef,omitempty"`
}

// PortClaimRef identifies a PortClaim.
type PortClaimRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=fip
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.spec.address`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.spec.node`
// +kubebuilder:printcolumn:name="Pod",type=string,JSONPath=`.spec.podName`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// FabricIP is a claim on one underlay address — the cluster-wide, API-backed
// replacement for the `host-local` IPAM plugin's per-node file store
// (docs/api-groups.md).
//
// The file store it replaces is released only by a CNI DEL, so a pod that
// disappears while kubelet is down leaks its address across the reboot, with no
// GC and no way to tell a live reservation from a ghost. A FabricIP is an
// object: the controller reaps it when its pod is gone, `kubectl get fabricips`
// shows who holds what, and the claim is atomic because the name IS the address.
type FabricIP struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec FabricIPSpec `json:"spec,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// FabricIPList contains a list of FabricIP.
type FabricIPList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FabricIP `json:"items"`
}
