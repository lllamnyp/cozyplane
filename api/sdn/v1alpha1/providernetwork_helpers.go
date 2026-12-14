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
	"slices"
)

// Reasons for the binding conditions (VPC ProviderNetworkBound, network Bound).
const (
	ProviderNetworkReasonBound         = "Bound"
	ProviderNetworkReasonNotFound      = "ProviderNetworkNotFound"
	ProviderNetworkReasonNotNamed      = "NotNamedByProviderNetwork"
	ProviderNetworkReasonNoVPC         = "NoVPCRef"
	ProviderNetworkReasonVPCNotFound   = "VPCNotFound"
	ProviderNetworkReasonVPCDoesNotRef = "VPCDoesNotReferenceNetwork"
	ProviderNetworkReasonCIDRMismatch  = "CIDRMismatch"
	ProviderNetworkReasonMTUTooLarge   = "MTUTooLarge"
)

// ProviderNetworkBinding reports whether a network and a VPC are bound: the
// network's vpcRef names the VPC, the VPC's providerNetworkRef names the
// network, the VPC's CIDRs are the network's subnet, and the VPC asks for no
// larger MTU than the network carries (docs/vlan-vpc.md §4.2). Agents, the CNI
// and the controller all key on this, on the two specs and never on status, so
// a revocation by either side takes effect at watch latency.
//
// Either argument may be nil (not found); the reason then says which half is
// missing.
func ProviderNetworkBinding(pn *ProviderNetwork, vpc *VPC) (bool, string, string) {
	switch {
	case pn == nil:
		return false, ProviderNetworkReasonNotFound, "the ProviderNetwork does not exist"
	case pn.Spec.VPCRef == nil:
		return false, ProviderNetworkReasonNoVPC, fmt.Sprintf("ProviderNetwork %q names no VPC", pn.Name)
	case vpc == nil:
		return false, ProviderNetworkReasonVPCNotFound,
			fmt.Sprintf("VPC %s/%s does not exist", pn.Spec.VPCRef.Namespace, pn.Spec.VPCRef.Name)
	case pn.Spec.VPCRef.Namespace != vpc.Namespace || pn.Spec.VPCRef.Name != vpc.Name:
		return false, ProviderNetworkReasonNotNamed,
			fmt.Sprintf("ProviderNetwork %q backs VPC %s/%s, not %s/%s", pn.Name,
				pn.Spec.VPCRef.Namespace, pn.Spec.VPCRef.Name, vpc.Namespace, vpc.Name)
	case vpc.Spec.ProviderNetworkRef == nil || vpc.Spec.ProviderNetworkRef.Name != pn.Name:
		return false, ProviderNetworkReasonVPCDoesNotRef,
			fmt.Sprintf("VPC %s/%s does not reference ProviderNetwork %q", vpc.Namespace, vpc.Name, pn.Name)
	case !slices.Equal(vpc.Spec.CIDRs, pn.Spec.Subnet.CIDRs):
		return false, ProviderNetworkReasonCIDRMismatch,
			fmt.Sprintf("VPC CIDRs %v must equal the network's subnet %v", vpc.Spec.CIDRs, pn.Spec.Subnet.CIDRs)
	case pn.Spec.MTU != 0 && vpc.Spec.MTU > pn.Spec.MTU:
		return false, ProviderNetworkReasonMTUTooLarge,
			fmt.Sprintf("VPC MTU %d exceeds the network's %d", vpc.Spec.MTU, pn.Spec.MTU)
	}
	return true, ProviderNetworkReasonBound, fmt.Sprintf("VPC %s/%s rides ProviderNetwork %q", vpc.Namespace, vpc.Name, pn.Name)
}

// NodeLabel is the label an agent puts on its node once it realized pn.
func (pn *ProviderNetwork) NodeLabel() string { return LabelProviderNetworkPrefix + pn.Name }
