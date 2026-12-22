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

package main

import (
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/sdnref"
)

// sgCompilable reports whether sg has an id and a VPC reference the agent can compile rules for.
func sgCompilable(sg *sdnv1alpha1.SecurityGroup) bool {
	return sg.Status.ID > 0 && sg.Status.ID < sdnv1alpha1.MaxSecurityGroupsPerVPC &&
		sdnref.NamespaceName(sg.Namespace) && sdnref.ObjectName(sg.Spec.VPCRef.Name)
}

// validGroupPeerReference reports whether peer is a group reference whose names can be looked up.
func validGroupPeerReference(peer sdnv1alpha1.SecurityGroupPeer) bool {
	if peer.CIDR != "" {
		return false
	}
	if peer.VPC == nil {
		return sdnref.ObjectName(peer.Group)
	}
	return sdnref.NamespaceName(peer.VPC.Namespace) && sdnref.ObjectName(peer.VPC.Name) && sdnref.ObjectName(peer.Group)
}
