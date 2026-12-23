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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupName is the group name used in this package.
const GroupName = "sdn.cozystack.io"

// SchemeGroupVersion is group version used to register these objects.
var SchemeGroupVersion = schema.GroupVersion{Group: GroupName, Version: "v1alpha1"}

var (
	// SchemeBuilder collects functions that register this group's types and
	// defaults. Generated files (conversion, defaults) add themselves here via
	// their own init() so the package still compiles when they are absent.
	SchemeBuilder      runtime.SchemeBuilder
	localSchemeBuilder = &SchemeBuilder
	// AddToScheme applies all the stored functions to the scheme.
	AddToScheme = localSchemeBuilder.AddToScheme
)

func init() {
	localSchemeBuilder.Register(addKnownTypes, addDefaultingFuncs)
}

// addKnownTypes adds the list of known types to the given scheme.
func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(SchemeGroupVersion,
		&VPC{},
		&VPCList{},
		&VPCBinding{},
		&VPCBindingList{},
		&VPCPeering{},
		&VPCGateway{},
		&VPCGatewayList{},
		&VPCPeeringList{},
		&Port{},
		&PortList{},
		&PortClaim{},
		&PortClaimList{},
		&FloatingIP{},
		&FloatingIPList{},
		&ServiceVIP{},
		&ServiceVIPList{},
		&SecurityGroup{},
		&SecurityGroupList{},
		&HostFirewall{},
		&HostFirewallList{},
		&NATGateway{},
		&NATGatewayList{},
		&RouteTable{},
		&RouteTableList{},
		&Route{},
		&RouteList{},
		&EndpointService{},
		&EndpointServiceList{},
		&VPCEndpoint{},
		&VPCEndpointList{},
	)
	metav1.AddToGroupVersion(scheme, SchemeGroupVersion)

	return nil
}

// Resource takes an unqualified resource and returns a Group qualified GroupResource.
func Resource(resource string) schema.GroupResource {
	return SchemeGroupVersion.WithResource(resource).GroupResource()
}
