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

package vpcpeering

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/lllamnyp/cozyplane/api/sdn"
	"github.com/lllamnyp/cozyplane/pkg/registry/sdn/vlanvpc"
)

// A VLAN-backed VPC's boundary is the external router (docs/vlan-vpc.md §4.4).
func TestRefusedForVLANVPC(t *testing.T) {
	s := NewStrategy(nil, nil)
	s.vlan = vlanvpc.StaticGuard(
		&sdn.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "t", Name: "legacy"},
			Spec: sdn.VPCSpec{CIDRs: []string{"10.139.0.0/24"}, ProviderNetworkRef: &sdn.ProviderNetworkRef{Name: "vlan139"}}},
		&sdn.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "t", Name: "app"},
			Spec: sdn.VPCSpec{CIDRs: []string{"10.0.0.0/24"}}},
	)
	mk := func(vpc string) runtime.Object {
		return &sdn.VPCPeering{ObjectMeta: metav1.ObjectMeta{Namespace: "t", Name: "p"}, Spec: sdn.VPCPeeringSpec{VPCRef: sdn.LocalVPCRef{Name: "other"}, PeerRef: sdn.VPCRef{Namespace: "t", Name: vpc}}}
	}
	if errs := s.Validate(context.Background(), mk("legacy")); len(errs) == 0 {
		t.Fatal("accepted for a VLAN-backed VPC")
	}
	if errs := s.Validate(context.Background(), mk("app")); len(errs) != 0 {
		t.Fatalf("refused for an overlay VPC: %v", errs)
	}
}
