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

package providernetwork

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/lllamnyp/cozyplane/api/sdn"
)

func valid() *sdn.ProviderNetwork {
	return &sdn.ProviderNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vlan139"},
		Spec: sdn.ProviderNetworkSpec{
			Link: sdn.ProviderNetworkLink{Interface: "bond0", VLANID: 139},
			MTU:  1500,
			Subnet: sdn.ProviderNetworkSubnet{
				CIDRs:            []string{"10.139.0.0/24"},
				Gateway:          "10.139.0.1",
				AllocationRanges: []sdn.ProviderNetworkRange{{Start: "10.139.0.200", End: "10.139.0.239"}},
				ExcludeIPs:       []string{"10.139.0.2"},
			},
			VPCRef: &sdn.VPCRef{Namespace: "tenant-a", Name: "legacy"},
		},
	}
}

func TestValidate(t *testing.T) {
	s := NewStrategy(nil)
	cases := []struct {
		name    string
		mutate  func(*sdn.ProviderNetwork)
		wantErr bool
	}{
		{"valid", func(*sdn.ProviderNetwork) {}, false},
		{"untagged", func(p *sdn.ProviderNetwork) { p.Spec.Link.VLANID = 0 }, false},
		{"unbound (no vpcRef)", func(p *sdn.ProviderNetwork) { p.Spec.VPCRef = nil }, false},
		{"no ranges", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.AllocationRanges = nil }, false},

		{"name is not a label", func(p *sdn.ProviderNetwork) { p.Name = "Vlan.139" }, true},
		{"no interface", func(p *sdn.ProviderNetwork) { p.Spec.Link.Interface = "" }, true},
		{"interface too long", func(p *sdn.ProviderNetwork) { p.Spec.Link.Interface = "averyveryverylongname" }, true},
		{"interface with slash", func(p *sdn.ProviderNetwork) { p.Spec.Link.Interface = "a/b" }, true},
		{"vlan 4095", func(p *sdn.ProviderNetwork) { p.Spec.Link.VLANID = 4095 }, true},
		{"vlan negative", func(p *sdn.ProviderNetwork) { p.Spec.Link.VLANID = -1 }, true},
		{"bad selector", func(p *sdn.ProviderNetwork) {
			p.Spec.Link.NodeSelector = metav1.LabelSelector{MatchLabels: map[string]string{"bad key!": "x"}}
		}, true},
		{"mtu too small", func(p *sdn.ProviderNetwork) { p.Spec.MTU = 100 }, true},
		{"no cidr", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.CIDRs = nil }, true},
		{"two cidrs", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.CIDRs = []string{"10.139.0.0/24", "10.140.0.0/24"} }, true},
		{"v6 cidr", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.CIDRs = []string{"fd00::/64"} }, true},
		{"non-canonical cidr", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.CIDRs = []string{"10.139.0.5/24"} }, true},
		{"/31", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.CIDRs = []string{"10.139.0.0/31"} }, true},
		{"no gateway", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.Gateway = "" }, true},
		{"gateway outside", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.Gateway = "10.140.0.1" }, true},
		{"gateway is the network address", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.Gateway = "10.139.0.0" }, true},
		{"gateway is broadcast", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.Gateway = "10.139.0.255" }, true},
		{"range reversed", func(p *sdn.ProviderNetwork) {
			p.Spec.Subnet.AllocationRanges = []sdn.ProviderNetworkRange{{Start: "10.139.0.20", End: "10.139.0.10"}}
		}, true},
		{"range outside", func(p *sdn.ProviderNetwork) {
			p.Spec.Subnet.AllocationRanges = []sdn.ProviderNetworkRange{{Start: "10.139.0.20", End: "10.139.1.10"}}
		}, true},
		{"exclude garbage", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.ExcludeIPs = []string{"nope"} }, true},
		{"vpcRef without namespace", func(p *sdn.ProviderNetwork) { p.Spec.VPCRef.Namespace = "" }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pn := valid()
			c.mutate(pn)
			errs := s.Validate(context.Background(), pn)
			if c.wantErr && len(errs) == 0 {
				t.Fatal("want rejected, got accepted")
			}
			if !c.wantErr && len(errs) != 0 {
				t.Fatalf("want accepted, got %v", errs)
			}
		})
	}
}

// The segment and the address plan are the network's identity; the binding
// and the allocation policy are not.
func TestValidateUpdate(t *testing.T) {
	s := NewStrategy(nil)
	cases := []struct {
		name    string
		mutate  func(*sdn.ProviderNetwork)
		wantErr bool
	}{
		{"revoke (clear vpcRef)", func(p *sdn.ProviderNetwork) { p.Spec.VPCRef = nil }, false},
		{"grow ranges", func(p *sdn.ProviderNetwork) {
			p.Spec.Subnet.AllocationRanges = append(p.Spec.Subnet.AllocationRanges, sdn.ProviderNetworkRange{Start: "10.139.0.10", End: "10.139.0.19"})
		}, false},
		{"change node selector", func(p *sdn.ProviderNetwork) {
			p.Spec.Link.NodeSelector = metav1.LabelSelector{MatchLabels: map[string]string{"rack": "r2"}}
		}, false},
		{"move to another interface", func(p *sdn.ProviderNetwork) { p.Spec.Link.Interface = "eno1" }, true},
		{"change the tag", func(p *sdn.ProviderNetwork) { p.Spec.Link.VLANID = 140 }, true},
		{"change the subnet", func(p *sdn.ProviderNetwork) { p.Spec.Subnet.CIDRs = []string{"10.139.1.0/24"} }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			old := valid()
			pn := valid()
			c.mutate(pn)
			errs := s.ValidateUpdate(context.Background(), pn, old)
			if c.wantErr && len(errs) == 0 {
				t.Fatal("want rejected, got accepted")
			}
			if !c.wantErr && len(errs) != 0 {
				t.Fatalf("want accepted, got %v", errs)
			}
		})
	}
}

// One segment backs one VPC, and one VPC rides one segment.
func TestValidateExclusive(t *testing.T) {
	s := NewStrategy(nil)
	other := valid()
	other.Name = "other"
	other.Spec.VPCRef = &sdn.VPCRef{Namespace: "tenant-b", Name: "x"}
	s.siblings = &Siblings{List: func(context.Context) ([]sdn.ProviderNetwork, error) {
		return []sdn.ProviderNetwork{*other}, nil
	}}

	sameSegment := valid()
	sameSegment.Spec.VPCRef = &sdn.VPCRef{Namespace: "tenant-a", Name: "legacy"}
	if errs := s.Validate(context.Background(), sameSegment); len(errs) == 0 {
		t.Fatal("a second network on bond0 VLAN 139 was accepted")
	}

	sameVPC := valid()
	sameVPC.Spec.Link.VLANID = 140
	sameVPC.Spec.VPCRef = &sdn.VPCRef{Namespace: "tenant-b", Name: "x"}
	if errs := s.Validate(context.Background(), sameVPC); len(errs) == 0 {
		t.Fatal("a second network for VPC tenant-b/x was accepted")
	}

	distinct := valid()
	distinct.Spec.Link.VLANID = 140
	if errs := s.Validate(context.Background(), distinct); len(errs) != 0 {
		t.Fatalf("a distinct network was refused: %v", errs)
	}

	// Re-validating the object itself on update is not a clash with itself.
	self := other.DeepCopy()
	self.Spec.VPCRef = &sdn.VPCRef{Namespace: "tenant-b", Name: "y"}
	if errs := s.ValidateUpdate(context.Background(), self, other); len(errs) != 0 {
		t.Fatalf("re-pointing a network clashed with itself: %v", errs)
	}
}
