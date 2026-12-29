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

package vpc

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/lllamnyp/cozyplane/api/sdn"
	"github.com/lllamnyp/cozyplane/api/sdn/install"
)

func newStrategyForTest(t *testing.T) vpcStrategy {
	t.Helper()
	scheme := runtime.NewScheme()
	install.Install(scheme)
	return NewStrategy(scheme)
}

func vpcWith(cidrs []string) *sdn.VPC {
	return &sdn.VPC{
		ObjectMeta: metav1.ObjectMeta{Name: "v", Namespace: "team-a"},
		Spec:       sdn.VPCSpec{CIDRs: cidrs},
	}
}

func TestValidateVPCSpec(t *testing.T) {
	s := newStrategyForTest(t)
	cases := []struct {
		name    string
		obj     *sdn.VPC
		wantErr bool
	}{
		{"v4", vpcWith([]string{"10.10.0.0/16"}), false},
		{"v6", vpcWith([]string{"fd00:a::/64"}), false},
		{"dual-stack", vpcWith([]string{"10.10.0.0/16", "fd00:a::/64"}), false},

		// The case that made a VPC report Ready and host nothing.
		{"no CIDR", vpcWith(nil), true},
		{"empty CIDR list", vpcWith([]string{}), true},
		{"garbage CIDR", vpcWith([]string{"not-a-cidr"}), true},
		{"bare address, no prefix", vpcWith([]string{"10.10.0.1"}), true},
		{"one good one bad", vpcWith([]string{"10.10.0.0/16", "nope"}), true},

		// Non-canonical: silently means 10.10.0.0/16 to everything downstream.
		{"host bits set", vpcWith([]string{"10.10.0.5/16"}), true},

		{"inside IPv4 link-local", vpcWith([]string{"169.254.169.0/24"}), true},
		{"inside IPv6 link-local", vpcWith([]string{"fe80:1::/64"}), true},
		{"service prefix", vpcWith([]string{"fd43:5a50:4c4e::/48"}), true},
		{"inside the service prefix", vpcWith([]string{"fd43:5a50:4c4e:1::/64"}), true},
		{"this network", vpcWith([]string{"0.1.0.0/16"}), true},
		{"loopback", vpcWith([]string{"127.0.1.0/24"}), true},
		{"IPv4 multicast", vpcWith([]string{"239.0.0.0/8"}), true},
		{"IPv6 multicast", vpcWith([]string{"ff02::/64"}), true},
		{"stored form of IPv4", vpcWith([]string{"64:ff9b::a00:0/104"}), true},
		{"IPv4-mapped", vpcWith([]string{"::ffff:0:0/96"}), true},
		{"IPv4-mapped, inside", vpcWith([]string{"::ffff:a0a:0/112"}), true},
		{"contains reserved IPv4 ranges", vpcWith([]string{"0.0.0.0/0"}), true},
		{"contains 169.254.0.0/16", vpcWith([]string{"168.0.0.0/7"}), true},
		{"contains the service prefix", vpcWith([]string{"fd00::/8"}), true},
		{"all of IPv6", vpcWith([]string{"::/0"}), true},
		{"second CIDR reserved", vpcWith([]string{"10.10.0.0/16", "fe80::/64"}), true},

		{"next to IPv4 link-local", vpcWith([]string{"169.253.0.0/16"}), false},
		{"next to the service prefix", vpcWith([]string{"fd43:5a50:4c4f::/48"}), false},
		{"below multicast", vpcWith([]string{"223.255.255.0/24"}), false},
		{"global IPv6", vpcWith([]string{"2001:db8::/64"}), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			errs := s.Validate(context.Background(), c.obj)
			if c.wantErr && len(errs) == 0 {
				t.Fatal("want rejected, got accepted")
			}
			if !c.wantErr && len(errs) != 0 {
				t.Fatalf("want accepted, got %v", errs)
			}
		})
	}
}

func TestValidateUpdateRatchetsReservedRanges(t *testing.T) {
	s := newStrategyForTest(t)
	legacy := vpcWith([]string{"169.254.0.0/16"})

	unchanged := legacy.DeepCopy()
	unchanged.Labels = map[string]string{"team": "a"}
	if errs := s.ValidateUpdate(context.Background(), unchanged, legacy); len(errs) != 0 {
		t.Fatalf("editing a label on a stored VPC should be allowed, got %v", errs)
	}

	grown := legacy.DeepCopy()
	grown.Spec.CIDRs = append(grown.Spec.CIDRs, "fd00:a::/64")
	if errs := s.ValidateUpdate(context.Background(), grown, legacy); len(errs) == 0 {
		t.Fatal("changing the CIDRs while keeping a reserved one should be rejected")
	}
}

// An object stored before this validation existed must stay editable, or an
// operator cannot even repair it. Only a CHANGED spec is re-validated.
func TestValidateUpdateRatchets(t *testing.T) {
	s := newStrategyForTest(t)
	legacy := vpcWith([]string{"10.10.0.5/16"}) // non-canonical, already stored

	unchanged := legacy.DeepCopy()
	unchanged.Labels = map[string]string{"team": "a"}
	if errs := s.ValidateUpdate(context.Background(), unchanged, legacy); len(errs) != 0 {
		t.Fatalf("editing a label on a legacy VPC should be allowed, got %v", errs)
	}

	repaired := legacy.DeepCopy()
	repaired.Spec.CIDRs = []string{"10.10.0.0/16"}
	if errs := s.ValidateUpdate(context.Background(), repaired, legacy); len(errs) != 0 {
		t.Fatalf("repairing the CIDR should be allowed, got %v", errs)
	}

	worse := legacy.DeepCopy()
	worse.Spec.CIDRs = []string{"still-not-a-cidr"}
	if errs := s.ValidateUpdate(context.Background(), worse, legacy); len(errs) == 0 {
		t.Fatal("changing the CIDR to garbage should be rejected")
	}
}
