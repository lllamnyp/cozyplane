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

package portclaim

import (
	"context"
	"fmt"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/lllamnyp/cozyplane/api/sdn"
	"github.com/lllamnyp/cozyplane/api/sdn/install"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func newStrategyForTest(t *testing.T) portClaimStrategy {
	t.Helper()
	scheme := runtime.NewScheme()
	install.Install(scheme)
	return NewStrategy(scheme)
}

func claimWith(mac, ip string) *sdn.PortClaim {
	return &sdn.PortClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "vm1", Namespace: "team-a"},
		Spec:       sdn.PortClaimSpec{VPCRef: &sdn.VPCRef{Name: "vpc"}, MAC: mac, IP: ip},
	}
}

func TestPrepareForCreate(t *testing.T) {
	s := newStrategyForTest(t)
	pc := claimWith("", "")
	pc.Status.IP = "10.0.0.9"
	s.PrepareForCreate(context.Background(), pc)
	if pc.Status.IP != "" {
		t.Errorf("status not cleared: %+v", pc.Status)
	}
	if pc.Spec.VPCRef.Namespace != "team-a" {
		t.Errorf("vpcRef.namespace = %q, want the claim's namespace", pc.Spec.VPCRef.Namespace)
	}
	if !slices.Contains(pc.Finalizers, sdnv1alpha1.FinalizerPortClaim) {
		t.Errorf("finalizers = %v, want %s", pc.Finalizers, sdnv1alpha1.FinalizerPortClaim)
	}
	s.PrepareForCreate(context.Background(), pc)
	if len(pc.Finalizers) != 1 {
		t.Errorf("finalizer duplicated: %v", pc.Finalizers)
	}
}

func TestValidate(t *testing.T) {
	s := newStrategyForTest(t)
	cases := []struct {
		name    string
		obj     *sdn.PortClaim
		wantErr bool
	}{
		{"no request", claimWith("", ""), false},
		{"mac and v4", claimWith("02:00:00:00:00:01", "10.0.0.9"), false},
		{"v6", claimWith("", "fd00::9"), false},
		{"upper-case mac", claimWith("02:AA:00:00:00:01", ""), true},
		{"multicast mac", claimWith("03:00:00:00:00:01", ""), true},
		{"zero mac", claimWith("00:00:00:00:00:00", ""), true},
		{"gateway mac", claimWith(sdnv1alpha1.GatewayMAC, ""), true},
		{"eui-64", claimWith("02:00:00:00:00:00:00:01", ""), true},
		{"non-canonical ip", claimWith("", "fd00:0::9"), true},
		{"not an ip", claimWith("", "vm1"), true},
		{"default network", &sdn.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "a"}}, false},
		{"default network with mac", &sdn.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "a"},
			Spec: sdn.PortClaimSpec{MAC: "02:00:00:00:00:01"}}, false},
		{"default network with ip", &sdn.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "a"},
			Spec: sdn.PortClaimSpec{IP: "10.244.0.9"}}, true},
		{"vpc without name", &sdn.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "a"},
			Spec: sdn.PortClaimSpec{VPCRef: &sdn.VPCRef{}}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := s.Validate(context.Background(), tc.obj)
			if (len(errs) > 0) != tc.wantErr {
				t.Errorf("errs = %v, wantErr %v", errs, tc.wantErr)
			}
		})
	}
}

func TestSpecImmutable(t *testing.T) {
	s := newStrategyForTest(t)
	old := claimWith("02:00:00:00:00:01", "")
	changed := claimWith("02:00:00:00:00:02", "")
	if errs := s.ValidateUpdate(context.Background(), changed, old); len(errs) == 0 {
		t.Error("spec change accepted")
	}
	if errs := s.ValidateUpdate(context.Background(), claimWith("02:00:00:00:00:01", ""), old); len(errs) != 0 {
		t.Errorf("unchanged spec refused: %v", errs)
	}
	dropped := claimWith("02:00:00:00:00:01", "")
	dropped.Spec.VPCRef = nil
	if errs := s.ValidateUpdate(context.Background(), dropped, old); len(errs) == 0 {
		t.Error("moving the claim to the default network accepted")
	}
}

func TestPrepareForCreateDefaultNetwork(t *testing.T) {
	s := newStrategyForTest(t)
	pc := &sdn.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: "vm1", Namespace: "team-a"}}
	s.PrepareForCreate(context.Background(), pc)
	if pc.Spec.VPCRef != nil {
		t.Errorf("vpcRef = %+v, want none on a default-network claim", pc.Spec.VPCRef)
	}
}

func TestPinnedStatusImmutable(t *testing.T) {
	ss := NewStatusStrategy(newStrategyForTest(t))
	old := claimWith("", "")
	pinned := claimWith("", "")
	pinned.Status = sdn.PortClaimStatus{IP: "10.0.0.9", MAC: "02:00:00:00:00:01"}
	if errs := ss.ValidateUpdate(context.Background(), pinned, old); len(errs) != 0 {
		t.Errorf("first pin refused: %v", errs)
	}
	moved := claimWith("", "")
	moved.Status = sdn.PortClaimStatus{IP: "10.0.0.10", MAC: "02:00:00:00:00:02"}
	if errs := ss.ValidateUpdate(context.Background(), moved, pinned); len(errs) != 2 {
		t.Errorf("errs = %v, want ip and mac refused", errs)
	}
}

func TestPinnedStatusIPs(t *testing.T) {
	ss := NewStatusStrategy(newStrategyForTest(t))
	legacy := claimWith("", "")
	legacy.Status = sdn.PortClaimStatus{IP: "10.0.0.9", MAC: "02:00:00:00:00:01"}
	pinned := claimWith("", "")
	pinned.Status = sdn.PortClaimStatus{IP: "10.0.0.9", IPs: []string{"10.0.0.9"}, MAC: "02:00:00:00:00:01"}
	if errs := ss.ValidateUpdate(context.Background(), pinned, legacy); len(errs) != 0 {
		t.Errorf("filling ips on a claim pinned before them refused: %v", errs)
	}
	grown := claimWith("", "")
	grown.Status = sdn.PortClaimStatus{IP: "10.0.0.9", IPs: []string{"10.0.0.9", "fd00::9"}, MAC: "02:00:00:00:00:01"}
	if errs := ss.ValidateUpdate(context.Background(), grown, pinned); len(errs) != 0 {
		t.Errorf("adding a family refused: %v", errs)
	}
	changed := claimWith("", "")
	changed.Status = sdn.PortClaimStatus{IP: "10.0.0.9", IPs: []string{"10.0.0.9", "fd00::8"}, MAC: "02:00:00:00:00:01"}
	if errs := ss.ValidateUpdate(context.Background(), changed, grown); len(errs) != 1 {
		t.Errorf("errs = %v, want a changed address refused", errs)
	}
	if errs := ss.ValidateUpdate(context.Background(), pinned, grown); len(errs) != 1 {
		t.Errorf("errs = %v, want a dropped address refused", errs)
	}
	twoV4 := claimWith("", "")
	twoV4.Status = sdn.PortClaimStatus{IP: "10.0.0.9", IPs: []string{"10.0.0.9", "10.0.0.10"}, MAC: "02:00:00:00:00:01"}
	if errs := ss.ValidateUpdate(context.Background(), twoV4, pinned); len(errs) != 1 {
		t.Errorf("errs = %v, want a second address of one family refused", errs)
	}
	mismatched := claimWith("", "")
	mismatched.Status = sdn.PortClaimStatus{IP: "fd00::9", IPs: []string{"10.0.0.9", "fd00::9"}}
	if errs := ss.ValidateUpdate(context.Background(), mismatched, claimWith("", "")); len(errs) != 1 {
		t.Errorf("errs = %v, want ip that is not the first of ips refused", errs)
	}
}

func TestValidateSecondaryAddress(t *testing.T) {
	child := func(mutate func(*sdn.PortClaim)) *sdn.PortClaim {
		pc := &sdn.PortClaim{Spec: sdn.PortClaimSpec{
			VPCRef:    &sdn.VPCRef{Name: "vpc"},
			ParentRef: &sdn.LocalPortClaimRef{Name: "vm1"},
		}}
		pc.Name = "vm1-b"
		mutate(pc)
		return pc
	}
	cases := map[string]struct {
		pc *sdn.PortClaim
		ok bool
	}{
		"a secondary address":       {child(func(*sdn.PortClaim) {}), true},
		"with a requested address":  {child(func(pc *sdn.PortClaim) { pc.Spec.IP = "10.0.0.9" }), true},
		"with a MAC":                {child(func(pc *sdn.PortClaim) { pc.Spec.MAC = "02:00:00:00:00:01" }), false},
		"on the default network":    {child(func(pc *sdn.PortClaim) { pc.Spec.VPCRef = nil }), false},
		"without a parent name":     {child(func(pc *sdn.PortClaim) { pc.Spec.ParentRef.Name = "" }), false},
		"naming itself as a parent": {child(func(pc *sdn.PortClaim) { pc.Spec.ParentRef.Name = "vm1-b" }), false},
	}
	for name, c := range cases {
		if errs := newStrategyForTest(t).Validate(t.Context(), c.pc); (len(errs) == 0) != c.ok {
			t.Errorf("%s: errors %v, want valid=%v", name, errs, c.ok)
		}
	}
}

func TestSecurityGroupsOnAClaim(t *testing.T) {
	vpc := &sdn.VPCRef{Namespace: "team-a", Name: "vpc-a"}
	var many []string
	for i := range 17 {
		many = append(many, fmt.Sprintf("g%d", i))
	}
	for _, test := range []struct {
		name  string
		spec  sdn.PortClaimSpec
		field string
	}{
		{"a list", sdn.PortClaimSpec{VPCRef: vpc, SecurityGroups: []string{"web", "db"}}, ""},
		{"sixteen", sdn.PortClaimSpec{VPCRef: vpc, SecurityGroups: many[:16]}, ""},
		{"seventeen", sdn.PortClaimSpec{VPCRef: vpc, SecurityGroups: many}, "spec.securityGroups"},
		{"a duplicate", sdn.PortClaimSpec{VPCRef: vpc, SecurityGroups: []string{"web", "web"}}, "spec.securityGroups[1]"},
		{"a bad name", sdn.PortClaimSpec{VPCRef: vpc, SecurityGroups: []string{"web", "Bad/Name"}}, "spec.securityGroups[1]"},
		{"the default network", sdn.PortClaimSpec{SecurityGroups: []string{"web"}}, "spec.securityGroups"},
		{"a secondary address", sdn.PortClaimSpec{VPCRef: vpc, ParentRef: &sdn.LocalPortClaimRef{Name: "vm"}, SecurityGroups: []string{"web"}}, "spec.securityGroups"},
	} {
		t.Run(test.name, func(t *testing.T) {
			errs := NewStrategy(nil).Validate(context.Background(), &sdn.PortClaim{Spec: test.spec})
			if test.field == "" && len(errs) != 0 {
				t.Fatalf("rejected: %v", errs)
			}
			if test.field != "" && (len(errs) != 1 || errs[0].Field != test.field) {
				t.Fatalf("errors %v, want one on %s", errs, test.field)
			}
		})
	}
}

// A claim's SecurityGroups are the one part of its spec that can change.
func TestSecurityGroupsAreMutable(t *testing.T) {
	old := &sdn.PortClaim{Spec: sdn.PortClaimSpec{VPCRef: &sdn.VPCRef{Namespace: "team-a", Name: "vpc-a"}, SecurityGroups: []string{"web"}}}
	strategy := NewStrategy(nil)

	next := old.DeepCopy()
	next.Spec.SecurityGroups = []string{"db", "web"}
	if errs := strategy.ValidateUpdate(context.Background(), next, old); len(errs) != 0 {
		t.Fatalf("changing the groups rejected: %v", errs)
	}
	next.Spec.SecurityGroups = []string{"web", "web"}
	if errs := strategy.ValidateUpdate(context.Background(), next, old); len(errs) != 1 {
		t.Fatalf("an invalid list admitted on update: %v", errs)
	}
	next = old.DeepCopy()
	next.Spec.IP = "10.0.0.9"
	if errs := strategy.ValidateUpdate(context.Background(), next, old); len(errs) != 1 || errs[0].Type != field.ErrorTypeForbidden {
		t.Fatalf("changing the address admitted: %v", errs)
	}
}
