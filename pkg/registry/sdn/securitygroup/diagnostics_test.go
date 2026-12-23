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

package securitygroup

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/lllamnyp/cozyplane/api/sdn"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

func diagnosticStatus(t testing.TB, errs field.ErrorList) []byte {
	t.Helper()
	if len(errs) == 0 {
		t.Fatal("invalid policy admitted")
	}
	status := apierrors.NewInvalid(schema.GroupKind{Group: sdn.GroupName, Kind: "SecurityGroup"}, "policy", errs).Status()
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// An oversized value is reported without being echoed, whichever field holds it.
func TestSecurityGroupOversizedValuesAreNotEchoed(t *testing.T) {
	strategy := NewStrategy(nil)
	canary := "input-canary-" + strings.Repeat("a", 1<<20)
	base := &sdn.SecurityGroup{Spec: sdn.SecurityGroupSpec{VPCRef: sdn.LocalVPCRef{Name: "vpc"}}}
	objects := []*sdn.SecurityGroup{base.DeepCopy(), base.DeepCopy(), base.DeepCopy(), base.DeepCopy()}
	objects[0].Spec.VPCRef.Name = canary
	objects[1].Spec.Ingress = []sdn.SecurityGroupRule{{From: sdn.SecurityGroupPeer{CIDR: canary}}}
	objects[2].Spec.Egress = []sdn.SecurityGroupEgressRule{{To: sdn.SecurityGroupPeer{Group: canary}}}
	objects[3].Spec.Ingress = []sdn.SecurityGroupRule{{From: sdn.SecurityGroupPeer{Group: "peer", VPC: &sdn.VPCRef{Namespace: canary, Name: canary}}}}
	for i, obj := range objects {
		for _, errs := range []field.ErrorList{strategy.Validate(t.Context(), obj), strategy.ValidateUpdate(t.Context(), obj, base)} {
			raw := diagnosticStatus(t, errs)
			if len(raw) > 1024 || strings.Contains(string(raw), "input-canary") {
				t.Errorf("case %d: %d causes/%d-byte APIStatus", i, len(errs), len(raw))
			}
		}
	}
}

// Every invalid rule is reported, each under its own index.
func TestSecurityGroupReportsEveryInvalidRule(t *testing.T) {
	sg := &sdn.SecurityGroup{Spec: sdn.SecurityGroupSpec{VPCRef: sdn.LocalVPCRef{Name: "vpc"}, Ingress: []sdn.SecurityGroupRule{
		{From: sdn.SecurityGroupPeer{CIDR: "invalid-prefix"}},
		{From: sdn.SecurityGroupPeer{CIDR: "10.0.0.0/24"}},
		{From: sdn.SecurityGroupPeer{Group: "peer"}, Ports: []sdn.SecurityGroupPort{{Protocol: "SCTP", Port: 65536}}},
	}}}
	errs := NewStrategy(nil).Validate(t.Context(), sg)
	var got []string
	for _, e := range errs {
		got = append(got, e.Field)
	}
	want := []string{"spec.ingress[0].from.cidr", "spec.ingress[2].ports[0].protocol", "spec.ingress[2].ports[0].port"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestSecurityGroupDiagnosticRecoveryAndImmutableVPC(t *testing.T) {
	strategy := NewStrategy(nil)
	peerVPC := &sdn.VPCRef{Namespace: "tenant-b", Name: "vpc-b"}
	obj := &sdn.SecurityGroup{Spec: sdn.SecurityGroupSpec{VPCRef: sdn.LocalVPCRef{Name: "vpc"}, PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"role": "app"}}, Ingress: []sdn.SecurityGroupRule{
		{From: sdn.SecurityGroupPeer{CIDR: "192.0.2.7/24"}, Ports: []sdn.SecurityGroupPort{{Protocol: "TCP", Port: 0}}},
		{From: sdn.SecurityGroupPeer{Group: "peer", VPC: peerVPC}, Ports: []sdn.SecurityGroupPort{{Protocol: "UDP", Port: 65535}}},
	}, Egress: make([]sdn.SecurityGroupEgressRule, 4096)}}
	for i := range obj.Spec.Egress {
		obj.Spec.Egress[i].To.CIDR = "::ffff:192.0.2.7/120"
	}
	obj.Spec.Egress[0].To.CIDR = "2001:db8::7/64"
	old := obj.DeepCopy()
	for _, errs := range []field.ErrorList{strategy.Validate(t.Context(), obj), strategy.ValidateUpdate(t.Context(), obj, old)} {
		if len(errs) != 0 {
			t.Fatalf("valid dual-family/group/port rules rejected: %v", errs)
		}
	}
	obj.Spec.Egress[4095].To.CIDR = strings.Repeat("a", 65)
	for _, errs := range []field.ErrorList{strategy.Validate(t.Context(), obj), strategy.ValidateUpdate(t.Context(), obj, old)} {
		if len(errs) != 1 || errs[0].Field != "spec.egress[4095].to.cidr" || len(diagnosticStatus(t, errs)) > 1024 {
			t.Fatal("late bad CIDR was admitted or diagnostics lost its index", errs)
		}
	}
	obj.Spec.Egress = old.DeepCopy().Spec.Egress
	obj.Spec.Ingress[1].From.VPC.Name = ""
	if errs := strategy.Validate(t.Context(), obj); len(errs) != 1 || errs[0].Field != "spec.ingress[1].from.vpc" {
		t.Fatal("incomplete peer anchor admitted", errs)
	}
	obj.Spec.Ingress = old.DeepCopy().Spec.Ingress
	if errs := strategy.ValidateUpdate(t.Context(), obj, old); len(errs) != 0 {
		t.Fatal("valid recovery rejected", errs)
	}
	obj.Spec.VPCRef.Name = "other"
	if errs := strategy.ValidateUpdate(t.Context(), obj, old); len(errs) != 1 || errs[0].Type != field.ErrorTypeForbidden {
		t.Fatal("VPC anchor mutation admitted", errs)
	}
}
