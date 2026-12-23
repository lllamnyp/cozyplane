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

package sdn

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func sg(ns, name, vpc string, created time.Time) *sdnv1alpha1.SecurityGroup {
	return &sdnv1alpha1.SecurityGroup{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(created)},
		Spec:       sdnv1alpha1.SecurityGroupSpec{VPCRef: sdnv1alpha1.LocalVPCRef{Name: vpc}},
	}
}

func reconcileSG(t *testing.T, r *SecurityGroupReconciler, ns, name string) *sdnv1alpha1.SecurityGroup {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := &sdnv1alpha1.SecurityGroup{}
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, got); err != nil {
		t.Fatalf("get: %v", err)
	}
	return got
}

// Two groups in the same VPC get distinct ids; a group in another VPC reuses the
// low id (ids are per-VPC, since the datapath keys them by net).
func TestSecurityGroupIDAllocationPerVPC(t *testing.T) {
	t0 := time.Now()
	a := sg("team-a", "web", "vpc-a", t0)
	b := sg("team-a", "db", "vpc-a", t0.Add(time.Second))
	other := sg("team-a", "web", "vpc-b", t0) // same name, different VPC
	// distinct object names within the namespace
	other.Name = "web-b"
	other.Spec.VPCRef.Name = "vpc-b"
	c := fake.NewClientBuilder().WithScheme(svcScheme(t)).
		WithObjects(a, b, other).
		WithStatusSubresource(&sdnv1alpha1.SecurityGroup{}).
		Build()
	r := &SecurityGroupReconciler{Client: c}

	gotA := reconcileSG(t, r, "team-a", "web")
	gotB := reconcileSG(t, r, "team-a", "db")
	gotOther := reconcileSG(t, r, "team-a", "web-b")

	if gotA.Status.ID != 1 {
		t.Errorf("web id = %d, want 1", gotA.Status.ID)
	}
	if gotB.Status.ID != 2 {
		t.Errorf("db id = %d, want 2 (same VPC, must differ)", gotB.Status.ID)
	}
	if gotOther.Status.ID != 1 {
		t.Errorf("web-b id = %d, want 1 (different VPC reuses ids)", gotOther.Status.ID)
	}
	if gotA.Status.Phase != sdnv1alpha1.SecurityGroupPhaseReady {
		t.Errorf("web phase = %q, want Ready", gotA.Status.Phase)
	}
}

// Two groups in the same VPC that ended up with the same id: the younger yields
// (deterministic tiebreak), so the collision repairs to distinct ids.
func TestSecurityGroupDuplicateIDRepair(t *testing.T) {
	t0 := time.Now()
	older := sg("team-a", "web", "vpc-a", t0)
	older.Status.ID = 1
	younger := sg("team-a", "db", "vpc-a", t0.Add(time.Second))
	younger.Status.ID = 1 // duplicate
	c := fake.NewClientBuilder().WithScheme(svcScheme(t)).
		WithObjects(older, younger).
		WithStatusSubresource(&sdnv1alpha1.SecurityGroup{}).
		Build()
	r := &SecurityGroupReconciler{Client: c}

	// Younger reconciles first: it loses the tiebreak and releases its id.
	gotYounger := reconcileSG(t, r, "team-a", "db")
	if gotYounger.Status.ID == 1 {
		t.Fatalf("younger kept id 1; expected it to yield")
	}
	// Re-allocate the younger; it must land on a free id (2), not collide again.
	gotYounger = reconcileSG(t, r, "team-a", "db")
	if gotYounger.Status.ID != 2 {
		t.Errorf("younger re-allocated id = %d, want 2", gotYounger.Status.ID)
	}
	gotOlder := reconcileSG(t, r, "team-a", "web")
	if gotOlder.Status.ID != 1 {
		t.Errorf("older id = %d, want 1 kept", gotOlder.Status.ID)
	}
}

// A Port resolves the groups its claim or its annotation names; a name with no group closes it.
func membershipPort(name, ip string) *sdnv1alpha1.Port {
	return &sdnv1alpha1.Port{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       sdnv1alpha1.PortSpec{VPCRef: sdnv1alpha1.VPCRef{Namespace: "team-a", Name: "vpc-a"}, IP: ip},
	}
}

func resolveMembership(t *testing.T, c client.Client, name string) *sdnv1alpha1.Port {
	t.Helper()
	r := &PortMembershipReconciler{Client: c}
	key := types.NamespacedName{Name: name}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("reconcile %s: %v", name, err)
	}
	got := &sdnv1alpha1.Port{}
	if err := c.Get(context.Background(), key, got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPortMembershipResolution(t *testing.T) {
	web := sg("team-a", "web", "vpc-a", time.Now())
	web.Status.ID = 7
	db := sg("team-a", "db", "vpc-a", time.Now())
	db.Status.ID = 3
	other := sg("team-a", "web-b", "vpc-b", time.Now())
	other.Status.ID = 9
	pending := sg("team-a", "pending", "vpc-a", time.Now())

	annotated := membershipPort("v101.10-70-0-4", "10.70.0.4")
	annotated.Annotations = map[string]string{sdnv1alpha1.AnnotationSecurityGroups: "web, db"}
	plain := membershipPort("v101.10-70-0-5", "10.70.0.5")

	claim := &sdnv1alpha1.PortClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "vm"},
		Spec:       sdnv1alpha1.PortClaimSpec{SecurityGroups: []string{"web"}},
	}
	child := &sdnv1alpha1.PortClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "vm-extra"},
		Spec:       sdnv1alpha1.PortClaimSpec{ParentRef: &sdnv1alpha1.LocalPortClaimRef{Name: "vm"}},
	}
	claimed := membershipPort("v101.10-70-0-6", "10.70.0.6")
	claimed.Labels = map[string]string{sdnv1alpha1.LabelClaimNamespace: "team-a", sdnv1alpha1.LabelClaimName: "vm"}
	// A claimed Port takes the claim's groups, whatever its pod's annotation says.
	claimed.Annotations = map[string]string{sdnv1alpha1.AnnotationSecurityGroups: "db"}
	secondary := membershipPort("v101.10-70-0-7", "10.70.0.7")
	secondary.Labels = map[string]string{sdnv1alpha1.LabelClaimNamespace: "team-a", sdnv1alpha1.LabelClaimName: "vm-extra"}

	typo := membershipPort("v101.10-70-0-8", "10.70.0.8")
	typo.Annotations = map[string]string{sdnv1alpha1.AnnotationSecurityGroups: "web,wbe,web-b,pending"}
	invalid := membershipPort("v101.10-70-0-9", "10.70.0.9")
	invalid.Annotations = map[string]string{sdnv1alpha1.AnnotationSecurityGroups: "web,,db"}

	c := fake.NewClientBuilder().WithScheme(svcScheme(t)).
		WithObjects(web, db, other, pending, claim, child, annotated, plain, claimed, secondary, typo, invalid).
		WithStatusSubresource(&sdnv1alpha1.Port{}).
		Build()

	const unresolved = sdnv1alpha1.SecurityGroupIDUnresolved
	for _, test := range []struct {
		port   *sdnv1alpha1.Port
		want   []int32
		reason string
	}{
		{annotated, []int32{3, 7}, "Resolved"},
		{plain, nil, ""},
		{claimed, []int32{7}, "Resolved"},
		{secondary, []int32{7}, "Resolved"},
		{typo, []int32{7, unresolved}, "GroupNotFound"},
		{invalid, []int32{unresolved}, "InvalidAnnotation"},
	} {
		got := resolveMembership(t, c, test.port.Name)
		if !slices.Equal(got.Status.Groups, test.want) {
			t.Errorf("%s: groups %v, want %v", test.port.Name, got.Status.Groups, test.want)
		}
		reason := ""
		if cond := apimeta.FindStatusCondition(got.Status.Conditions, sdnv1alpha1.PortConditionGroupsResolved); cond != nil {
			reason = cond.Reason
		}
		if reason != test.reason {
			t.Errorf("%s: condition reason %q, want %q", test.port.Name, reason, test.reason)
		}
	}

	// The group appears: the Port that named it early resolves it.
	wbe := sg("team-a", "wbe", "vpc-a", time.Now())
	wbe.Status.ID = 11
	if err := c.Create(context.Background(), wbe); err != nil {
		t.Fatal(err)
	}
	pending.Status.ID = 12
	if err := c.Update(context.Background(), pending); err != nil {
		t.Fatal(err)
	}
	got := resolveMembership(t, c, typo.Name)
	if !slices.Equal(got.Status.Groups, []int32{7, 11, 12, unresolved}) {
		t.Errorf("groups %v after two of three missing groups appeared", got.Status.Groups)
	}

	// The claim's list changes: its Port and its secondary address follow.
	claim.Spec.SecurityGroups = nil
	if err := c.Update(context.Background(), claim); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*sdnv1alpha1.Port{claimed, secondary} {
		got := resolveMembership(t, c, p.Name)
		if len(got.Status.Groups) != 0 || !apimeta.IsStatusConditionTrue(got.Status.Conditions, sdnv1alpha1.PortConditionGroupsResolved) {
			t.Errorf("%s: groups %v conditions %+v after the claim dropped its groups", p.Name, got.Status.Groups, got.Status.Conditions)
		}
	}
}

func TestSecurityGroupIDAllocationPastBitmap(t *testing.T) {
	t0 := time.Now()
	var objs []client.Object
	for i := 1; i <= 100; i++ {
		objs = append(objs, sg("team-a", fmt.Sprintf("g%03d", i), "vpc-a", t0.Add(time.Duration(i)*time.Second)))
	}
	c := fake.NewClientBuilder().WithScheme(svcScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&sdnv1alpha1.SecurityGroup{}).
		Build()
	r := &SecurityGroupReconciler{Client: c}
	for i := 1; i <= 100; i++ {
		got := reconcileSG(t, r, "team-a", fmt.Sprintf("g%03d", i))
		if got.Status.ID != int32(i) || got.Status.Phase != sdnv1alpha1.SecurityGroupPhaseReady {
			t.Fatalf("group %d: id=%d phase=%q", i, got.Status.ID, got.Status.Phase)
		}
	}
}

// A Port more groups select than the datapath enforces keeps the lowest ids
// and says so; back within the limit, it reports that too.
