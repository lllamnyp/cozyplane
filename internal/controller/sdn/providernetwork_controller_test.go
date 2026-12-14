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
	"testing"

	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func vlanNetwork(vpcNS, vpcName string) *sdnv1alpha1.ProviderNetwork {
	pn := &sdnv1alpha1.ProviderNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vlan139"},
		Spec: sdnv1alpha1.ProviderNetworkSpec{
			Link: sdnv1alpha1.ProviderNetworkLink{Interface: "bond0", VLANID: 139,
				NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"rack": "r1"}}},
			MTU:    1500,
			Subnet: sdnv1alpha1.ProviderNetworkSubnet{CIDRs: []string{"10.139.0.0/24"}, Gateway: "10.139.0.1"},
		},
	}
	if vpcName != "" {
		pn.Spec.VPCRef = &sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpcName}
	}
	return pn
}

func vlanVPC(network string, cidr string) *sdnv1alpha1.VPC {
	return &sdnv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Name: "legacy", Namespace: "tenant-a"},
		Spec: sdnv1alpha1.VPCSpec{CIDRs: []string{cidr},
			ProviderNetworkRef: &sdnv1alpha1.ProviderNetworkRef{Name: network}},
	}
}

func node(name string, labels map[string]string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

func reconcileVPC(t *testing.T, c client.Client, name string) *sdnv1alpha1.VPC {
	t.Helper()
	r := &VPCReconciler{Client: c, Scheme: c.Scheme()}
	key := types.NamespacedName{Namespace: "tenant-a", Name: name}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("reconcile VPC: %v", err)
	}
	got := &sdnv1alpha1.VPC{}
	if err := c.Get(context.Background(), key, got); err != nil {
		t.Fatalf("get VPC: %v", err)
	}
	return got
}

// The two halves: a VLAN-backed VPC is Ready only while the network names it
// back with the same subnet; it keeps its VNI either way.
func TestVPCReadyOnlyWhenHalvesMatch(t *testing.T) {
	cases := []struct {
		name       string
		pn         *sdnv1alpha1.ProviderNetwork
		vpc        *sdnv1alpha1.VPC
		wantReady  bool
		wantReason string
	}{
		{"bound", vlanNetwork("tenant-a", "legacy"), vlanVPC("vlan139", "10.139.0.0/24"), true, sdnv1alpha1.ProviderNetworkReasonBound},
		{"network missing", nil, vlanVPC("vlan139", "10.139.0.0/24"), false, sdnv1alpha1.ProviderNetworkReasonNotFound},
		{"network names nobody", vlanNetwork("", ""), vlanVPC("vlan139", "10.139.0.0/24"), false, sdnv1alpha1.ProviderNetworkReasonNoVPC},
		{"network names another VPC", vlanNetwork("tenant-b", "legacy"), vlanVPC("vlan139", "10.139.0.0/24"), false, sdnv1alpha1.ProviderNetworkReasonNotNamed},
		{"CIDR differs", vlanNetwork("tenant-a", "legacy"), vlanVPC("vlan139", "10.139.1.0/24"), false, sdnv1alpha1.ProviderNetworkReasonCIDRMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(testScheme(t)).
				WithStatusSubresource(&sdnv1alpha1.VPC{}).WithObjects(tc.vpc)
			if tc.pn != nil {
				b = b.WithObjects(tc.pn)
			}
			got := reconcileVPC(t, b.Build(), "legacy")
			if got.Status.VNI == 0 {
				t.Fatal("a VLAN-backed VPC got no VNI")
			}
			if ready := got.Status.Phase == sdnv1alpha1.VPCPhaseReady; ready != tc.wantReady {
				t.Fatalf("phase = %q, want ready=%v", got.Status.Phase, tc.wantReady)
			}
			c := apimeta.FindStatusCondition(got.Status.Conditions, sdnv1alpha1.VPCConditionProviderNetworkBound)
			if c == nil || c.Reason != tc.wantReason {
				t.Fatalf("condition = %+v, want reason %q", c, tc.wantReason)
			}
		})
	}
}

// An overlay VPC carries no binding condition at all.
func TestOverlayVPCHasNoBindingCondition(t *testing.T) {
	v := vlanVPC("", "10.0.0.0/24")
	v.Spec.ProviderNetworkRef = nil
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).
		WithStatusSubresource(&sdnv1alpha1.VPC{}).WithObjects(v).Build()
	got := reconcileVPC(t, c, "legacy")
	if got.Status.Phase != sdnv1alpha1.VPCPhaseReady {
		t.Fatalf("overlay VPC phase = %q", got.Status.Phase)
	}
	if apimeta.FindStatusCondition(got.Status.Conditions, sdnv1alpha1.VPCConditionProviderNetworkBound) != nil {
		t.Fatal("overlay VPC carries a ProviderNetworkBound condition")
	}
}

func TestProviderNetworkStatus(t *testing.T) {
	s := testScheme(t)
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	vpc := vlanVPC("vlan139", "10.139.0.0/24")
	vpc.Status.VNI = 1042
	pn := vlanNetwork("tenant-a", "legacy")
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&sdnv1alpha1.ProviderNetwork{}).
		WithObjects(pn, vpc,
			node("n1", map[string]string{"rack": "r1", pn.NodeLabel(): ""}),
			node("n2", map[string]string{"rack": "r1"}),
			node("n3", map[string]string{"rack": "r2", pn.NodeLabel(): ""}), // not selected
		).Build()
	r := &ProviderNetworkReconciler{Client: c}
	key := types.NamespacedName{Name: "vlan139"}
	reconcile := func() *sdnv1alpha1.ProviderNetwork {
		t.Helper()
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		got := &sdnv1alpha1.ProviderNetwork{}
		if err := c.Get(context.Background(), key, got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	got := reconcile()
	if got.Status.VPCVNI != 1042 {
		t.Errorf("vpcVNI = %d, want 1042", got.Status.VPCVNI)
	}
	if got.Status.Nodes != (sdnv1alpha1.ProviderNetworkNodes{Ready: 1, Selected: 2}) {
		t.Errorf("nodes = %+v, want ready 1 of 2 selected", got.Status.Nodes)
	}
	if !apimeta.IsStatusConditionTrue(got.Status.Conditions, sdnv1alpha1.ProviderNetworkConditionBound) {
		t.Error("Bound is not True")
	}
	if apimeta.IsStatusConditionTrue(got.Status.Conditions, sdnv1alpha1.ProviderNetworkConditionRealized) {
		t.Error("Realized is True with one selected node missing the link")
	}

	// Revocation: the operator clears vpcRef.
	got.Spec.VPCRef = nil
	if err := c.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	got = reconcile()
	if got.Status.VPCVNI != 0 || apimeta.IsStatusConditionTrue(got.Status.Conditions, sdnv1alpha1.ProviderNetworkConditionBound) {
		t.Errorf("after revocation: vpcVNI=%d conditions=%+v", got.Status.VPCVNI, got.Status.Conditions)
	}
}
