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
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

const (
	defaultV4 = "10.244.3.4"
	defaultV6 = "fd00:10:244::34"
)

func newDefaultPortClaim(name, uid string) *sdnv1alpha1.PortClaim {
	c := newPortClaim(name, uid)
	c.Spec.VPCRef = nil
	return c
}

func claimedFabricIP(addr, claim, uid, node, podName, podUID string) *localv1alpha1.FabricIP {
	return &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{
			Name: localv1alpha1.FabricIPName(addr),
			Labels: map[string]string{
				localv1alpha1.LabelFabricClaimNamespace: "tenant",
				localv1alpha1.LabelFabricClaimName:      claim,
				localv1alpha1.LabelFabricClaimUID:       uid,
			},
		},
		Spec: localv1alpha1.FabricIPSpec{
			Address: addr, Node: node, MAC: "02:00:00:00:00:34",
			PodNamespace: "tenant", PodName: podName, PodUID: podUID,
			ClaimRef: &localv1alpha1.PortClaimRef{Namespace: "tenant", Name: claim, UID: uid},
		},
	}
}

func getFabricIP(t *testing.T, r *PortClaimReconciler, addr string) *localv1alpha1.FabricIP {
	t.Helper()
	f := &localv1alpha1.FabricIP{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: localv1alpha1.FabricIPName(addr)}, f); err != nil {
		t.Fatalf("get fabricip %s: %v", addr, err)
	}
	return f
}

// Stopping a VM deletes its pods; the FabricIPs stay, detached, with the identity pinned on the claim.
func TestDefaultPortClaimDetachesWithoutPods(t *testing.T) {
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"),
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"),
		claimedFabricIP(defaultV6, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")

	for _, addr := range []string{defaultV4, defaultV6} {
		if f := getFabricIP(t, r, addr); f.Spec.Node != "" {
			t.Errorf("fabricip %s still on %q", addr, f.Spec.Node)
		}
	}
	c := getClaim(t, r, "vm1")
	if c.Status.IP != defaultV4 || !slices.Equal(c.Status.IPs, []string{defaultV4, defaultV6}) || c.Status.MAC != "02:00:00:00:00:34" {
		t.Errorf("status = %+v, want the pinned addresses, v4 first, and MAC", c.Status)
	}
	if got := boundReason(t, r); got != "False/Detached" {
		t.Errorf("Bound = %s, want False/Detached", got)
	}
}

// A restarted VM's new pod on another node gets the FabricIPs.
func TestDefaultPortClaimRebindsNewPod(t *testing.T) {
	pod := claimPod("launcher-b", "pod-b", "node-b", corev1.PodRunning)
	pod.Status.PodIPs = []corev1.PodIP{{IP: defaultV6}, {IP: defaultV4}}
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"), pod,
		claimedFabricIP(defaultV4, "vm1", "u1", "", "launcher-a", "pod-a"),
		claimedFabricIP(defaultV6, "vm1", "u1", "", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")

	for _, addr := range []string{defaultV4, defaultV6} {
		if f := getFabricIP(t, r, addr); f.Spec.Node != "node-b" || f.Spec.PodUID != "pod-b" || f.Spec.PodName != "launcher-b" {
			t.Errorf("fabricip %s not re-pointed: %+v", addr, f.Spec)
		}
	}
	c := getClaim(t, r, "vm1")
	if !slices.Equal(c.Status.IPs, []string{defaultV6, defaultV4}) || c.Status.IP != defaultV6 {
		t.Errorf("status ips = %v / %s, want the pod's order", c.Status.IPs, c.Status.IP)
	}
	if got := boundReason(t, r); got != "True/PodBound" {
		t.Errorf("Bound = %s, want True/PodBound", got)
	}
}

func TestDefaultPortClaimCutover(t *testing.T) {
	source := claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning)
	target := claimPod("launcher-b", "pod-b", "node-b", corev1.PodRunning)
	ctx := context.Background()

	// Migration in flight: the source's node keeps the address.
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"), source, target,
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV4); f.Spec.Node != "node-a" {
		t.Fatalf("in-flight migration moved the address to %q", f.Spec.Node)
	}

	// The target's agent took the address on the guest's announcement; the controller follows the target pod.
	f := getFabricIP(t, r, defaultV4)
	f.Spec.Node = "node-b"
	if err := r.Update(ctx, f); err != nil {
		t.Fatal(err)
	}
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV4); f.Spec.Node != "node-b" || f.Spec.PodUID != "pod-b" {
		t.Fatalf("announced cutover not kept: %+v", f.Spec)
	}

	// No announcement: the source exits and the address follows the only live pod.
	r = newPCReconciler(t, newDefaultPortClaim("vm1", "u1"), target,
		claimPod("launcher-a", "pod-a", "node-a", corev1.PodSucceeded),
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV4); f.Spec.Node != "node-b" || f.Spec.PodUID != "pod-b" {
		t.Fatalf("address did not follow the target after the source exited: %+v", f.Spec)
	}
}

// Deleting the claim leaves a running pod's address reserved to that pod and frees the rest.
func TestDefaultPortClaimDeletionReleasesFabricIPs(t *testing.T) {
	ctx := context.Background()
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"),
		claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning),
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"),
		claimedFabricIP(defaultV6, "vm1", "u1", "", "launcher-x", "pod-x"))
	if err := r.Delete(ctx, getClaim(t, r, "vm1")); err != nil {
		t.Fatal(err)
	}
	reconcileClaim(t, r, "vm1")

	f := getFabricIP(t, r, defaultV4)
	if f.Labels[localv1alpha1.LabelFabricClaimUID] != "" || f.Labels[localv1alpha1.LabelFabricPodUID] != "pod-a" ||
		f.Labels[localv1alpha1.LabelFabricNode] != "node-a" || f.Spec.MAC != "" || f.Spec.ClaimRef != nil {
		t.Errorf("running pod's address not handed to it: %+v %+v", f.Labels, f.Spec)
	}
	if err := r.Get(ctx, types.NamespacedName{Name: localv1alpha1.FabricIPName(defaultV6)}, &localv1alpha1.FabricIP{}); !apierrors.IsNotFound(err) {
		t.Errorf("detached address not deleted: %v", err)
	}

	reconcileClaim(t, r, "vm1")
	if err := r.Get(ctx, types.NamespacedName{Namespace: "tenant", Name: "vm1"}, &sdnv1alpha1.PortClaim{}); !apierrors.IsNotFound(err) {
		t.Fatalf("claim still present after its addresses were released: %v", err)
	}
}

func TestDefaultPortClaimReleasesAnEarlierClaimsFabricIPs(t *testing.T) {
	ctx := context.Background()
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u2"),
		claimedFabricIP(defaultV4, "vm1", "u1", "", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")
	if err := r.Get(ctx, types.NamespacedName{Name: localv1alpha1.FabricIPName(defaultV4)}, &localv1alpha1.FabricIP{}); !apierrors.IsNotFound(err) {
		t.Fatalf("earlier claim's fabricip kept: %v", err)
	}
	if got := boundReason(t, r); got != "False/NoPort" {
		t.Errorf("Bound = %s, want False/NoPort", got)
	}
}

// The agent's repair pass re-creates a lost record as the pod's ordinary FabricIP; the controller takes it back into the claim.
func TestDefaultPortClaimRepairsRecreatedFabricIP(t *testing.T) {
	claim := newDefaultPortClaim("vm1", "u1")
	claim.Status = sdnv1alpha1.PortClaimStatus{IP: defaultV4, IPs: []string{defaultV4}, MAC: "02:00:00:00:00:34"}
	healed := &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName(defaultV4), Labels: map[string]string{
			localv1alpha1.LabelFabricPodUID:       "pod-a",
			localv1alpha1.LabelFabricPodNamespace: "tenant",
			localv1alpha1.LabelFabricNode:         "node-a",
		}},
		Spec: localv1alpha1.FabricIPSpec{Address: defaultV4, Node: "node-a", PodNamespace: "tenant", PodName: "launcher-a", PodUID: "pod-a"},
	}
	r := newPCReconciler(t, claim, healed, claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning))
	reconcileClaim(t, r, "vm1")

	f := getFabricIP(t, r, defaultV4)
	if f.Spec.ClaimRef == nil || f.Spec.ClaimRef.UID != "u1" || f.Labels[localv1alpha1.LabelFabricClaimUID] != "u1" ||
		f.Labels[localv1alpha1.LabelFabricPodUID] != "" || f.Spec.MAC != "02:00:00:00:00:34" {
		t.Errorf("re-created fabricip not taken back: %+v %+v", f.Labels, f.Spec)
	}
	if got := boundReason(t, r); got != "True/PodBound" {
		t.Errorf("Bound = %s, want True/PodBound", got)
	}
}

// A pod that does not name the claim never has its address taken into it.
func TestDefaultPortClaimRepairIgnoresOtherPods(t *testing.T) {
	claim := newDefaultPortClaim("vm1", "u1")
	claim.Status = sdnv1alpha1.PortClaimStatus{IP: defaultV4, IPs: []string{defaultV4}, MAC: "02:00:00:00:00:34"}
	other := claimPod("other", "pod-o", "node-a", corev1.PodRunning)
	other.Annotations = nil
	held := &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName(defaultV4), Labels: map[string]string{localv1alpha1.LabelFabricPodUID: "pod-o"}},
		Spec:       localv1alpha1.FabricIPSpec{Address: defaultV4, Node: "node-a", PodNamespace: "tenant", PodName: "other", PodUID: "pod-o"},
	}
	r := newPCReconciler(t, claim, held, other)
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV4); f.Labels[localv1alpha1.LabelFabricClaimUID] != "" {
		t.Errorf("another pod's address taken into the claim: %+v", f.Labels)
	}
}

func TestMapFabricIPToClaim(t *testing.T) {
	reqs := mapFabricIPToClaim(context.Background(), claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	if len(reqs) != 1 || reqs[0].Namespace != "tenant" || reqs[0].Name != "vm1" {
		t.Errorf("reqs = %v", reqs)
	}
	if reqs := mapFabricIPToClaim(context.Background(), &localv1alpha1.FabricIP{}); len(reqs) != 0 {
		t.Errorf("an ordinary fabricip enqueued %v", reqs)
	}
}

// The CNI creates a dual-stack claim's FabricIPs one at a time; a reconcile between them must not pin only the first.
func TestDefaultPortClaimStatusGainsALaterFamily(t *testing.T) {
	ctx := context.Background()
	pod := claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning)
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"), pod,
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")
	if got := getClaim(t, r, "vm1").Status.IPs; !slices.Equal(got, []string{defaultV4}) {
		t.Fatalf("status ips = %v after the first family", got)
	}
	if err := r.Create(ctx, claimedFabricIP(defaultV6, "vm1", "u1", "node-a", "launcher-a", "pod-a")); err != nil {
		t.Fatal(err)
	}
	reconcileClaim(t, r, "vm1")
	if got := getClaim(t, r, "vm1").Status.IPs; !slices.Equal(got, []string{defaultV4, defaultV6}) {
		t.Errorf("status ips = %v, want the second family appended", got)
	}
}

// A family whose record the agent re-created is taken back even while the claim still owns the other family.
func TestDefaultPortClaimRepairsOneLostFamily(t *testing.T) {
	claim := newDefaultPortClaim("vm1", "u1")
	claim.Status = sdnv1alpha1.PortClaimStatus{IP: defaultV4, IPs: []string{defaultV4, defaultV6}, MAC: "02:00:00:00:00:34"}
	healed := &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName(defaultV6), Labels: map[string]string{localv1alpha1.LabelFabricPodUID: "pod-a"}},
		Spec:       localv1alpha1.FabricIPSpec{Address: defaultV6, Node: "node-a", PodNamespace: "tenant", PodName: "launcher-a", PodUID: "pod-a"},
	}
	r := newPCReconciler(t, claim, healed, claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning),
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV6); f.Spec.ClaimRef == nil || f.Labels[localv1alpha1.LabelFabricPodUID] != "" {
		t.Errorf("lost family not taken back: %+v %+v", f.Labels, f.Spec)
	}
}

// Of two pods on the address's node, the one that took the address over keeps it.
func TestDefaultPortClaimKeepsRecordedPodOnItsNode(t *testing.T) {
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"),
		claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning),
		claimPod("launcher-b", "pod-b", "node-a", corev1.PodRunning),
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-b", "pod-b"))
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV4); f.Spec.PodUID != "pod-b" {
		t.Errorf("address moved back to the older pod: %+v", f.Spec)
	}
}

// Deleting the claim mid-migration waits for one pod to remain, then hands the address to it even if it is not the recorded one.
func TestDefaultPortClaimDeletionWaitsOutAMigration(t *testing.T) {
	ctx := context.Background()
	source := claimPod("launcher-a", "pod-a", "node-a", corev1.PodRunning)
	target := claimPod("launcher-b", "pod-b", "node-b", corev1.PodRunning)
	r := newPCReconciler(t, newDefaultPortClaim("vm1", "u1"), source, target,
		claimedFabricIP(defaultV4, "vm1", "u1", "node-a", "launcher-a", "pod-a"))
	if err := r.Delete(ctx, getClaim(t, r, "vm1")); err != nil {
		t.Fatal(err)
	}
	reconcileClaim(t, r, "vm1")
	if f := getFabricIP(t, r, defaultV4); f.Spec.ClaimRef == nil {
		t.Fatal("address released while two pods held it")
	}

	if err := r.Delete(ctx, source); err != nil {
		t.Fatal(err)
	}
	reconcileClaim(t, r, "vm1")
	f := getFabricIP(t, r, defaultV4)
	if f.Spec.ClaimRef != nil || f.Spec.PodUID != "pod-b" || f.Spec.Node != "node-b" || f.Labels[localv1alpha1.LabelFabricPodUID] != "pod-b" {
		t.Errorf("address not handed to the remaining pod: %+v %+v", f.Labels, f.Spec)
	}
}

func TestAppendNewFamilies(t *testing.T) {
	got := appendNewFamilies([]string{"10.0.0.1"}, []string{"10.0.0.2", "fd00::1", "fd00::2"})
	if !slices.Equal(got, []string{"10.0.0.1", "fd00::1"}) {
		t.Errorf("got %v", got)
	}
}
