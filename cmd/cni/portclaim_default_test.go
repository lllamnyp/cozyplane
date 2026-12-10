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
	"net"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	localfake "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/clientset/versioned/fake"
)

var dualPools = []string{"10.244.0.0/16", "fd00:10:244::/56"}

func newDefaultClaim(name string) *sdnv1alpha1.PortClaim {
	return &sdnv1alpha1.PortClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "team-a", UID: types.UID("claim-" + name)},
	}
}

func claimFIPs(t *testing.T, client *localfake.Clientset, claim *sdnv1alpha1.PortClaim) []localv1alpha1.FabricIP {
	t.Helper()
	list, err := client.LocalV1alpha1().FabricIPs().List(t.Context(), metav1.ListOptions{
		LabelSelector: localv1alpha1.LabelFabricClaimUID + "=" + string(claim.UID),
	})
	if err != nil {
		t.Fatalf("list FabricIPs: %v", err)
	}
	return list.Items
}

func TestDefaultClaimFirstBind(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")

	ips, mac, staged, err := bindClaimFabricIPs(t.Context(), client, dualPools, "node1", "team-a", "launcher-a", "uid-a", claim)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if staged {
		t.Error("first bind staged")
	}
	if len(ips) != 2 || isV6(ips[0]) || !isV6(ips[1]) {
		t.Fatalf("ips = %v, want a v4 then a v6 address", ips)
	}
	if len(mac) != 6 || mac[0]&0x02 == 0 || mac[0]&0x01 != 0 {
		t.Errorf("mac %s is not a locally-administered unicast MAC", mac)
	}
	fips := claimFIPs(t, client, claim)
	if len(fips) != 2 {
		t.Fatalf("got %d claimed FabricIPs, want 2", len(fips))
	}
	for _, f := range fips {
		if f.Spec.MAC != mac.String() || f.Spec.Node != "node1" || f.Spec.PodUID != "uid-a" || f.Spec.PodName != "launcher-a" {
			t.Errorf("FabricIP %s spec = %+v", f.Name, f.Spec)
		}
		if f.Labels[localv1alpha1.LabelFabricClaimNamespace] != "team-a" || f.Labels[localv1alpha1.LabelFabricClaimName] != "vm1" {
			t.Errorf("FabricIP %s labels = %v", f.Name, f.Labels)
		}
		if _, ok := f.Labels[labelFabricPodUID]; ok {
			t.Errorf("FabricIP %s carries the pod-uid label the pod's DEL releases by", f.Name)
		}
	}
}

func TestDefaultClaimRequestedMAC(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	claim.Spec.MAC = "02:00:00:00:00:42"

	_, mac, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if mac.String() != "02:00:00:00:00:42" {
		t.Errorf("mac = %s, want the requested one", mac)
	}
}

func TestDefaultClaimSurvivesPodRecreation(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	ips1, mac1, _, err := bindClaimFabricIPs(t.Context(), client, dualPools, "node1", "team-a", "launcher-a", "uid-a", claim)
	if err != nil {
		t.Fatalf("first bind: %v", err)
	}

	// The first pod is gone (stop/start); a new pod lands on another node.
	withPods(t)
	ips2, mac2, staged, err := bindClaimFabricIPs(t.Context(), client, dualPools, "node2", "team-a", "launcher-b", "uid-b", claim)
	if err != nil {
		t.Fatalf("second bind: %v", err)
	}
	if staged || !ips2[0].Equal(ips1[0]) || !ips2[1].Equal(ips1[1]) || mac2.String() != mac1.String() {
		t.Fatalf("second bind = %v/%s staged=%v, want %v/%s", ips2, mac2, staged, ips1, mac1)
	}
	for _, f := range claimFIPs(t, client, claim) {
		if f.Spec.Node != "node2" || f.Spec.PodUID != "uid-b" || f.Spec.PodName != "launcher-b" {
			t.Errorf("FabricIP %s not taken over: %+v", f.Name, f.Spec)
		}
	}
}

func TestDefaultClaimMigrationTargetStages(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	ips1, mac1, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim)
	if err != nil {
		t.Fatalf("first bind: %v", err)
	}

	withPods(t, runningPod("launcher-a", "uid-a"))
	ips2, mac2, staged, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node2", "team-a", "launcher-b", "uid-b", claim)
	if err != nil {
		t.Fatalf("target bind: %v", err)
	}
	if !staged || !ips2[0].Equal(ips1[0]) || mac2.String() != mac1.String() {
		t.Fatalf("target bind = %v/%s staged=%v, want %v/%s staged", ips2, mac2, staged, ips1, mac1)
	}
	if f := claimFIPs(t, client, claim)[0]; f.Spec.Node != "node1" || f.Spec.PodUID != "uid-a" {
		t.Errorf("staged target moved the FabricIP: %+v", f.Spec)
	}
}

func TestDefaultClaimDetachedIsTakenOver(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	if _, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	f := claimFIPs(t, client, claim)[0]
	f.Spec.Node = ""
	if _, err := client.LocalV1alpha1().FabricIPs().Update(t.Context(), &f, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	// The recorded pod still reads as running, but the controller has detached the address.
	withPods(t, runningPod("launcher-a", "uid-a"))
	_, _, staged, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node2", "team-a", "launcher-b", "uid-b", claim)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if staged {
		t.Error("a detached claim staged its pod")
	}
	if f := claimFIPs(t, client, claim)[0]; f.Spec.Node != "node2" || f.Spec.PodUID != "uid-b" {
		t.Errorf("detached FabricIP not taken over: %+v", f.Spec)
	}
}

func TestDefaultClaimRecreatedFromStatus(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	claim.Status = sdnv1alpha1.PortClaimStatus{
		IP: "10.244.7.7", IPs: []string{"10.244.7.7", "fd00:10:244::7"}, MAC: "02:00:00:00:00:07",
	}

	ips, mac, _, err := bindClaimFabricIPs(t.Context(), client, dualPools, "node1", "team-a", "launcher-a", "uid-a", claim)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if ips[0].String() != "10.244.7.7" || ips[1].String() != "fd00:10:244::7" || mac.String() != "02:00:00:00:00:07" {
		t.Errorf("bind = %v/%s, want the pinned identity", ips, mac)
	}
}

func TestDefaultClaimPinnedAddressHeld(t *testing.T) {
	client := localfake.NewSimpleClientset(podFabricIP(net.ParseIP("10.244.7.7"), "node3", "team-b", "other", "uid-other"))
	claim := newDefaultClaim("vm1")
	claim.Status = sdnv1alpha1.PortClaimStatus{IP: "10.244.7.7", IPs: []string{"10.244.7.7"}, MAC: "02:00:00:00:00:07"}

	_, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim)
	if err == nil || !strings.Contains(err.Error(), "held by another pod") {
		t.Fatalf("err = %v, want the pinned address refused", err)
	}
	if n := len(claimFIPs(t, client, claim)); n != 0 {
		t.Errorf("%d claimed FabricIPs left behind", n)
	}
}

func TestDefaultClaimConcurrentFirstBindBacksOff(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	// Another pod of the claim creates its FabricIP while this one walks.
	client.PrependReactor("create", "fabricips", func(k8stesting.Action) (bool, runtime.Object, error) {
		rival := claimFabricIP(net.ParseIP("10.244.99.99"), net.HardwareAddr{2, 0, 0, 0, 0, 9}, claim, "node2", "team-a", "launcher-b", "uid-b")
		_ = client.Tracker().Add(rival)
		return false, nil, nil
	})

	_, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim)
	if err == nil {
		t.Fatal("a bind racing another pod of the claim succeeded")
	}
	fips := claimFIPs(t, client, claim)
	if len(fips) != 1 || fips[0].Spec.PodUID != "uid-b" {
		t.Errorf("FabricIPs after back-off = %v, want only the rival's", fips)
	}
}

func TestOrderByPools(t *testing.T) {
	v4, v6 := net.ParseIP("10.244.0.9"), net.ParseIP("fd00::9")
	if got := orderByPools([]net.IP{v6, v4}, dualPools); !got[0].Equal(v4) || !got[1].Equal(v6) {
		t.Errorf("v4-first pools: %v", got)
	}
	if got := orderByPools([]net.IP{v4, v6}, []string{"fd00::/56", "10.0.0.0/16"}); !got[0].Equal(v6) || !got[1].Equal(v4) {
		t.Errorf("v6-first pools: %v", got)
	}
}

func TestDefaultClaimFirstBindSetsClaimRef(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	if _, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim); err != nil {
		t.Fatalf("bind: %v", err)
	}
	ref := claimFIPs(t, client, claim)[0].Spec.ClaimRef
	if ref == nil || ref.Namespace != "team-a" || ref.Name != "vm1" || ref.UID != string(claim.UID) {
		t.Errorf("claimRef = %+v", ref)
	}
}

// A second pod on the holder's own node takes the address, as a VPC Port's does; staging it would leave the address delivered nowhere.
func TestDefaultClaimSameNodeSecondPodTakesOver(t *testing.T) {
	client := localfake.NewSimpleClientset()
	claim := newDefaultClaim("vm1")
	if _, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	withPods(t, runningPod("launcher-a", "uid-a"))
	_, _, staged, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-b", "uid-b", claim)
	if err != nil {
		t.Fatalf("second bind: %v", err)
	}
	if staged {
		t.Error("a second pod on the holder's node staged")
	}
	if f := claimFIPs(t, client, claim)[0]; f.Spec.PodUID != "uid-b" {
		t.Errorf("FabricIP not handed to the new pod: %+v", f.Spec)
	}
}

// A family the claim lost (or never recorded) comes back at the next bind, at its pinned address when the claim has one.
func TestDefaultClaimCompletesMissingFamily(t *testing.T) {
	claim := newDefaultClaim("vm1")
	claim.Status = sdnv1alpha1.PortClaimStatus{IP: "10.244.7.7", IPs: []string{"10.244.7.7", "fd00:10:244::7"}, MAC: "02:00:00:00:00:07"}
	mac, _ := net.ParseMAC("02:00:00:00:00:07")
	client := localfake.NewSimpleClientset(claimFabricIP(net.ParseIP("10.244.7.7"), mac, claim, "", "team-a", "launcher-a", "uid-a"))

	ips, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools, "node2", "team-a", "launcher-b", "uid-b", claim)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if len(ips) != 2 || ips[0].String() != "10.244.7.7" || ips[1].String() != "fd00:10:244::7" {
		t.Fatalf("ips = %v, want both pinned addresses", ips)
	}
	if n := len(claimFIPs(t, client, claim)); n != 2 {
		t.Errorf("%d claimed FabricIPs, want 2", n)
	}

	// No pinned v6 address: one is allocated.
	unpinned := newDefaultClaim("vm2")
	client = localfake.NewSimpleClientset(claimFabricIP(net.ParseIP("10.244.8.8"), mac, unpinned, "", "team-a", "launcher-a", "uid-a"))
	ips, _, _, err = bindClaimFabricIPs(t.Context(), client, dualPools, "node2", "team-a", "launcher-b", "uid-b", unpinned)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if len(ips) != 2 || ips[0].String() != "10.244.8.8" || !isV6(ips[1]) {
		t.Errorf("ips = %v, want the kept v4 and a new v6", ips)
	}
}

func TestDefaultClaimIgnoresUnownedLabelledFabricIP(t *testing.T) {
	claim := newDefaultClaim("vm1")
	stray := claimFabricIP(net.ParseIP("10.244.9.9"), net.HardwareAddr{2, 0, 0, 0, 0, 9}, claim, "node3", "team-b", "other", "uid-other")
	stray.Spec.ClaimRef = nil
	client := localfake.NewSimpleClientset(stray)
	ips, _, _, err := bindClaimFabricIPs(t.Context(), client, dualPools[:1], "node1", "team-a", "launcher-a", "uid-a", claim)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if ips[0].String() == "10.244.9.9" {
		t.Error("bound an address the claim does not own")
	}
}
