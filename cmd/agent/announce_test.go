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
	"context"
	"net"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	localfake "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/clientset/versioned/fake"
	locallisters "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/listers/localsdn/v1alpha1"
)

func claimedFIP(addr, claimUID, node, podUID string) *localv1alpha1.FabricIP {
	return &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName(addr), Labels: map[string]string{
			localv1alpha1.LabelFabricClaimNamespace: "tenant",
			localv1alpha1.LabelFabricClaimName:      "vm1",
			localv1alpha1.LabelFabricClaimUID:       claimUID,
		}},
		Spec: localv1alpha1.FabricIPSpec{Address: addr, Node: node, PodNamespace: "tenant", PodUID: podUID, MAC: "02:00:00:00:00:34",
			ClaimRef: &localv1alpha1.PortClaimRef{Namespace: "tenant", Name: "vm1", UID: claimUID}},
	}
}

func TestClaimedFabricTargets(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 0x34}
	fips := []*localv1alpha1.FabricIP{
		claimedFIP("10.244.3.4", "u1", "node-a", "pod-a"), // the target's address, active on the source
		claimedFIP("10.244.3.5", "u2", "node-b", "pod-b"), // a claim active here
		claimedFIP("10.244.3.6", "u3", "", "pod-c"),       // detached
		{ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName("10.244.3.7")},
			Spec: localv1alpha1.FabricIPSpec{Address: "10.244.3.7", Node: "node-a"}}, // an ordinary pod's
	}
	veths := []datapath.LocalPortVeth{
		{Net: 0, Ifindex: 11, MAC: mac, IPs: []net.IP{net.ParseIP("10.244.3.4")}},
		{Net: 0, Ifindex: 12, MAC: mac, IPs: []net.IP{net.ParseIP("10.244.3.5")}},
		{Net: 0, Ifindex: 13, MAC: mac, IPs: []net.IP{net.ParseIP("10.244.3.6")}},
		{Net: 0, Ifindex: 14, MAC: mac, IPs: []net.IP{net.ParseIP("10.244.3.7")}},
		{Net: 100, Ifindex: 15, MAC: mac, IPs: []net.IP{net.ParseIP("10.244.3.4")}}, // same address in a VPC
	}
	got := claimedFabricTargets(fips, veths, "node-b")
	if len(got) != 1 {
		t.Fatalf("targets = %v, want only the staged claim's", got)
	}
	tg, ok := got[localv1alpha1.FabricIPName("10.244.3.4")]
	if !ok || tg.ifindex != 11 || !tg.ip.Equal(net.ParseIP("10.244.3.4")) {
		t.Errorf("target = %+v", tg)
	}
}

func fipLister(t *testing.T, fips ...*localv1alpha1.FabricIP) locallisters.FabricIPLister {
	t.Helper()
	idx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, f := range fips {
		if err := idx.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	return locallisters.NewFabricIPLister(idx)
}

func TestTakeClaimedFabricIPsMovesEveryFamily(t *testing.T) {
	v4 := claimedFIP("10.244.3.4", "u1", "node-a", "pod-a")
	v6 := claimedFIP("fd00:10:244::34", "u1", "node-a", "pod-a")
	other := claimedFIP("10.244.3.9", "u9", "node-a", "pod-z")
	lc := localfake.NewSimpleClientset(v4, v6, other)

	if err := takeClaimedFabricIPs(context.Background(), fipLister(t, v4, v6, other), lc, v4.Name, "node-b"); err != nil {
		t.Fatalf("take: %v", err)
	}
	for _, f := range []*localv1alpha1.FabricIP{v4, v6, other} {
		got, err := lc.LocalV1alpha1().FabricIPs().Get(context.Background(), f.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		want := "node-b"
		if f == other {
			want = "node-a"
		}
		if got.Spec.Node != want {
			t.Errorf("%s on %q, want %q", f.Name, got.Spec.Node, want)
		}
	}
}

type fxRecorder struct {
	remotes map[string]string
	local   map[string]bool
}

func newFxRecorder() (*fxRecorder, fabricEffects) {
	r := &fxRecorder{remotes: map[string]string{}, local: map[string]bool{}}
	return r, fabricEffects{
		setRemote:   func(addr string, node net.IP) error { r.remotes[addr] = node.String(); return nil },
		delRemote:   func(addr string) error { delete(r.remotes, addr); return nil },
		ensureLocal: func(ip net.IP) (bool, error) { r.local[ip.String()] = true; return true, nil },
		dropLocal:   func(ip net.IP) (bool, error) { r.local[ip.String()] = false; return true, nil },
	}
}

func TestApplyFabricIPFollowsClaimedNode(t *testing.T) {
	nodeIPs := map[string]net.IP{"node-a": net.ParseIP("192.0.2.1"), "node-b": net.ParseIP("192.0.2.2")}
	const addr = "10.244.3.4"
	r, fx := newFxRecorder()
	log := healLogger()

	// Staged target on node-b: the address lives on node-a.
	f := claimedFIP(addr, "u1", "node-a", "pod-a")
	applyFabricIP(f, "node-b", func(n string) net.IP { return nodeIPs[n] }, fx, log)
	if r.remotes[addr] != "192.0.2.1" || r.local[addr] {
		t.Fatalf("staged: remotes=%v local=%v", r.remotes, r.local)
	}

	// Cutover to node-b: delivered locally, no remotes entry.
	f.Spec.Node = "node-b"
	applyFabricIP(f, "node-b", func(n string) net.IP { return nodeIPs[n] }, fx, log)
	if _, ok := r.remotes[addr]; ok || !r.local[addr] {
		t.Fatalf("active: remotes=%v local=%v", r.remotes, r.local)
	}

	// Detached: no route anywhere.
	f.Spec.Node = ""
	applyFabricIP(f, "node-b", func(n string) net.IP { return nodeIPs[n] }, fx, log)
	if _, ok := r.remotes[addr]; ok || r.local[addr] {
		t.Fatalf("detached: remotes=%v local=%v", r.remotes, r.local)
	}
}

func TestApplyFabricIPOrdinaryAddress(t *testing.T) {
	r, fx := newFxRecorder()
	f := &localv1alpha1.FabricIP{Spec: localv1alpha1.FabricIPSpec{Address: "10.244.3.7", Node: "node-a"}}
	applyFabricIP(f, "node-b", func(string) net.IP { return net.ParseIP("192.0.2.1") }, fx, healLogger())
	if _, touched := r.local["10.244.3.7"]; touched {
		t.Error("another node's pod's local delivery was touched")
	}
	if r.remotes["10.244.3.7"] != "192.0.2.1" {
		t.Errorf("remotes = %v", r.remotes)
	}

	// Handed to a pod here, as a deleted claim's address is: delivered locally.
	applyFabricIP(f, "node-a", func(string) net.IP { return net.ParseIP("192.0.2.1") }, fx, healLogger())
	if _, ok := r.remotes["10.244.3.7"]; ok || !r.local["10.244.3.7"] {
		t.Errorf("on its own node: remotes=%v local=%v", r.remotes, r.local)
	}
}
