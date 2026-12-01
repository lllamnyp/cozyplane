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
	"encoding/json"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func provNet(name, iface string, vid int32, rack, vpcNS, vpcName string, age time.Duration) *sdnv1alpha1.ProviderNetwork {
	pn := &sdnv1alpha1.ProviderNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: name, CreationTimestamp: metav1.NewTime(time.Unix(1_700_000_000, 0).Add(-age))},
		Spec: sdnv1alpha1.ProviderNetworkSpec{
			Link:   sdnv1alpha1.ProviderNetworkLink{Interface: iface, VLANID: vid},
			MTU:    1500,
			Subnet: sdnv1alpha1.ProviderNetworkSubnet{CIDRs: []string{"10.139.0.0/24"}, Gateway: "10.139.0.1"},
		},
	}
	if rack != "" {
		pn.Spec.Link.NodeSelector = metav1.LabelSelector{MatchLabels: map[string]string{"rack": rack}}
	}
	if vpcName != "" {
		pn.Spec.VPCRef = &sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpcName}
	}
	return pn
}

func vpcFor(ns, name, network string, vni int32) *sdnv1alpha1.VPC {
	return &sdnv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: sdnv1alpha1.VPCSpec{CIDRs: []string{"10.139.0.0/24"},
			ProviderNetworkRef: &sdnv1alpha1.ProviderNetworkRef{Name: network}},
		Status: sdnv1alpha1.VPCStatus{VNI: vni},
	}
}

func TestDesiredVLANNets(t *testing.T) {
	vpcs := map[string]*sdnv1alpha1.VPC{
		"t/legacy": vpcFor("t", "legacy", "vlan139", 1042),
		"t/other":  vpcFor("t", "other", "vlan140", 1043),
		"t/novni":  vpcFor("t", "novni", "vlan141", 0),
		"t/stray":  vpcFor("t", "stray", "elsewhere", 1044), // names another network
	}
	vpcOf := func(ns, name string) *sdnv1alpha1.VPC { return vpcs[ns+"/"+name] }
	pns := []*sdnv1alpha1.ProviderNetwork{
		provNet("vlan139", "bond0", 139, "r1", "t", "legacy", time.Hour),
		provNet("vlan140", "bond0", 140, "r2", "t", "other", time.Hour), // not this rack
		provNet("vlan141", "bond0", 141, "", "t", "novni", time.Hour),   // VPC has no VNI yet
		provNet("vlan142", "bond0", 142, "", "t", "stray", time.Hour),   // halves disagree
		provNet("vlan143", "bond0", 143, "", "", "", time.Hour),         // names no VPC
	}
	got := desiredVLANNets(pns, vpcOf, map[string]string{"rack": "r1"})
	want := []vlanWant{{name: "vlan139", net: 1042, iface: "bond0", vid: 139, mtu: 1500}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// Two networks on one segment (a registry race): every node realizes the
// older one, so the cluster never splits a VLAN between two VPCs.
func TestDesiredVLANNetsSegmentClashOlderWins(t *testing.T) {
	vpcs := map[string]*sdnv1alpha1.VPC{
		"t/a": vpcFor("t", "a", "old", 1042),
		"t/b": vpcFor("t", "b", "new", 1043),
	}
	vpcOf := func(ns, name string) *sdnv1alpha1.VPC { return vpcs[ns+"/"+name] }
	pns := []*sdnv1alpha1.ProviderNetwork{
		provNet("new", "bond0", 139, "", "t", "b", time.Minute),
		provNet("old", "bond0", 139, "", "t", "a", time.Hour),
	}
	got := desiredVLANNets(pns, vpcOf, nil)
	if len(got) != 1 || got[0].name != "old" {
		t.Fatalf("got %+v, want only the older network", got)
	}
}

func TestVLANLabelPatch(t *testing.T) {
	p := sdnv1alpha1.LabelProviderNetworkPrefix
	current := map[string]string{"rack": "r1", p + "gone": "", p + "kept": ""}
	patch := vlanLabelPatch(current, map[string]bool{"kept": true, "new": true})
	var got map[string]map[string]map[string]*string
	if err := json.Unmarshal(patch, &got); err != nil {
		t.Fatalf("patch %s: %v", patch, err)
	}
	labels := got["metadata"]["labels"]
	if v, ok := labels[p+"gone"]; !ok || v != nil {
		t.Errorf("stale label not removed: %s", patch)
	}
	if v := labels[p+"new"]; v == nil || *v != "" {
		t.Errorf("new label not added: %s", patch)
	}
	if _, ok := labels[p+"kept"]; ok {
		t.Errorf("unchanged label patched: %s", patch)
	}
	if _, ok := labels["rack"]; ok {
		t.Errorf("foreign label touched: %s", patch)
	}
	if vlanLabelPatch(map[string]string{p + "kept": ""}, map[string]bool{"kept": true}) != nil {
		t.Error("no-op produced a patch")
	}
}
