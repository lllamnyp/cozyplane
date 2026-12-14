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
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdnfake "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned/fake"
)

func vlanNet(ranges ...sdnv1alpha1.ProviderNetworkRange) *sdnv1alpha1.ProviderNetwork {
	return &sdnv1alpha1.ProviderNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "vlan139"},
		Spec: sdnv1alpha1.ProviderNetworkSpec{
			Link: sdnv1alpha1.ProviderNetworkLink{Interface: "bond0", VLANID: 139},
			Subnet: sdnv1alpha1.ProviderNetworkSubnet{
				CIDRs:            []string{"10.139.0.0/24"},
				Gateway:          "10.139.0.1",
				AllocationRanges: ranges,
				ExcludeIPs:       []string{"10.139.0.202"},
			},
			VPCRef: &sdnv1alpha1.VPCRef{Namespace: "team-a", Name: "tenant-a"},
		},
	}
}

func rng(a, b string) sdnv1alpha1.ProviderNetworkRange {
	return sdnv1alpha1.ProviderNetworkRange{Start: a, End: b}
}

func attachVLAN(t *testing.T, pn *sdnv1alpha1.ProviderNetwork, claim *sdnv1alpha1.PortClaim, pod string, client *sdnfake.Clientset) (string, error) {
	t.Helper()
	vpc := newVPC("team-a", "tenant-a", 1042, "10.139.0.0/24")
	state := &datapath.AgentState{NodeName: "node1", NodeIP: "192.0.2.1"}
	ip, _, _, _, err := attachPort(t.Context(), client, vpc, "team-a", state, "team-a", pod, "uid-"+pod, claim, "", "", pn)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

// Automatic allocation stays inside the declared ranges, lowest free first,
// and skips the router and the exclusions (docs/vlan-vpc.md §4.3).
func TestVLANAutomaticAllocationStaysInRanges(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	pn := vlanNet(rng("10.139.0.250", "10.139.0.250"), rng("10.139.0.200", "10.139.0.202"), rng("10.139.0.1", "10.139.0.1"))
	var got []string
	for _, pod := range []string{"a", "b", "c"} {
		ip, err := attachVLAN(t, pn, nil, pod, client)
		if err != nil {
			t.Fatalf("pod %s: %v", pod, err)
		}
		got = append(got, ip)
	}
	want := []string{"10.139.0.200", "10.139.0.201", "10.139.0.250"} // .202 excluded, .1 the router
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("allocated %v, want %v", got, want)
	}
	if _, err := attachVLAN(t, pn, nil, "d", client); err == nil {
		t.Fatal("allocated past the end of the ranges")
	}
}

// No ranges means no automatic allocation: a Port must request its address.
func TestVLANNoRangesRequiresARequestedAddress(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	pn := vlanNet()
	if _, err := attachVLAN(t, pn, nil, "a", client); !errors.Is(err, errNoAutomatic) {
		t.Fatalf("err = %v, want the no-automatic-allocation refusal", err)
	}
	ip, err := attachVLAN(t, pn, newClaim("vm1", "", "10.139.0.42"), "a", client)
	if err != nil {
		t.Fatalf("requested address refused: %v", err)
	}
	if ip != "10.139.0.42" {
		t.Fatalf("got %s, want the requested 10.139.0.42", ip)
	}
}

// A requested address need not be in the ranges (a VM keeps the address it
// had), but the router, the exclusions and the network/broadcast addresses are
// never handed out, requested or not.
func TestVLANRequestedAddress(t *testing.T) {
	cases := []struct {
		ip      string
		wantErr bool
	}{
		{"10.139.0.42", false}, // outside the ranges: fine
		{"10.139.0.1", true},   // the external router
		{"10.139.0.202", true}, // excluded
		{"10.139.0.0", true},   // network
		{"10.139.0.255", true}, // broadcast
		{"10.140.0.5", true},   // outside the subnet
		{"fd00::5", true},      // wrong family
	}
	for _, c := range cases {
		t.Run(c.ip, func(t *testing.T) {
			client := sdnfake.NewSimpleClientset()
			_, err := attachVLAN(t, vlanNet(rng("10.139.0.200", "10.139.0.239")), newClaim("vm1", "", c.ip), "a", client)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
		})
	}
}

// The pinned MAC of a claim is kept as given (Q9): a VMware VM keeps its MAC.
func TestVLANClaimKeepsGivenMAC(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	vpc := newVPC("team-a", "tenant-a", 1042, "10.139.0.0/24")
	state := &datapath.AgentState{NodeName: "node1", NodeIP: "192.0.2.1"}
	_, mac, _, _, err := attachPort(t.Context(), client, vpc, "team-a", state, "team-a", "a", "uid-a",
		newClaim("vm1", "00:50:56:aa:bb:cc", "10.139.0.42"), "", "", vlanNet())
	if err != nil {
		t.Fatal(err)
	}
	if mac.String() != "00:50:56:aa:bb:cc" {
		t.Fatalf("MAC %s, want the claim's 00:50:56:aa:bb:cc", mac)
	}
}

// The overlay policy is unchanged: network+2 up, .1 reserved.
func TestOverlayPolicyUnchanged(t *testing.T) {
	vpc := newVPC("team-a", "tenant-a", 100, "10.10.0.0/30")
	client := sdnfake.NewSimpleClientset()
	state := &datapath.AgentState{NodeName: "node1"}
	ip, _, _, _, err := attachPort(t.Context(), client, vpc, "team-a", state, "team-a", "a", "uid-a", nil, "", "", nil)
	if err != nil || ip.String() != "10.10.0.2" {
		t.Fatalf("got %v %v, want 10.10.0.2", ip, err)
	}
	if _, _, _, _, err := attachPort(t.Context(), client, vpc, "team-a", state, "team-a", "b", "uid-b",
		newClaim("vm1", "", "10.10.0.1"), "", "", nil); err == nil {
		t.Fatal("overlay .1 handed out on request")
	}
}
