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
	"strings"
	"testing"

	"github.com/containernetworking/cni/pkg/skel"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdnfake "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned/fake"
)

func TestIsSecondary(t *testing.T) {
	for ifName, want := range map[string]bool{"": false, "eth0": false, "net1": true, "pod16367aacb67": true} {
		if got := isSecondary(&skel.CmdArgs{IfName: ifName}); got != want {
			t.Errorf("isSecondary(%q) = %v, want %v", ifName, got, want)
		}
	}
}

func TestSecondaryHostVethName(t *testing.T) {
	const id = "0123456789abcdef0123"
	a, b := secondaryHostVethName(id, "net1"), secondaryHostVethName(id, "net2")
	for _, n := range []string{a, b} {
		if len(n) > 15 {
			t.Errorf("%q exceeds IFNAMSIZ-1", n)
		}
		if !strings.HasPrefix(n, "cph") {
			t.Errorf("%q lacks the pod-veth prefix the agent rebuilds from", n)
		}
		if n == hostVethNameFor(id) {
			t.Errorf("%q collides with the primary host veth", n)
		}
	}
	if a == b {
		t.Errorf("two interfaces of one pod share host veth %q", a)
	}
	if secondaryHostVethName(id, "net1") != a {
		t.Error("the name is not stable across ADD and DEL")
	}
}

func claimIn(name, vpcNS, vpc string) *sdnv1alpha1.PortClaim {
	c := newClaim(name, "", "")
	c.Spec.VPCRef = sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpc}
	return c
}

func TestSecondaryClaimPicksTheClaimOfItsVPC(t *testing.T) {
	client := sdnfake.NewSimpleClientset(claimIn("vm1", "team-a", "tenant-a"), claimIn("vm1-b", "team-a", "tenant-b"))
	got, err := secondaryClaim(t.Context(), client, "team-a", "vm1, vm1-b", "team-a", "tenant-b")
	if err != nil {
		t.Fatalf("secondaryClaim: %v", err)
	}
	if got == nil || got.Name != "vm1-b" {
		t.Fatalf("got %v, want vm1-b", got)
	}
}

func TestSecondaryClaimDefaultsTheVPCNamespaceToTheClaims(t *testing.T) {
	client := sdnfake.NewSimpleClientset(claimIn("vm1-b", "", "tenant-b"))
	got, err := secondaryClaim(t.Context(), client, "team-a", "vm1-b", "team-a", "tenant-b")
	if err != nil || got == nil {
		t.Fatalf("got %v, %v; want the claim", got, err)
	}
}

func TestSecondaryClaimNoneIsEphemeral(t *testing.T) {
	client := sdnfake.NewSimpleClientset(claimIn("vm1", "team-a", "tenant-a"))
	got, err := secondaryClaim(t.Context(), client, "team-a", "vm1", "team-a", "tenant-b")
	if err != nil || got != nil {
		t.Fatalf("got %v, %v; want no claim and no error", got, err)
	}
}

func TestSecondaryClaimRefusesTwoClaimsForOneVPC(t *testing.T) {
	client := sdnfake.NewSimpleClientset(claimIn("b1", "team-a", "tenant-b"), claimIn("b2", "team-a", "tenant-b"))
	if _, err := secondaryClaim(t.Context(), client, "team-a", "b1,b2", "team-a", "tenant-b"); err == nil {
		t.Fatal("two claims joining one VPC were accepted")
	}
}

func TestSecondaryClaimMissingClaimFails(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	if _, err := secondaryClaim(t.Context(), client, "team-a", "absent", "team-a", "tenant-b"); err == nil {
		t.Fatal("a pod naming a missing claim attached anyway")
	}
}

func primaryListing(name, secondaries string) *sdnv1alpha1.PortClaim {
	c := claimIn(name, "team-a", "tenant-a")
	c.Annotations = map[string]string{sdnv1alpha1.AnnotationPortClaims: secondaries}
	return c
}

// A network added to a running VM never reaches its later launcher pods' annotations; the primary claim's list does.
func TestSecondaryClaimOfPrimaryFindsTheClaimOfItsVPC(t *testing.T) {
	client := sdnfake.NewSimpleClientset(primaryListing("vm1", "vm1.b,vm1.c"),
		claimIn("vm1.b", "team-a", "tenant-b"), claimIn("vm1.c", "team-a", "tenant-c"))
	got, err := secondaryClaimOfPrimary(t.Context(), client, "team-a", "vm1", "team-a", "tenant-c")
	if err != nil {
		t.Fatalf("secondaryClaimOfPrimary: %v", err)
	}
	if got == nil || got.Name != "vm1.c" {
		t.Fatalf("got %v, want vm1.c", got)
	}
}

func TestSecondaryClaimOfPrimaryWithoutAListIsEphemeral(t *testing.T) {
	client := sdnfake.NewSimpleClientset(claimIn("vm1", "team-a", "tenant-a"), claimIn("vm1.b", "team-a", "tenant-b"))
	got, err := secondaryClaimOfPrimary(t.Context(), client, "team-a", "vm1", "team-a", "tenant-b")
	if err != nil || got != nil {
		t.Fatalf("got %v, %v; want no claim and no error: an unlisted claim is never picked up", got, err)
	}
}

// The list is read in the pod's namespace only: a claim of the same name elsewhere is not reachable.
func TestSecondaryClaimOfPrimaryStaysInThePodsNamespace(t *testing.T) {
	foreign := claimIn("vm1.b", "team-a", "tenant-b")
	foreign.Namespace = "team-b"
	client := sdnfake.NewSimpleClientset(primaryListing("vm1", "vm1.b"), foreign)
	if _, err := secondaryClaimOfPrimary(t.Context(), client, "team-a", "vm1", "team-a", "tenant-b"); err == nil {
		t.Fatal("a claim listed by the primary was taken from another namespace")
	}
}

func TestSecondaryClaimOfPrimaryMissingPrimaryFails(t *testing.T) {
	client := sdnfake.NewSimpleClientset(claimIn("vm1.b", "team-a", "tenant-b"))
	if _, err := secondaryClaimOfPrimary(t.Context(), client, "team-a", "vm1", "team-a", "tenant-b"); err == nil {
		t.Fatal("a pod naming a missing primary claim attached anyway")
	}
}

func TestSecondaryPortCarriesItsInterface(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	vpc := newVPC("team-a", "tenant-b", 200, "10.20.0.0/24")
	state := &datapath.AgentState{NodeName: "node1", NodeIP: "192.0.2.1"}

	_, _, port, _, err := attachPortOn(t.Context(), client, vpc, "team-a", state, "team-a", "launcher-a", "uid-a", "net1", claimIn("vm1-b", "team-a", "tenant-b"), "", "", nil)
	if err != nil {
		t.Fatalf("attachPortOn: %v", err)
	}
	if got := port.Labels[sdnv1alpha1.LabelPodInterface]; got != "net1" {
		t.Errorf("interface label = %q, want net1", got)
	}

	_, _, primary, _, err := attachPort(t.Context(), client, newVPC("team-a", "tenant-a", 100, "10.10.0.0/24"), "team-a", state, "team-a", "launcher-a", "uid-a", nil, "", "", nil)
	if err != nil {
		t.Fatalf("attachPort: %v", err)
	}
	if _, ok := primary.Labels[sdnv1alpha1.LabelPodInterface]; ok {
		t.Error("the primary interface's Port carries an interface label, so the primary DEL selector would skip it")
	}
}
