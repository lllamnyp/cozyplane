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
	"reflect"
	"strings"
	"testing"

	current "github.com/containernetworking/cni/pkg/types/100"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdnfake "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned/fake"
)

func TestParseNetworkSelections(t *testing.T) {
	cases := []struct {
		name, value string
		want        []networkSelection
		wantErr     string
	}{
		{name: "empty", value: ""},
		{name: "short form", value: "storage, shared/backup@bk0", want: []networkSelection{
			{Name: "storage", Namespace: "team-a", Interface: "net1"},
			{Name: "backup", Namespace: "shared", Interface: "bk0"},
		}},
		{name: "JSON form as KubeVirt writes it",
			value: `[{"name":"storage","namespace":"team-a","interface":"pod16477688c0e","mac":"02:00:00:aa:bb:cc"},{"name":"backup"}]`,
			want: []networkSelection{
				{Name: "storage", Namespace: "team-a", Interface: "pod16477688c0e", MAC: "02:00:00:aa:bb:cc"},
				{Name: "backup", Namespace: "team-a", Interface: "net2"},
			}},
		{name: "requested addresses are refused", value: `[{"name":"storage","ips":["10.0.0.5"]}]`, wantErr: "ips"},
		{name: "a default route is refused", value: `[{"name":"storage","default-route":["10.0.0.1"]}]`, wantErr: "default-route"},
		{name: "malformed JSON", value: `[{"name":`, wantErr: "EOF"},
		{name: "missing name", value: `[{"interface":"net1"}]`, wantErr: "invalid network name"},
		{name: "primary interface name", value: "storage@eth0", wantErr: "reserved"},
		{name: "interface name too long", value: "storage@abcdefghijklmnop", wantErr: "invalid interface name"},
		{name: "duplicate interface", value: "storage@a,backup@a", wantErr: "requested twice"},
		{name: "bad MAC", value: `[{"name":"storage","mac":"nope"}]`, wantErr: "invalid MAC"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseNetworkSelections(c.value, "team-a")
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestParseNetworkSelectionsCapsTheCount(t *testing.T) {
	names := make([]string, datapath.MaxSecondaryVeths+1)
	for i := range names {
		names[i] = "vpc" + string(rune('a'+i))
	}
	if _, err := parseNetworkSelections(strings.Join(names, ","), "team-a"); err == nil {
		t.Fatal("more networks than the host veth naming can hold were accepted")
	}
}

func bindingTo(podNS, vpcNS, vpcName string) *sdnv1alpha1.VPCBinding {
	return &sdnv1alpha1.VPCBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: podNS, Name: vpcNS + "-" + vpcName},
		Spec:       sdnv1alpha1.VPCBindingSpec{VPCRef: sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpcName}},
	}
}

func claimIn(name, vpcName, mac string) *sdnv1alpha1.PortClaim {
	c := newClaim(name, mac, "")
	c.Spec.VPCRef.Name = vpcName
	return c
}

func childOf(name, parent, vpcName, mac string) *sdnv1alpha1.PortClaim {
	c := claimIn(name, vpcName, mac)
	c.Spec.ParentRef = &sdnv1alpha1.LocalPortClaimRef{Name: parent}
	return c
}

func TestResolveSecondaryAddrs(t *testing.T) {
	primary := addrParent{claim: claimIn("vm1", "tenant-a", ""), ifName: "eth0", hostVeth: "cph0"}
	storage := addrParent{claim: claimIn("vm1-storage", "storage", ""), ifName: "net1", hostVeth: "cps0"}
	onDefault := addrParent{claim: claimIn("vm1", "", ""), ifName: "eth0"}
	onDefault.claim.Spec.VPCRef = nil
	cases := []struct {
		name    string
		parents []addrParent
		claims  []*sdnv1alpha1.PortClaim
		want    map[string]string // claim -> interface
		wantErr string
	}{
		{name: "no claimed interface, nothing listed", want: map[string]string{}},
		{name: "each address lands on its parent's interface", parents: []addrParent{primary, storage},
			claims: []*sdnv1alpha1.PortClaim{
				childOf("a", "vm1", "tenant-a", ""), childOf("b", "vm1", "tenant-a", ""),
				childOf("c", "vm1-storage", "storage", ""), childOf("other", "vm2", "tenant-a", ""),
				claimIn("plain", "tenant-a", ""),
			},
			want: map[string]string{"a": "eth0", "b": "eth0", "c": "net1"}},
		{name: "two interfaces in one VPC keep their own addresses",
			parents: []addrParent{primary, {claim: claimIn("vm1-b", "tenant-a", ""), ifName: "net1", hostVeth: "cps0"}},
			claims:  []*sdnv1alpha1.PortClaim{childOf("a", "vm1", "tenant-a", ""), childOf("b", "vm1-b", "tenant-a", "")},
			want:    map[string]string{"a": "eth0", "b": "net1"}},
		{name: "another VPC than the parent's", parents: []addrParent{primary},
			claims: []*sdnv1alpha1.PortClaim{childOf("a", "vm1", "storage", "")}, wantErr: "not in the VPC of its parent"},
		{name: "a MAC of its own", parents: []addrParent{primary},
			claims: []*sdnv1alpha1.PortClaim{childOf("a", "vm1", "tenant-a", "02:00:00:00:00:07")}, wantErr: "cannot set spec.mac"},
		{name: "parent on the default network", parents: []addrParent{onDefault},
			claims: []*sdnv1alpha1.PortClaim{childOf("a", "vm1", "tenant-a", "")}, wantErr: "default network"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var objs []runtime.Object
			for _, cl := range c.claims {
				objs = append(objs, cl)
			}
			addrs, err := resolveSecondaryAddrs(t.Context(), sdnfake.NewSimpleClientset(objs...), "team-a", c.parents)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, a := range addrs {
				got[a.claim.Name] = a.parent.ifName
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestResolveSecondaryAddrsCapsPerInterface(t *testing.T) {
	primary := addrParent{claim: claimIn("vm1", "tenant-a", ""), ifName: "eth0"}
	var objs []runtime.Object
	for i := range datapath.MaxSecondaryAddrs + 1 {
		objs = append(objs, childOf("a"+string(rune('a'+i)), "vm1", "tenant-a", ""))
	}
	if _, err := resolveSecondaryAddrs(t.Context(), sdnfake.NewSimpleClientset(objs...), "team-a", []addrParent{primary}); err == nil {
		t.Fatal("more secondary addresses than an interface can carry were accepted")
	}
}

func TestSecondaryAddrPortSharesItsInterfaceMAC(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	vpc := newVPC("team-a", "tenant-a", 100, "10.10.0.0/24")
	state := &datapath.AgentState{NodeName: "node1", NodeIP: "192.0.2.1"}
	_, mac, _, _, err := attachPort(t.Context(), client, vpc, "team-a", state, "team-a", "pod-a", "uid-a", claimIn("vm1", "tenant-a", ""), "", "")
	if err != nil {
		t.Fatal(err)
	}
	child := childOf("vm1-b", "vm1", "tenant-a", "")
	child.Status.MAC = mac.String()
	ip, _, port, _, err := attachPortOn(t.Context(), client, vpc, "team-a", state, "team-a", "pod-a", "uid-a", "eth0", child, "", "")
	if err != nil {
		t.Fatalf("a secondary address was refused its interface's MAC: %v", err)
	}
	if port.Spec.MAC != mac.String() || port.Labels[sdnv1alpha1.LabelPodInterface] != "eth0" || port.Spec.IP != ip.String() {
		t.Errorf("secondary address Port = mac %s labels %v", port.Spec.MAC, port.Labels)
	}
}

func TestResolveSecondaries(t *testing.T) {
	sel := func(names ...string) []networkSelection {
		s, err := parseNetworkSelections(strings.Join(names, ","), "team-a")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := []runtime.Object{
		newVPC("team-a", "tenant-a", 100, "10.10.0.0/24"),
		newVPC("team-a", "storage", 101, "10.20.0.0/24"),
		newVPC("team-a", "backup", 102, "10.30.0.0/24"),
		newVPC("team-a", "clash", 103, "10.10.0.128/25"),
		newVPC("team-a", "unbound", 104, "10.40.0.0/24"),
		newVPC("team-a", "pending", 0, "10.50.0.0/24"),
		bindingTo("team-a", "team-a", "tenant-a"),
		bindingTo("team-a", "team-a", "storage"),
		bindingTo("team-a", "team-a", "backup"),
		bindingTo("team-a", "team-a", "clash"),
		bindingTo("team-a", "team-a", "pending"),
		claimIn("vm1-storage", "storage", "02:00:00:00:00:01"),
		claimIn("vm1-storage-b", "storage", ""),
		claimIn("vm1-unrelated", "unbound", ""),
		childOf("vm1-storage-addr", "vm1-storage", "storage", ""),
	}
	cases := []struct {
		name    string
		sels    []networkSelection
		primary string
		claims  string
		wantErr string
	}{
		{name: "two secondaries beside a VPC primary", sels: sel("storage", "backup"), primary: "tenant-a"},
		{name: "secondaries of a default-network pod", sels: sel("storage", "backup")},
		{name: "no binding", sels: sel("unbound"), primary: "tenant-a", wantErr: "no VPCBinding"},
		{name: "unknown VPC", sels: sel("missing"), primary: "tenant-a", wantErr: "no VPCBinding"},
		{name: "VPC without a VNI", sels: sel("pending"), primary: "tenant-a", wantErr: "not ready"},
		{name: "the primary's VPC again", sels: sel("tenant-a"), primary: "tenant-a", wantErr: "through one interface"},
		{name: "one VPC twice", sels: sel("storage", "storage"), primary: "tenant-a", wantErr: "through one interface"},
		{name: "overlap with the primary", sels: sel("clash"), primary: "tenant-a", wantErr: "overlaps"},
		{name: "overlap between secondaries", sels: sel("tenant-a", "clash"), wantErr: "overlaps"},
		{name: "claim for a secondary", sels: sel("storage", "backup"), primary: "tenant-a", claims: "vm1-storage"},
		{name: "claim for no attached VPC", sels: sel("storage"), primary: "tenant-a", claims: "vm1-unrelated", wantErr: "for no secondary network"},
		{name: "two claims for one VPC", sels: sel("storage"), primary: "tenant-a", claims: "vm1-storage,vm1-storage-b", wantErr: "both for VPC"},
		{name: "a secondary address listed as an interface claim", sels: sel("storage"), primary: "tenant-a", claims: "vm1-storage-addr", wantErr: "is a secondary address"},
		{name: "missing claim", sels: sel("storage"), primary: "tenant-a", claims: "nope", wantErr: "nope"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client := sdnfake.NewSimpleClientset(base...)
			primaryNS := ""
			if c.primary != "" {
				primaryNS = "team-a"
			}
			secs, err := resolveSecondaries(t.Context(), client, c.sels, "team-a", primaryNS, c.primary, c.claims)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(secs) != len(c.sels) {
				t.Fatalf("got %d attachments, want %d", len(secs), len(c.sels))
			}
			for _, s := range secs {
				wantClaim := c.claims != "" && s.sel.Name == "storage"
				if (s.claim != nil) != wantClaim {
					t.Errorf("interface %s: claim = %v, want claimed=%v", s.sel.Interface, s.claim, wantClaim)
				}
			}
		})
	}
}

func TestResolveSecondariesRequestedMACMustMatchTheClaim(t *testing.T) {
	objs := []runtime.Object{
		newVPC("team-a", "storage", 101, "10.20.0.0/24"),
		bindingTo("team-a", "team-a", "storage"),
		claimIn("vm1-storage", "storage", "02:00:00:00:00:01"),
	}
	for mac, ok := range map[string]bool{"02:00:00:00:00:01": true, "02:00:00:00:00:02": false} {
		sels, err := parseNetworkSelections(`[{"name":"storage","mac":"`+mac+`"}]`, "team-a")
		if err != nil {
			t.Fatal(err)
		}
		_, err = resolveSecondaries(t.Context(), sdnfake.NewSimpleClientset(objs...), sels, "team-a", "", "", "vm1-storage")
		if (err == nil) != ok {
			t.Errorf("requested MAC %s: err = %v, want accepted=%v", mac, err, ok)
		}
	}
}

func TestSecondaryPortCarriesItsInterface(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	vpc := newVPC("team-a", "storage", 101, "10.20.0.0/24")
	state := &datapath.AgentState{NodeName: "node1", NodeIP: "192.0.2.1"}

	_, _, port, _, err := attachPortOn(t.Context(), client, vpc, "team-a", state, "team-a", "pod-a", "uid-a", "net1", nil, "web,db", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := port.Labels[sdnv1alpha1.LabelPodInterface]; got != "net1" {
		t.Errorf("%s = %q, want net1", sdnv1alpha1.LabelPodInterface, got)
	}
	if got := port.Annotations[sdnv1alpha1.AnnotationSecurityGroups]; got != "web,db" {
		t.Errorf("%s = %q", sdnv1alpha1.AnnotationSecurityGroups, got)
	}

	_, _, primary, _, err := attachPort(t.Context(), client, newVPC("team-a", "tenant-a", 100, "10.10.0.0/24"), "team-a", state, "team-a", "pod-a", "uid-a", nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, has := primary.Labels[sdnv1alpha1.LabelPodInterface]; has {
		t.Error("the primary Port carries an interface label")
	}
}

func TestClaimedSecondaryPortMovesToTheNewPod(t *testing.T) {
	client := sdnfake.NewSimpleClientset()
	vpc := newVPC("team-a", "storage", 101, "10.20.0.0/24")
	state := &datapath.AgentState{NodeName: "node1", NodeIP: "192.0.2.1"}
	claim := claimIn("vm1-storage", "storage", "")

	ip1, mac1, _, _, err := attachPortOn(t.Context(), client, vpc, "team-a", state, "team-a", "launcher-a", "uid-a", "net1", claim, "", "")
	if err != nil {
		t.Fatal(err)
	}
	// The first launcher is gone; the VM restarts in a new one.
	withPods(t)
	ip2, mac2, port, bound, err := attachPortOn(t.Context(), client, vpc, "team-a", state, "team-a", "launcher-b", "uid-b", "pod1234", claim, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !bound || !ip1.Equal(ip2) || mac1.String() != mac2.String() {
		t.Errorf("restart got ip %s mac %s bound=%v, want the first attach's %s %s", ip2, mac2, bound, ip1, mac1)
	}
	got, err := client.SdnV1alpha1().Ports().Get(t.Context(), port.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Labels[sdnv1alpha1.LabelPodUID] != "uid-b" || got.Labels[sdnv1alpha1.LabelPodInterface] != "pod1234" {
		t.Errorf("rebound Port labels = %v", got.Labels)
	}
}

func TestPrimaryStatus(t *testing.T) {
	result := withPodIPs(&current.Result{}, []net.IP{net.ParseIP("10.244.0.5"), net.ParseIP("fd00::5")})
	st := primaryStatus("cozyplane", result)
	if !st.Default || st.Interface != "eth0" || !reflect.DeepEqual(st.IPs, []string{"10.244.0.5", "fd00::5"}) {
		t.Errorf("primary status = %+v", st)
	}
}
