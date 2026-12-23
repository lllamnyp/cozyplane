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
	"io"
	"log/slog"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
)

func sgObj(ns, name, vpc string, id int32) *sdnv1alpha1.SecurityGroup {
	return &sdnv1alpha1.SecurityGroup{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       sdnv1alpha1.SecurityGroupSpec{VPCRef: sdnv1alpha1.LocalVPCRef{Name: vpc}},
		Status:     sdnv1alpha1.SecurityGroupStatus{ID: id},
	}
}

func sgVNI(ns, name string) (uint32, bool) {
	v, ok := map[string]uint32{"a/vpc-a": 101, "b/vpc-b": 102}[ns+"/"+name]
	return v, ok
}

func tcp(port int32) []sdnv1alpha1.SecurityGroupPort {
	return []sdnv1alpha1.SecurityGroupPort{{Protocol: "TCP", Port: port}}
}

func compileSG(sgs ...*sdnv1alpha1.SecurityGroup) sgCompiled {
	return compileSecurityGroups(sgs, sgVNI, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// A group id past the old 62-group bitmap compiles like any other, on both
// sides of a rule and across a peering.
func TestCompileSecurityGroupsGroupRules(t *testing.T) {
	web := sgObj("a", "web", "vpc-a", 300)
	web.Spec.Ingress = []sdnv1alpha1.SecurityGroupRule{
		{From: sdnv1alpha1.SecurityGroupPeer{Group: "lb"}, Ports: tcp(8080)},
		{From: sdnv1alpha1.SecurityGroupPeer{Group: "client", VPC: &sdnv1alpha1.VPCRef{Namespace: "b", Name: "vpc-b"}}},
		{From: sdnv1alpha1.SecurityGroupPeer{Group: "pending"}},
		{From: sdnv1alpha1.SecurityGroupPeer{Group: "missing"}},
	}
	web.Spec.Egress = []sdnv1alpha1.SecurityGroupEgressRule{
		{To: sdnv1alpha1.SecurityGroupPeer{Group: "lb"}, Ports: tcp(9090)},
	}
	c := compileSG(web, sgObj("a", "lb", "vpc-a", 63), sgObj("b", "client", "vpc-b", 7), sgObj("a", "pending", "vpc-a", 0))

	wantRules := []datapath.SGRule{
		{Net: 101, SrcNet: 101, Group: 300, SrcGroup: 63, Proto: unix.IPPROTO_TCP, Port: 8080},
		{Net: 101, SrcNet: 102, Group: 300, SrcGroup: 7, Proto: unix.IPPROTO_TCP},
		{Net: 101, SrcNet: 102, Group: 300, SrcGroup: 7, Proto: unix.IPPROTO_UDP},
	}
	if !slices.Equal(c.rules, wantRules) {
		t.Errorf("rules:\n got %+v\nwant %+v", c.rules, wantRules)
	}
	wantEgress := []datapath.SGEgress{{SrcNet: 101, DstNet: 101, Group: 300, DstGroup: 63, Proto: unix.IPPROTO_TCP, Port: 9090}}
	if !slices.Equal(c.egress, wantEgress) {
		t.Errorf("egress:\n got %+v\nwant %+v", c.egress, wantEgress)
	}
	if !c.nets[101] || !c.nets[102] || len(c.nets) != 2 {
		t.Errorf("nets %v", c.nets)
	}
}

// A cidr rule compiles under the group that wrote it; either all-addresses
// CIDR on ingress admits both families.
func TestCompileSecurityGroupsCIDRRules(t *testing.T) {
	g := sgObj("a", "web", "vpc-a", 2)
	g.Spec.Ingress = []sdnv1alpha1.SecurityGroupRule{
		{From: sdnv1alpha1.SecurityGroupPeer{CIDR: "0.0.0.0/0"}, Ports: tcp(443)},
		{From: sdnv1alpha1.SecurityGroupPeer{CIDR: "10.0.0.0/24"}, Ports: tcp(22)},
		{From: sdnv1alpha1.SecurityGroupPeer{CIDR: "not-a-cidr"}},
	}
	g.Spec.Egress = []sdnv1alpha1.SecurityGroupEgressRule{
		{To: sdnv1alpha1.SecurityGroupPeer{CIDR: "0.0.0.0/0"}, Ports: tcp(53)},
	}
	c := compileSG(g)

	got := map[string]uint16{}
	for _, e := range c.cidrs {
		if e.Net != 101 || e.Group != 2 || e.Proto != unix.IPPROTO_TCP {
			t.Errorf("ingress cidr entry %+v", e)
		}
		got[e.CIDR.String()] = e.Port
	}
	if len(got) != 2 || got["::/0"] != 443 || got["10.0.0.0/24"] != 22 {
		t.Errorf("ingress cidrs %v", got)
	}
	if len(c.egressCidrs) != 1 || c.egressCidrs[0].CIDR.String() != "0.0.0.0/0" || c.egressCidrs[0].Port != 53 || c.egressCidrs[0].Group != 2 {
		t.Errorf("egress cidrs %+v", c.egressCidrs)
	}
}

// A port outside 0..65535 must not narrow into port 0, which means any port.
func TestSGPortsOutOfRange(t *testing.T) {
	got := sgPorts([]sdnv1alpha1.SecurityGroupPort{
		{Protocol: "TCP", Port: 65536},
		{Protocol: "UDP", Port: -1},
		{Protocol: "SCTP", Port: 80},
		{Protocol: "TCP", Port: 65535},
	})
	want := []sgPort{{unix.IPPROTO_TCP, 65535}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestSGMemberGroups(t *testing.T) {
	if got := sgMemberGroups([]int32{300, 0, 5, 70000, 5, -1, 65535}); !slices.Equal(got, []uint16{5, 300, 65535}) {
		t.Errorf("got %v", got)
	}
	var many []int32
	for i := int32(40); i >= 1; i-- {
		many = append(many, i)
	}
	got := sgMemberGroups(many)
	if len(got) != datapath.SGMaxPerPort || got[0] != 1 || got[len(got)-1] != uint16(datapath.SGMaxPerPort) {
		t.Errorf("got %v", got)
	}
}
