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
	"log/slog"
	"net"
	"slices"

	"golang.org/x/sys/unix"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	"github.com/lllamnyp/cozyplane/internal/sdnref"
)

// sgCompiled is the datapath form of every SecurityGroup.
type sgCompiled struct {
	rules       []datapath.SGRule
	cidrs       []datapath.SGCidr
	egress      []datapath.SGEgress
	egressCidrs []datapath.SGCidr
	nets        map[uint32]bool
}

// sgValidID reports whether id is a group id the datapath can carry.
func sgValidID(id int32) bool {
	return id >= 1 && id <= sdnv1alpha1.MaxSecurityGroupsPerVPC
}

// sgCompilable reports whether sg has an id and a VPC reference the agent can compile rules for.
func sgCompilable(sg *sdnv1alpha1.SecurityGroup) bool {
	return sgValidID(sg.Status.ID) && sdnref.NamespaceName(sg.Namespace) && sdnref.ObjectName(sg.Spec.VPCRef.Name)
}

// validGroupPeerReference reports whether peer is a group reference whose names can be looked up.
func validGroupPeerReference(peer sdnv1alpha1.SecurityGroupPeer) bool {
	if peer.CIDR != "" {
		return false
	}
	if peer.VPC == nil {
		return sdnref.ObjectName(peer.Group)
	}
	return sdnref.NamespaceName(peer.VPC.Namespace) && sdnref.ObjectName(peer.VPC.Name) && sdnref.ObjectName(peer.Group)
}

// sgPort is one (protocol, port) a rule covers; port 0 is any port.
type sgPort struct {
	proto uint8
	port  uint16
}

// sgPorts expands a rule's ports; none means every TCP and UDP port.
func sgPorts(ports []sdnv1alpha1.SecurityGroupPort) []sgPort {
	if len(ports) == 0 {
		return []sgPort{{unix.IPPROTO_TCP, 0}, {unix.IPPROTO_UDP, 0}}
	}
	var out []sgPort
	for _, pp := range ports {
		if pp.Port < 0 || pp.Port > 65535 {
			continue
		}
		switch pp.Protocol {
		case "TCP":
			out = append(out, sgPort{unix.IPPROTO_TCP, uint16(pp.Port)})
		case "UDP":
			out = append(out, sgPort{unix.IPPROTO_UDP, uint16(pp.Port)})
		}
	}
	return out
}

// isAnyCIDR reports whether c is the all-addresses CIDR of either family.
func isAnyCIDR(c string) bool {
	return c == "0.0.0.0/0" || c == "::/0"
}

// compileSecurityGroups turns SecurityGroups into datapath rules. vni resolves a VPC to its VNI.
func compileSecurityGroups(sgs []*sdnv1alpha1.SecurityGroup, vni func(ns, name string) (uint32, bool), log *slog.Logger) sgCompiled {
	type vpcKey struct{ ns, name string }
	nameID := map[vpcKey]map[string]uint16{}
	for _, sg := range sgs {
		if !sgCompilable(sg) {
			continue
		}
		k := vpcKey{sg.Namespace, sg.Spec.VPCRef.Name}
		if nameID[k] == nil {
			nameID[k] = map[string]uint16{}
		}
		nameID[k][sg.Name] = uint16(sg.Status.ID)
	}
	// peer resolves a group reference to the peer's net and id.
	peer := func(local vpcKey, localNet uint32, p sdnv1alpha1.SecurityGroupPeer) (uint32, uint16, bool) {
		if !validGroupPeerReference(p) {
			return 0, 0, false
		}
		k, n := local, localNet
		if v := p.VPC; v != nil {
			k = vpcKey{v.Namespace, v.Name}
			var ok bool
			if n, ok = vni(v.Namespace, v.Name); !ok {
				return 0, 0, false
			}
		}
		id, ok := nameID[k][p.Group]
		return n, id, ok
	}

	out := sgCompiled{nets: map[uint32]bool{}}
	for _, sg := range sgs {
		if !sgCompilable(sg) {
			continue
		}
		net_, ok := vni(sg.Namespace, sg.Spec.VPCRef.Name)
		if !ok {
			continue
		}
		out.nets[net_] = true
		k := vpcKey{sg.Namespace, sg.Spec.VPCRef.Name}
		id := uint16(sg.Status.ID)
		for _, ing := range sg.Spec.Ingress {
			switch {
			case ing.From.Group != "":
				srcNet, srcID, ok := peer(k, net_, ing.From)
				if !ok {
					continue
				}
				for _, p := range sgPorts(ing.Ports) {
					out.rules = append(out.rules, datapath.SGRule{Net: net_, SrcNet: srcNet, Group: id, SrcGroup: srcID, Proto: p.proto, Port: p.port})
				}
			case ing.From.CIDR != "":
				cidr := ing.From.CIDR
				if isAnyCIDR(cidr) {
					cidr = "::/0" // either all-addresses CIDR admits both families
				}
				_, ipnet, err := net.ParseCIDR(cidr)
				if err != nil {
					log.Warn("security group: bad cidr; rule ignored", "group", sg.Name, "cidr", ing.From.CIDR, "err", err)
					continue
				}
				for _, p := range sgPorts(ing.Ports) {
					out.cidrs = append(out.cidrs, datapath.SGCidr{Net: net_, Group: id, Proto: p.proto, Port: p.port, CIDR: ipnet})
				}
			}
		}
		for _, eg := range sg.Spec.Egress {
			switch {
			case eg.To.CIDR != "":
				_, ipnet, err := net.ParseCIDR(eg.To.CIDR)
				if err != nil {
					log.Warn("security group: bad egress cidr; rule ignored", "group", sg.Name, "cidr", eg.To.CIDR, "err", err)
					continue
				}
				for _, p := range sgPorts(eg.Ports) {
					out.egressCidrs = append(out.egressCidrs, datapath.SGCidr{Net: net_, Group: id, Proto: p.proto, Port: p.port, CIDR: ipnet})
				}
			case eg.To.Group != "":
				dstNet, dstID, ok := peer(k, net_, eg.To)
				if !ok {
					continue
				}
				for _, p := range sgPorts(eg.Ports) {
					out.egress = append(out.egress, datapath.SGEgress{SrcNet: net_, DstNet: dstNet, Group: id, DstGroup: dstID, Proto: p.proto, Port: p.port})
				}
			}
		}
	}
	return out
}

// sgMemberGroups is the datapath form of a Port's status.groups: group ids and the unresolved marker, ascending, at most SGMaxPerPort.
func sgMemberGroups(ids []int32) []uint16 {
	var out []uint16
	for _, id := range ids {
		if sgValidID(id) || id == sdnv1alpha1.SecurityGroupIDUnresolved {
			out = append(out, uint16(id))
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > datapath.SGMaxPerPort {
		out = out[:datapath.SGMaxPerPort]
	}
	return out
}
