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
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdnclientset "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned"
)

// A Port of a VLAN-backed VPC (docs/vlan-vpc.md §4.3, §4.5): its address
// comes from the operator's ProviderNetwork plan, its interface carries the
// subnet's real prefix with the external router as the default gateway, and
// the node must carry the VLAN.

// vlanIface is how a VLAN Port's pod interface differs from an overlay one.
type vlanIface struct {
	prefixLen int
	gateway   net.IP
}

// vlanPlan is what CNI ADD needs to wire a VLAN Port on this node.
type vlanPlan struct {
	network     *sdnv1alpha1.ProviderNetwork
	iface       vlanIface
	linkIfindex int
	linkMTU     int
}

// resolveVLAN checks that a VLAN-backed VPC is bound and realized here. It
// reads the two specs, never status, as the agents do: a revocation refuses
// new Ports at once.
func resolveVLAN(ctx context.Context, client sdnclientset.Interface, vpc *sdnv1alpha1.VPC) (*vlanPlan, error) {
	ref := vpc.Spec.ProviderNetworkRef
	pn, err := client.SdnV1alpha1().ProviderNetworks().Get(ctx, ref.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		pn = nil
	} else if err != nil {
		return nil, fmt.Errorf("get ProviderNetwork %s: %w", ref.Name, err)
	}
	if ok, _, msg := sdnv1alpha1.ProviderNetworkBinding(pn, vpc); !ok {
		return nil, fmt.Errorf("VPC %s/%s is not bound to ProviderNetwork %q: %s", vpc.Namespace, vpc.Name, ref.Name, msg)
	}
	ifindex, mtu, ok, err := datapath.VLANNetOf(uint32(vpc.Status.VNI))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("this node does not carry ProviderNetwork %q (VLAN %d on %s): schedule the pod on a node labelled %s",
			pn.Name, pn.Spec.Link.VLANID, pn.Spec.Link.Interface, pn.NodeLabel())
	}
	// Broadcast reaches at most VLANFloodMax Ports of a net on a node; a
	// Port beyond that would be on the VLAN without ARP from it (§5.5, §8).
	if n, err := datapath.VLANFloodCount(uint32(vpc.Status.VNI)); err != nil {
		return nil, err
	} else if n >= datapath.VLANFloodMax {
		return nil, fmt.Errorf("this node already hosts %d Ports of ProviderNetwork %q, the per-node bound", n, pn.Name)
	}
	_, ipnet, err := net.ParseCIDR(pn.Spec.Subnet.CIDRs[0])
	if err != nil {
		return nil, fmt.Errorf("ProviderNetwork %s subnet: %w", pn.Name, err)
	}
	ones, _ := ipnet.Mask.Size()
	gw := net.ParseIP(pn.Spec.Subnet.Gateway)
	if gw == nil || !ipnet.Contains(gw) {
		return nil, fmt.Errorf("ProviderNetwork %s: gateway %q is not in %s", pn.Name, pn.Spec.Subnet.Gateway, ipnet)
	}
	return &vlanPlan{
		network:     pn,
		iface:       vlanIface{prefixLen: ones, gateway: gw},
		linkIfindex: ifindex,
		linkMTU:     mtu,
	}, nil
}

// addrPolicy is where a VPC's Ports may get an address: automatically (start
// and next walk the candidates) and on request (checkRequested).
type addrPolicy struct {
	ipnet *net.IPNet
	// first is the lowest address of an overlay VPC: network+2, keeping .1
	// for its gateway leg.
	first net.IP
	// vlan is set for a VLAN-backed VPC: automatic allocation only inside
	// ranges, and reserved addresses never handed out.
	vlan     bool
	network  string
	ranges   [][2]net.IP
	reserved map[string]string // address -> why
}

func overlayPolicy(ipnet *net.IPNet) addrPolicy {
	return addrPolicy{ipnet: ipnet, first: nextIP(nextIP(cloneIP(ipnet.IP)))}
}

// vlanPolicy builds the policy of a ProviderNetwork's subnet: the network and
// broadcast addresses, the external router and the excluded addresses are
// never handed out; automatic allocation walks the declared ranges only.
func vlanPolicy(pn *sdnv1alpha1.ProviderNetwork, ipnet *net.IPNet) addrPolicy {
	p := addrPolicy{ipnet: ipnet, vlan: true, network: pn.Name, reserved: map[string]string{}}
	p.reserved[ipnet.IP.String()] = "the network address"
	if bc := broadcastOf(ipnet); bc != nil {
		p.reserved[bc.String()] = "the broadcast address"
	}
	if gw := net.ParseIP(pn.Spec.Subnet.Gateway); gw != nil {
		p.reserved[gw.String()] = "the external router"
	}
	for _, x := range pn.Spec.Subnet.ExcludeIPs {
		if ip := net.ParseIP(x); ip != nil {
			p.reserved[ip.String()] = "excluded by the ProviderNetwork"
		}
	}
	for _, r := range pn.Spec.Subnet.AllocationRanges {
		s, e := net.ParseIP(r.Start), net.ParseIP(r.End)
		if s != nil && e != nil && ipnet.Contains(s) && ipnet.Contains(e) && !bytesLess(e, s) {
			p.ranges = append(p.ranges, [2]net.IP{s, e})
		}
	}
	return p
}

// broadcastOf returns the last address of a v4 network, nil for v6.
func broadcastOf(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	if ip == nil || len(n.Mask) < 4 {
		return nil
	}
	out := make(net.IP, 4)
	for i := range out {
		out[i] = ip[i] | ^n.Mask[len(n.Mask)-4+i]
	}
	return out
}

// checkRequested accepts a requested address. On a VLAN it need not be inside
// the allocation ranges: the ranges say where cozyplane may pick on its own,
// not which addresses the external network may assign (§4.3).
func (p addrPolicy) checkRequested(ip net.IP) error {
	if ip == nil || !p.ipnet.Contains(ip) || isV6(ip) != isV6(p.ipnet.IP) {
		return fmt.Errorf("is outside the VPC CIDR %s", p.ipnet)
	}
	if p.vlan {
		if why, ok := p.reserved[ip.String()]; ok {
			return fmt.Errorf("is reserved in %s (%s)", p.ipnet, why)
		}
		return nil
	}
	if bytesLess(ip, p.first) {
		return fmt.Errorf("is reserved in %s", p.ipnet)
	}
	return nil
}

// start returns the first automatic candidate, nil when there is none.
func (p addrPolicy) start() net.IP {
	if !p.vlan {
		return p.first
	}
	var lowest net.IP
	for _, r := range p.ranges {
		if lowest == nil || bytesLess(r[0], lowest) {
			lowest = r[0]
		}
	}
	if lowest == nil {
		return nil
	}
	return p.skipReserved(cloneIP(lowest))
}

// next returns the automatic candidate after ip, nil when exhausted.
func (p addrPolicy) next(ip net.IP) net.IP {
	if !p.vlan {
		n := nextIP(ip)
		if !p.ipnet.Contains(n) {
			return nil
		}
		return n
	}
	return p.skipReserved(nextIP(ip))
}

// skipReserved returns the first non-reserved address at or after ip that is
// inside a range, nil when the ranges are exhausted.
func (p addrPolicy) skipReserved(ip net.IP) net.IP {
	for ip != nil {
		in := -1
		for i, r := range p.ranges {
			if !bytesLess(ip, r[0]) && !bytesLess(r[1], ip) {
				in = i
				break
			}
		}
		if in < 0 {
			// Past this range: jump to the next range that starts later.
			var nextStart net.IP
			for _, r := range p.ranges {
				if bytesLess(ip, r[0]) && (nextStart == nil || bytesLess(r[0], nextStart)) {
					nextStart = r[0]
				}
			}
			if nextStart == nil {
				return nil
			}
			ip = cloneIP(nextStart)
			continue
		}
		if _, ok := p.reserved[ip.String()]; !ok {
			return ip
		}
		ip = nextIP(ip)
	}
	return nil
}

// errNoAutomatic is returned when a VLAN Port has nothing to allocate from.
var errNoAutomatic = errors.New("no automatic allocation")

// exhausted phrases the error for a policy with no free candidate.
func (p addrPolicy) exhausted(vpcName string) error {
	if p.vlan {
		if len(p.ranges) == 0 {
			return fmt.Errorf("%w: ProviderNetwork %q declares no allocationRanges, so a Port in VPC %q must request its address (PortClaim spec.ip)",
				errNoAutomatic, p.network, vpcName)
		}
		return fmt.Errorf("no free address in the allocationRanges of ProviderNetwork %q (VPC %q)", p.network, vpcName)
	}
	return fmt.Errorf("no free address in VPC %q (%s)", vpcName, p.ipnet)
}

// addVLANAddrRoute configures a VLAN Port's address inside the pod netns
// (docs/vlan-vpc.md §4.5): the subnet's real prefix, the external router as
// the default gateway, and an on-link /32 to 169.254.1.1 so replies to the
// fabric bridge's masquerade address resolve through the host veth's
// proxy_arp and never depend on the external network.
func addVLANAddrRoute(link netlink.Link, podIP net.IP, vlan *vlanIface) error {
	bits := 32
	if isV6(podIP) {
		bits = 128
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: podIP, Mask: net.CIDRMask(vlan.prefixLen, bits)}}
	if err := netlink.AddrAdd(link, addr); err != nil && !isExist(err) {
		return fmt.Errorf("add pod address: %w", err)
	}
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Scope:     netlink.SCOPE_LINK,
		Dst:       &net.IPNet{IP: linkLocalGW, Mask: hostMask(linkLocalGW)},
	}); err != nil && !isExist(err) {
		return fmt.Errorf("add bridge route: %w", err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: vlan.gateway}); err != nil && !isExist(err) {
		return fmt.Errorf("add default route via %s: %w", vlan.gateway, err)
	}
	return nil
}
