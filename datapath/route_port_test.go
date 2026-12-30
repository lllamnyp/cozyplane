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

package datapath

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// These tests run from_pod and to_pod, with their tail calls, on the packets of a
// route to a Port (docs/vpc-egress.md §3.4): a router and a pod of one VPC on this
// node, and a route that sends "remote" to the router. The veth under test is the
// loopback device, the only one sure to exist. They need root and skip without it.

const (
	rtPortNet     = 100
	rtPortPeerNet = 200
	rtPortTable   = 0x010203
	rtPortGroup   = 5

	rtPortIf      = 1 // the veth under test
	rtPortOtherIf = 2 // the other one, only ever a redirect target

	rtPortMarkHop = 0x800000
	rtPortMarkFwd = 0x1000000
)

type rtPortFamily struct {
	name string
	// The VPC, what the route sends to the router, a peer, the cluster.
	vpcCIDR, remoteCIDR, peerCIDR, clusterCIDR string
	router, pod, farPod, remote, stranger      net.IP
	peerPod, clusterPod, gateway, node         net.IP
}

var rtPortFamilies = []rtPortFamily{
	{
		name:    "v4",
		vpcCIDR: "10.10.0.0/24", remoteCIDR: "192.0.2.0/24", peerCIDR: "10.20.0.0/24", clusterCIDR: "10.244.0.0/16",
		router: net.ParseIP("10.10.0.4").To4(), pod: net.ParseIP("10.10.0.5").To4(), farPod: net.ParseIP("10.10.0.6").To4(),
		remote: net.ParseIP("192.0.2.10").To4(), stranger: net.ParseIP("198.51.100.1").To4(),
		peerPod: net.ParseIP("10.20.0.5").To4(), clusterPod: net.ParseIP("10.244.1.5").To4(), gateway: net.ParseIP("169.254.1.1").To4(),
		node: net.ParseIP("172.16.0.1").To4(),
	},
	{
		name:    "v6",
		vpcCIDR: "fd00:10::/64", remoteCIDR: "2001:db8:2::/48", peerCIDR: "fd00:20::/64", clusterCIDR: "fd00:244::/32",
		router: net.ParseIP("fd00:10::4"), pod: net.ParseIP("fd00:10::5"), farPod: net.ParseIP("fd00:10::6"),
		remote: net.ParseIP("2001:db8:2::10"), stranger: net.ParseIP("2001:db8:3::1"),
		peerPod: net.ParseIP("fd00:20::5"), clusterPod: net.ParseIP("fd00:244::5"), gateway: net.ParseIP("fe80::1"),
		node: net.ParseIP("2001:db8:ffff::1"),
	},
}

func (f rtPortFamily) anywhere() string {
	if f.router.To4() != nil {
		return "0.0.0.0/0"
	}
	return "::/0"
}

// rtPortLoad loads the datapath with the VPC and the route remoteCIDR -> router.
// self, the router or the pod, is behind the veth under test.
func rtPortLoad(t *testing.T, f rtPortFamily, self net.IP) *ebpf.Collection {
	t.Helper()
	other := f.router
	if self.Equal(f.router) {
		other = f.pod
	}
	coll := lbVPCLoad(t)
	for slot, name := range map[uint32]string{
		4: "cozyplane_vpc_egress", 5: "cozyplane_from_pod", 8: "cozyplane_from_router", 9: "cozyplane_to_router",
	} {
		if err := coll.Maps["lb_prog"].Put(slot, uint32(coll.Programs[name].FD())); err != nil {
			t.Fatalf("lb_prog slot %d: %v", slot, err)
		}
	}
	for cidr, n := range map[string]uint32{f.vpcCIDR: rtPortNet, f.peerCIDR: rtPortPeerNet} {
		rtPortPut(t, coll, "networks", rtPortKey(t, rtPortNet, cidr), n)
	}
	rtPortPut(t, coll, "internal", rtPortKey(t, 0, f.clusterCIDR), uint8(1))
	node, _ := addr128(f.node)
	rtPortPut(t, coll, "np_nodes", node, uint8(0))
	rtPortPut(t, coll, "params", cfgGeneveIfindex, uint32(1))
	for ifindex, ip := range map[uint32]net.IP{rtPortIf: self, rtPortOtherIf: other} {
		rtPortPut(t, coll, "ports", ifindex, uint32(rtPortNet))
		rtPortPut(t, coll, "locals", rtPortLocal(ip), overlayEndpoint{Ifindex: ifindex, Mac: [6]byte{0x02, 0, 0, 0, 0, byte(ifindex)}})
		rtPortPut(t, coll, "port_rt", rtPortLocal(ip), uint32(rtPortTable))
	}
	rtPortPut(t, coll, "remotes", rtPortHost(t, f.farPod), uint32(0x0a000002))
	rtPortRoute(t, coll, f, f.remoteCIDR)
	return coll
}

// rtPortRoute sends cidr to the router and lets it forward from there.
func rtPortRoute(t *testing.T, coll *ebpf.Collection, f rtPortFamily, cidr string) {
	t.Helper()
	router, _ := addr128(f.router)
	v := overlayRtVal{Kind: uint8(RoutePort)}
	if isV6CIDR(cidr) {
		v.V6 = 1
	}
	rtPortPut(t, coll, "vpc_routes", rtPortKey(t, rtPortTable, cidr), v)
	rtPortPut(t, coll, "rt_port", rtPortRouteKey(t, rtPortTable, cidr), router)
	var ep overlayEndpoint
	if err := coll.Maps["locals"].Lookup(rtPortLocal(f.router), &ep); err == nil {
		rtPortPut(t, coll, "fwd_src", rtPortRouteKey(t, ep.Ifindex, cidr),
			overlayFwdGrant{Net: rtPortNet, Ip: router})
	}
}

// rtPortGroupPod attaches the pod to a group; cidr, when set, is admitted by it to
// and from TCP and UDP port 80.
func rtPortGroupPod(t *testing.T, coll *ebpf.Collection, f rtPortFamily, cidr string) {
	t.Helper()
	rtPortPut(t, coll, "sg_members", rtPortLocal(f.pod), overlaySgIds{Id: [16]uint16{rtPortGroup}})
	if cidr == "" {
		return
	}
	lpm := rtPortKey(t, 0, cidr)
	for _, proto := range []uint16{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		rule := overlaySgCidrKey{
			Prefixlen: 96 + lpm.Prefixlen - 32, Net: rtPortNet, Group: rtPortGroup, Port: htons(80), Proto: proto, Addr: lpm.Addr,
		}
		rtPortPut(t, coll, "sg_cidr", rule, uint8(1))
		rtPortPut(t, coll, "sg_egress_cidr", rule, uint8(1))
	}
}

func rtPortPut(t *testing.T, coll *ebpf.Collection, name string, key, value any) {
	t.Helper()
	if err := coll.Maps[name].Put(key, value); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func rtPortKey(t *testing.T, scope uint32, cidr string) overlayLpmKey {
	t.Helper()
	k, err := lpmKey(scope, cidr)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rtPortRouteKey(t *testing.T, scope uint32, cidr string) overlayLpmKey {
	t.Helper()
	k, err := familyKey(scope, cidr)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// rtPortHost is the key of one address in the VPC.
func rtPortHost(t *testing.T, ip net.IP) overlayLpmKey {
	t.Helper()
	if ip.To4() != nil {
		return rtPortKey(t, rtPortNet, ip.String()+"/32")
	}
	return rtPortKey(t, rtPortNet, ip.String()+"/128")
}

func rtPortLocal(ip net.IP) overlayLocalKey {
	a, _ := addr128(ip)
	return overlayLocalKey{Net: rtPortNet, Ip: a}
}

// rtPortRun runs a program on a packet at the veth under test and returns the verdict,
// the packet's mark and the frame.
func rtPortRun(t *testing.T, coll *ebpf.Collection, prog string, mark uint32, pkt []byte) (uint32, uint32, []byte) {
	t.Helper()
	ctxOut := make([]byte, 192) // sizeof(struct __sk_buff)
	opts := ebpf.RunOptions{
		Data:       pkt,
		DataOut:    make([]byte, 256),
		Context:    lbVPCSkb{Ifindex: rtPortIf, IngressIfindex: rtPortIf, Mark: mark},
		ContextOut: ctxOut,
	}
	ret, err := coll.Programs[prog].Run(&opts)
	if err != nil {
		t.Fatalf("%s: test run: %v", prog, err)
	}
	return ret, binary.NativeEndian.Uint32(ctxOut[8:]), opts.DataOut
}

func rtPortPacket(src, dst net.IP, proto, flags byte, dport uint16) []byte {
	return floatSGPacket(floatSGFamily{client: src, public: dst}, proto, flags, 40000, dport)
}

func rtPortEach(t *testing.T, fn func(t *testing.T, f rtPortFamily)) {
	for _, f := range rtPortFamilies {
		t.Run(f.name, func(t *testing.T) { fn(t, f) })
	}
}

// A pod's packet to a routed destination reaches the router with its addresses
// unchanged, on this node or another.
func TestRoutePortDeliversToRouter(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.pod)
		pkt := rtPortPacket(f.pod, f.remote, unix.IPPROTO_TCP, tcpSYN, 80)

		ret, mark, out := rtPortRun(t, coll, "cozyplane_from_pod", 0, pkt)
		if ret != lbVPCActRedirect || mark&rtPortMarkHop == 0 || out[5] != rtPortOtherIf {
			t.Fatalf("verdict %d, mark %#x, dmac %x; want a redirect to the router", ret, mark, out[:6])
		}
		if string(out[6:len(pkt)]) != string(pkt[6:]) {
			t.Error("the packet was rewritten")
		}
		// It may equal a floating IP or a fabric IP of anybody.
		remote, _ := addr128(f.remote)
		pod, _ := addr128(f.pod)
		for _, m := range []string{"floating", "bridges"} {
			rtPortPut(t, coll, m, remote, overlayBridgeEp{Net: rtPortPeerNet, VpcIp: pod})
		}
		ret, _, out = rtPortRun(t, coll, "cozyplane_to_pod", rtPortMarkHop, pkt)
		if ret != floatSGActOK || string(out[:len(pkt)]) != string(pkt) {
			t.Errorf("to_pod on the router: verdict %d, want the packet delivered unchanged", ret)
		}

		// The router on another node: the frame names the table, so that node
		// finds the router too.
		if err := coll.Maps["locals"].Delete(rtPortLocal(f.router)); err != nil {
			t.Fatal(err)
		}
		rtPortPut(t, coll, "remotes", rtPortHost(t, f.router), uint32(0x0a000002))
		ret, _, out = rtPortRun(t, coll, "cozyplane_from_pod", 0, pkt)
		if want := []byte{0x02, 0xcf, 0xce, 0x01, 0x02, 0x03}; ret != lbVPCActRedirect || string(out[:6]) != string(want) {
			t.Errorf("remote router: verdict %d, dmac %x; want a redirect with %x", ret, out[:6], want)
		}

		// Gone altogether: dropped and counted, never sent another way.
		if err := coll.Maps["remotes"].Delete(rtPortHost(t, f.router)); err != nil {
			t.Fatal(err)
		}
		if ret, _, _ = rtPortRun(t, coll, "cozyplane_from_pod", 0, pkt); ret != lbVPCActShot {
			t.Errorf("no router: verdict %d, want drop", ret)
		}
		var drops uint64
		if err := coll.Maps["route_drops"].Lookup(overlayRouteDropKey{Net: rtPortNet, Reason: 4}, &drops); err != nil || drops != 1 {
			t.Errorf("no_port drops = %d (%v), want 1", drops, err)
		}
	})
}

// The router's own packet to a destination routed to it would come back to it.
func TestRoutePortNoLoop(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.router)
		if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0,
			rtPortPacket(f.router, f.remote, unix.IPPROTO_TCP, tcpSYN, 80)); ret != lbVPCActShot {
			t.Errorf("verdict %d, want drop", ret)
		}
	})
}

// A grouped pod reaches a routed destination only by a to:{cidr} rule.
func TestRoutePortSenderGroups(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.pod)
		run := func(dport uint16) uint32 {
			ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(f.pod, f.remote, unix.IPPROTO_TCP, tcpSYN, dport))
			return ret
		}
		rtPortGroupPod(t, coll, f, "")
		if ret := run(80); ret != lbVPCActShot {
			t.Errorf("no rule: verdict %d, want drop", ret)
		}
		rtPortGroupPod(t, coll, f, f.remoteCIDR)
		if ret := run(80); ret != lbVPCActRedirect {
			t.Errorf("admitted port: verdict %d, want redirect", ret)
		}
		if ret := run(443); ret != lbVPCActShot {
			t.Errorf("another port: verdict %d, want drop", ret)
		}
	})
}

// Only the router may send from an address not its own, only from what is routed
// to it, and only into its own VPC.
func TestRoutePortSourceCheck(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		for _, tc := range []struct {
			name     string
			route    string // an extra route to the router
			from     net.IP // the Port that sends it
			src, dst net.IP
			want     uint32
		}{
			{"the router, from the routed destination", "", f.router, f.remote, f.pod, lbVPCActRedirect},
			{"the router, to a pod on another node", "", f.router, f.remote, f.farPod, lbVPCActRedirect},
			{"the router, from anywhere under a default route", f.anywhere(), f.router, f.stranger, f.pod, lbVPCActRedirect},
			{"another pod, from the routed destination", "", f.pod, f.remote, f.router, lbVPCActShot},
			{"another pod, under a default route", f.anywhere(), f.pod, f.stranger, f.router, lbVPCActShot},
			{"the router, from an address nobody routed to it", "", f.router, f.stranger, f.pod, lbVPCActShot},
			{"the router, as a neighbour in the VPC", f.anywhere(), f.router, f.farPod, f.pod, lbVPCActShot},
			{"the router, as a pod of a peer", f.anywhere(), f.router, f.peerPod, f.pod, lbVPCActShot},
			{"the router, as a pod of the cluster", f.anywhere(), f.router, f.clusterPod, f.pod, lbVPCActShot},
			{"the router, as a node", f.anywhere(), f.router, f.node, f.pod, lbVPCActShot},
			{"the router, as the pod's gateway", f.anywhere(), f.router, f.gateway, f.pod, lbVPCActShot},
			{"the router, as the resolver", f.anywhere(), f.router, map[string]net.IP{"v4": net.ParseIP("169.254.169.253").To4(), "v6": net.ParseIP("fd43:5a50:4c4e::53")}[f.name], f.pod, lbVPCActShot},
			{"the router, into a peer", f.anywhere(), f.router, f.remote, f.peerPod, lbVPCActShot},
			{"the router, to the outside", f.anywhere(), f.router, f.remote, f.stranger, lbVPCActShot},
			{"the router, to the cluster", f.anywhere(), f.router, f.remote, f.clusterPod, lbVPCActShot},
		} {
			t.Run(tc.name, func(t *testing.T) {
				coll := rtPortLoad(t, f, tc.from)
				rtPortPut(t, coll, "peers", overlayPeerKey{SrcNet: rtPortNet, DstNet: rtPortPeerNet}, uint8(1))
				rtPortPut(t, coll, "sg_drops", uint32(rtPortNet), make([]uint64, ebpf.MustPossibleCPU()))
				if tc.route != "" {
					rtPortRoute(t, coll, f, tc.route)
				}
				ret, mark, out := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(tc.src, tc.dst, unix.IPPROTO_TCP, tcpSYN, 80))
				if ret != tc.want {
					t.Fatalf("verdict %d, want %d", ret, tc.want)
				}
				if tc.want == lbVPCActShot {
					if drops := rtPortDrops(t, coll); drops != 1 {
						t.Errorf("sg_drops = %d, want 1", drops)
					}
					return
				}
				if tc.dst.Equal(f.farPod) {
					if want := []byte{0x02, 0xcf, 0xcd, 0, 0, 0}; string(out[:6]) != string(want) {
						t.Errorf("dmac %x, want %x", out[:6], want)
					}
				} else if mark&rtPortMarkFwd == 0 || out[5] != rtPortOtherIf {
					t.Errorf("mark %#x, dmac %x; want the packet marked as forwarded, to the pod", mark, out[:6])
				}
			})
		}
	})
}

// The same addresses in another tenant's VPC grant nothing: routes, forwarding
// Ports and pods are looked up under the sender's own net.
func TestRoutePortOtherTenant(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.router)
		// The router's veth now belongs to a VPC with the same CIDR and no routes.
		const other = 300
		rtPortPut(t, coll, "ports", uint32(rtPortIf), uint32(other))
		rtPortPut(t, coll, "networks", rtPortKey(t, other, f.vpcCIDR), uint32(other))
		router := rtPortLocal(f.router)
		router.Net = other
		rtPortPut(t, coll, "locals", router, overlayEndpoint{Ifindex: rtPortIf})
		if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0,
			rtPortPacket(f.remote, f.pod, unix.IPPROTO_TCP, tcpSYN, 80)); ret != lbVPCActShot {
			t.Errorf("verdict %d, want drop", ret)
		}
	})
}

// What the router forwards into the VPC is judged by the destination's groups as
// traffic from outside.
func TestRoutePortDestinationGroups(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.pod)
		run := func(mark uint32, proto, flags byte, dport uint16) uint32 {
			ret, _, _ := rtPortRun(t, coll, "cozyplane_to_pod", mark, rtPortPacket(f.remote, f.pod, proto, flags, dport))
			return ret
		}
		if ret := run(rtPortMarkFwd, unix.IPPROTO_TCP, tcpSYN, 443); ret != floatSGActOK {
			t.Errorf("a pod in no group: verdict %d, want deliver", ret)
		}
		if ret := run(0, unix.IPPROTO_TCP, tcpSYN, 80); ret != floatSGActShot {
			t.Errorf("not from the router: verdict %d, want drop", ret)
		}
		rtPortGroupPod(t, coll, f, f.remoteCIDR)
		for _, tc := range []struct {
			name         string
			proto, flags byte
			dport        uint16
			want         uint32
		}{
			{"a new connection to an admitted port", unix.IPPROTO_TCP, tcpSYN, 80, floatSGActOK},
			{"a new connection to another port", unix.IPPROTO_TCP, tcpSYN, 443, floatSGActShot},
			{"the reply to the pod's own connection", unix.IPPROTO_TCP, tcpSYN | tcpACK, 40000, floatSGActOK},
			{"a datagram to another port", unix.IPPROTO_UDP, 0, 443, floatSGActShot},
		} {
			if ret := run(rtPortMarkFwd, tc.proto, tc.flags, tc.dport); ret != tc.want {
				t.Errorf("%s: verdict %d, want %d", tc.name, ret, tc.want)
			}
		}
	})
}

// IP options move the L4 header away from where the groups read the port.
func TestRoutePortRefusesIPOptions(t *testing.T) {
	f := rtPortFamilies[0]
	for _, tc := range []struct{ from, src, dst net.IP }{{f.router, f.remote, f.pod}, {f.pod, f.pod, f.remote}} {
		coll := rtPortLoad(t, f, tc.from)
		pkt := rtPortPacket(tc.src, tc.dst, unix.IPPROTO_TCP, tcpSYN, 80)
		if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, pkt); ret != lbVPCActRedirect {
			t.Fatalf("%s -> %s: verdict %d, want redirect", tc.src, tc.dst, ret)
		}
		pkt[14] = 0x46
		rtPortPut(t, coll, "sg_drops", uint32(rtPortNet), make([]uint64, ebpf.MustPossibleCPU()))
		if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, pkt); ret != lbVPCActShot || rtPortDrops(t, coll) != 1 {
			t.Errorf("%s -> %s with IP options: verdict %d, %d drops counted; want a counted drop", tc.src, tc.dst, ret, rtPortDrops(t, coll))
		}
	}
}

// A fragment hides from the groups what the whole packet would show them, so a
// grouped pod sends none toward the router, whatever its rules, and gets none from
// it; the drop is counted. Pods in no group and the router itself are not judged.
func TestRoutePortFragments(t *testing.T) {
	f := rtPortFamilies[0]
	for _, fr := range []struct {
		name string
		off  uint16
	}{{"the first fragment", 0x2000}, {"a middle one", 0x2001}, {"the last one", 0x0001}, {"don't fragment", 0x4000}} {
		t.Run(fr.name, func(t *testing.T) {
			isFrag := fr.off != 0x4000
			for _, tc := range []struct {
				name     string
				grouped  bool
				prog     string
				mark     uint32
				src, dst net.IP
				ok       uint32
			}{
				{"a pod in no group sends", false, "cozyplane_from_pod", 0, f.pod, f.remote, lbVPCActRedirect},
				{"a grouped pod sends", true, "cozyplane_from_pod", 0, f.pod, f.remote, lbVPCActRedirect},
				{"a pod in no group gets", false, "cozyplane_to_pod", rtPortMarkFwd, f.remote, f.pod, floatSGActOK},
				{"a grouped pod gets", true, "cozyplane_to_pod", rtPortMarkFwd, f.remote, f.pod, floatSGActOK},
			} {
				coll := rtPortLoad(t, f, f.pod)
				rtPortPut(t, coll, "sg_drops", uint32(rtPortNet), make([]uint64, ebpf.MustPossibleCPU()))
				if tc.grouped {
					rtPortGroupPod(t, coll, f, f.remoteCIDR)
				}
				for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
					pkt := rtPortPacket(tc.src, tc.dst, proto, 0, 80)
					binary.BigEndian.PutUint16(pkt[20:], fr.off)
					want, drops := tc.ok, uint64(0)
					if isFrag && tc.grouped {
						want, drops = lbVPCActShot, 1
					}
					before := rtPortDrops(t, coll)
					if ret, _, _ := rtPortRun(t, coll, tc.prog, tc.mark, pkt); ret != want {
						t.Errorf("%s, protocol %d: verdict %d, want %d", tc.name, proto, ret, want)
					}
					if got := rtPortDrops(t, coll) - before; got != drops {
						t.Errorf("%s, protocol %d: %d drops counted, want %d", tc.name, proto, got, drops)
					}
				}
			}
		})
	}
}

// A ::/0 route neither carries IPv4 nor lets the router send from IPv4 addresses.
func TestRoutePortFamilies(t *testing.T) {
	v4, v6 := rtPortFamilies[0], rtPortFamilies[1]
	for _, tc := range []struct {
		name           string
		self, src, dst net.IP
	}{
		{"the router sends from v4", v4.router, v4.stranger, v4.pod},
		{"a pod sends to v4", v4.pod, v4.pod, v4.stranger},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coll := rtPortLoad(t, v4, tc.self)
			ifindex := uint32(rtPortOtherIf)
			if tc.self.Equal(v4.router) {
				ifindex = rtPortIf
			}
			rtPortPut(t, coll, "locals", rtPortLocal(v6.router), overlayEndpoint{Ifindex: ifindex})
			rtPortRoute(t, coll, v6, "::/0")
			if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(tc.src, tc.dst, unix.IPPROTO_TCP, tcpSYN, 80)); ret != lbVPCActShot {
				t.Errorf("verdict %d, want drop", ret)
			}
		})
	}
}

// A route to a target other than a Port takes the packets of both families, so a table
// with only ::/0 carries IPv4 as 0.0.0.0/0 would.
func TestIPv6DefaultRouteCarriesIPv4(t *testing.T) {
	f := rtPortFamilies[0]
	for _, tc := range []struct {
		name    string
		val     overlayRtVal
		counter string
		key     any
	}{
		{"natGateway", overlayRtVal{Kind: uint8(RouteNAT), Natgw: 3}, "nat_stats", overlayNatStatKey{Natgw: 3, Counter: 0}},
		{"internet", overlayRtVal{Kind: uint8(RouteInternet)}, "route_drops", overlayRouteDropKey{Net: rtPortNet, Reason: 2}},
		{"blackhole", overlayRtVal{Kind: uint8(RouteBlackhole)}, "route_drops", overlayRouteDropKey{Net: rtPortNet, Reason: 0}},
	} {
		for _, dst := range []string{"0.0.0.0/0", "::/0"} {
			t.Run(tc.name+" "+dst, func(t *testing.T) {
				coll := rtPortLoad(t, f, f.pod)
				rtPortPut(t, coll, "vpc_routes", rtPortKey(t, rtPortTable, dst), tc.val)
				rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(f.pod, f.stranger, unix.IPPROTO_TCP, tcpSYN, 80))
				// No target is set up, so it counts the packet it was given and drops it.
				if n := rtPortCount(t, coll, tc.counter, tc.key); n != 1 {
					t.Errorf("the target got %d packets, want 1", n)
				}
			})
		}
	}
}

// An IPv6 packet to a NAT64 address goes to the router of ::/0, and never to the router
// of an IPv4 route that shares its bits.
func TestRoutePortNAT64Destination(t *testing.T) {
	v4, v6 := rtPortFamilies[0], rtPortFamilies[1]
	for _, tc := range []struct {
		name string
		v4   bool
		want uint32
	}{
		{"::/0 alone", false, lbVPCActRedirect},
		{"0.0.0.0/0 to a router too", true, lbVPCActShot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coll := rtPortLoad(t, v6, v6.pod)
			rtPortRoute(t, coll, v6, "::/0")
			if tc.v4 {
				rtPortRoute(t, coll, v4, "0.0.0.0/0")
			}
			ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(v6.pod, net.ParseIP("64:ff9b::808:808"), unix.IPPROTO_TCP, tcpSYN, 80))
			if ret != tc.want {
				t.Errorf("verdict %d, want %d", ret, tc.want)
			}
		})
	}
}

// What the router sends to an address of the VPC that no Port has is counted.
func TestRoutePortNoSuchPort(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.router)
		nobody := append(net.IP(nil), f.pod...)
		nobody[len(nobody)-1] = 99
		if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(f.remote, nobody, unix.IPPROTO_TCP, tcpSYN, 80)); ret != lbVPCActShot {
			t.Errorf("verdict %d, want drop", ret)
		}
		if n := rtPortRouteDrops(t, coll, 4); n != 1 {
			t.Errorf("no_port drops = %d, want 1", n)
		}
	})
}

// 0.0.0.0/0 and 64:ff9b::/96 are two routes, and an entry that cannot be programmed
// is dropped without holding up other tables.
func TestSyncRoutes(t *testing.T) {
	coll := lbVPCLoad(t)
	m := &Manager{}
	m.objs.VpcRoutes, m.objs.RtPort = coll.Maps["vpc_routes"], coll.Maps["rt_port"]
	kind := func(table uint32, cidr string) RouteKind {
		var v overlayRtVal
		_ = m.objs.VpcRoutes.Lookup(rtPortKey(t, table, cidr), &v)
		return RouteKind(v.Kind)
	}
	pair := []Route{
		{Table: 7, CIDR: "64:ff9b::/96", Kind: RouteBlackhole},
		{Table: 7, CIDR: "0.0.0.0/0", Kind: RouteInternet},
		{Table: 8, CIDR: "0.0.0.0/0", Kind: RouteInternet},
	}
	for range 2 {
		if err := m.SyncRoutes(pair); err == nil {
			t.Error("no error for two routes with one key")
		}
		if a, b := kind(7, "0.0.0.0/0"), kind(8, "0.0.0.0/0"); a != RouteInternet || b != RouteInternet {
			t.Errorf("kinds %d and %d, want the IPv4 route and table 8 programmed", a, b)
		}
		pair[0], pair[1] = pair[1], pair[0]
	}
	if err := m.SyncRoutes([]Route{
		{Table: 7, CIDR: "198.51.100.0/24", Kind: RoutePort, Port: "bad"},
		{Table: 7, CIDR: "nonsense", Kind: RouteInternet},
		{Table: 8, CIDR: "0.0.0.0/0", Kind: RouteInternet},
	}); err == nil {
		t.Error("no error for the bad entries")
	}
	if a, b := kind(7, "198.51.100.0/24"), kind(8, "0.0.0.0/0"); a != RouteUnresolved || b != RouteInternet {
		t.Errorf("kinds %d and %d; want the bad entry unresolved and table 8 programmed", a, b)
	}
}

// A route inside a peer's CIDR works both ways; a shorter one never lets the router
// send as a peer.
func TestRoutePortInsidePeer(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		inside := map[string]string{"v4": "10.20.0.0/25", "v6": "fd00:20::/80"}[f.name]
		reply := func(coll *ebpf.Collection) uint32 {
			ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(f.peerPod, f.pod, unix.IPPROTO_TCP, tcpSYN|tcpACK, 80))
			return ret
		}
		coll := rtPortLoad(t, f, f.router)
		rtPortRoute(t, coll, f, f.anywhere())
		if ret := reply(coll); ret != lbVPCActShot {
			t.Errorf("a default route: verdict %d, want drop", ret)
		}
		router, _ := addr128(f.router)
		rtPortPut(t, coll, "fwd_src", rtPortRouteKey(t, rtPortIf, inside),
			overlayFwdGrant{Net: rtPortNet, Peer: 1, Ip: router})
		if ret := reply(coll); ret != lbVPCActRedirect {
			t.Errorf("a route inside the peer's CIDR: verdict %d, want redirect", ret)
		}
	})
}

// A grant ends with the Port's hold on the interface: a staged router, or a new Port
// on a reused ifindex, gets nothing from it.
func TestRoutePortGrantNeedsPort(t *testing.T) {
	rtPortEach(t, func(t *testing.T, f rtPortFamily) {
		coll := rtPortLoad(t, f, f.router)
		if err := coll.Maps["locals"].Delete(rtPortLocal(f.router)); err != nil {
			t.Fatal(err)
		}
		if ret, _, _ := rtPortRun(t, coll, "cozyplane_from_pod", 0, rtPortPacket(f.remote, f.pod, unix.IPPROTO_TCP, tcpSYN, 80)); ret != lbVPCActShot {
			t.Errorf("verdict %d, want drop", ret)
		}
	})
}

// Routed traffic is metered in both directions, as any traffic inside the VPC.
func TestRoutePortMetering(t *testing.T) {
	f := rtPortFamilies[0]
	for _, mark := range []uint32{rtPortMarkHop, rtPortMarkFwd} {
		coll := rtPortLoad(t, f, f.pod)
		rtPortPut(t, coll, "vpc_counters", uint32(rtPortNet), make([]overlayVpcCounter, ebpf.MustPossibleCPU()))
		rtPortRun(t, coll, "cozyplane_to_pod", mark, rtPortPacket(f.remote, f.pod, unix.IPPROTO_TCP, tcpACK, 80))
		var perCPU []overlayVpcCounter
		if err := coll.Maps["vpc_counters"].Lookup(uint32(rtPortNet), &perCPU); err != nil {
			t.Fatal(err)
		}
		var rx, tx uint64
		for _, c := range perCPU {
			rx, tx = rx+c.RxPackets, tx+c.TxPackets
		}
		if rx != 1 || tx != 1 {
			t.Errorf("mark %#x: rx %d, tx %d; want 1 and 1", mark, rx, tx)
		}
	}
}

// rtPortRouteDrops is what route_drops says for the VPC and a reason.
func rtPortRouteDrops(t *testing.T, coll *ebpf.Collection, reason uint32) uint64 {
	t.Helper()
	return rtPortCount(t, coll, "route_drops", overlayRouteDropKey{Net: rtPortNet, Reason: reason})
}

func rtPortCount(t *testing.T, coll *ebpf.Collection, name string, key any) uint64 {
	t.Helper()
	var n uint64
	if err := coll.Maps[name].Lookup(key, &n); err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return n
}

// rtPortDrops is what the VPC's security-group drop counter says.
func rtPortDrops(t *testing.T, coll *ebpf.Collection) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := coll.Maps["sg_drops"].Lookup(uint32(rtPortNet), &perCPU); err != nil {
		t.Fatalf("read sg_drops: %v", err)
	}
	var n uint64
	for _, c := range perCPU {
		n += c
	}
	return n
}
