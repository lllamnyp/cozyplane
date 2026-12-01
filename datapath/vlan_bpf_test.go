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
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
)

// These tests run the compiled datapath in the kernel with BPF_PROG_TEST_RUN:
// the embedded object is loaded unpinned, its maps are filled the way the
// agent and the CNI would fill them, and crafted frames are run through the
// hooks. They need CAP_BPF and CAP_NET_ADMIN (the test creates dummy links
// for skb->ifindex to name), so they run only when asked:
//
//	COZYPLANE_BPF_TEST=1 go test ./datapath -run BPF
//
// (as root, e.g. in a privileged container). The verifier accepting every
// program is checked on the way.

const (
	tcActOK       = 0
	tcActShot     = 2
	tcActRedirect = 7

	vlanMark = 0x800000
	vlanEW   = 0x1000000
)

// skbCtx is the prefix of struct __sk_buff that BPF_PROG_TEST_RUN accepts as
// input: the kernel resolves ifindex to a device and reads mark from it.
type skbCtx struct {
	Len            uint32
	PktType        uint32
	Mark           uint32
	QueueMapping   uint32
	Protocol       uint32
	VlanPresent    uint32
	VlanTci        uint32
	VlanProto      uint32
	Priority       uint32
	IngressIfindex uint32
	Ifindex        uint32
	TcIndex        uint32
	Cb             [5]uint32
}

type vlanBPF struct {
	objs   overlayObjects
	portA  int // a VLAN Port's host veth
	portB  int // another Port of the same net, same node
	other  int // an overlay pod's veth
	link   int // the VLAN link
	net    uint32
	macA   net.HardwareAddr
	macB   net.HardwareAddr
	ipA    net.IP
	ipB    net.IP
	router net.HardwareAddr
}

func dummy(t *testing.T, name string) int {
	t.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = name
	_ = netlink.LinkDel(&netlink.Dummy{LinkAttrs: la})
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(l) })
	return l.Attrs().Index
}

func loadVLANBPF(t *testing.T) *vlanBPF {
	t.Helper()
	if os.Getenv("COZYPLANE_BPF_TEST") != "1" || os.Getuid() != 0 {
		t.Skip("set COZYPLANE_BPF_TEST=1 and run as root to exercise the datapath in the kernel")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := loadOverlay()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	v := &vlanBPF{
		net:    1042,
		macA:   net.HardwareAddr{0x02, 0xaa, 0, 0, 0, 0x0a},
		macB:   net.HardwareAddr{0x02, 0xaa, 0, 0, 0, 0x0b},
		ipA:    net.ParseIP("10.139.0.42").To4(),
		ipB:    net.ParseIP("10.139.0.43").To4(),
		router: net.HardwareAddr{0x00, 0x50, 0x56, 0, 0, 0x01},
	}
	if err := spec.LoadAndAssign(&v.objs, nil); err != nil {
		t.Fatalf("load datapath (verifier): %+v", err)
	}
	t.Cleanup(func() { _ = v.objs.Close() })
	for slot, prog := range map[uint32]*ebpf.Program{
		4: v.objs.CozyplaneVpcEgress,
		5: v.objs.CozyplaneFromPod,
		6: v.objs.CozyplaneNatReverse,
		7: v.objs.CozyplaneVlanEgress,
		8: v.objs.CozyplaneVlanFlood,
		9: v.objs.CozyplaneFromUplink,
	} {
		if err := v.objs.LbProg.Put(slot, uint32(prog.FD())); err != nil {
			t.Fatal(err)
		}
	}

	v.portA = dummy(t, "cpvt-a")
	v.portB = dummy(t, "cpvt-b")
	v.other = dummy(t, "cpvt-o")
	v.link = dummy(t, "cpvt-link")

	put := func(m *ebpf.Map, k, val any) {
		t.Helper()
		if err := m.Put(k, val); err != nil {
			t.Fatal(err)
		}
	}
	put(v.objs.Ports, uint32(v.portA), v.net|PortVLANFlag)
	put(v.objs.Ports, uint32(v.portB), v.net|PortVLANFlag)
	put(v.objs.Ports, uint32(v.other), uint32(1043))
	for _, p := range []struct {
		ifindex int
		mac     net.HardwareAddr
		ip      net.IP
	}{{v.portA, v.macA, v.ipA}, {v.portB, v.macB, v.ipB}} {
		lk, _ := localKey(v.net, p.ip)
		ep := overlayEndpoint{Ifindex: uint32(p.ifindex)}
		copy(ep.Mac[:], p.mac)
		put(v.objs.Locals, lk, ep)
		fk, _ := vlanFdbKey(v.net, p.mac)
		a, _ := addr128(p.ip)
		put(v.objs.VlanFdb, fk, overlayVlanFdbVal{Ifindex: uint32(p.ifindex), Ip: a})
	}
	put(v.objs.VlanNets, v.net, overlayVlanNetVal{Ifindex: uint32(v.link), Mtu: 1500})
	put(v.objs.VlanLinks, uint32(v.link), overlayVlanLinkVal{Net: v.net})
	flood := overlayVlanFloodVal{N: 2}
	flood.Ifindex[0], flood.Ifindex[1] = uint32(v.portA), uint32(v.portB)
	put(v.objs.VlanFlood, v.net, flood)
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	put(v.objs.SgDrops, v.net, make([]uint64, ncpu))
	put(v.objs.VpcCounters, v.net, make([]overlayVpcCounter, ncpu))
	return v
}

// run runs prog on frame as if it arrived on ifindex with mark, returning the
// verdict and the mark the program left.
func run(t *testing.T, prog *ebpf.Program, ifindex int, mark uint32, frame []byte) (int, uint32) {
	t.Helper()
	in := skbCtx{Ifindex: uint32(ifindex), Mark: mark}
	// The kernel writes the whole __sk_buff back and refuses (ENOSPC) a
	// shorter buffer; mark is its third word.
	out := make([]byte, 512)
	ret, err := prog.Run(&ebpf.RunOptions{Data: frame, Context: in, ContextOut: out})
	if err != nil {
		t.Fatalf("test run: %v", err)
	}
	return int(ret), binary.NativeEndian.Uint32(out[8:12])
}

func eth(dst, src net.HardwareAddr, proto uint16) []byte {
	b := make([]byte, 14)
	copy(b, dst)
	copy(b[6:], src)
	binary.BigEndian.PutUint16(b[12:], proto)
	return b
}

func ipv4Frame(dst, src net.HardwareAddr, sip, dip net.IP) []byte {
	b := eth(dst, src, 0x0800)
	ip := make([]byte, 20+8)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:], sip.To4())
	copy(ip[16:], dip.To4())
	binary.BigEndian.PutUint16(ip[20:], 40000)
	binary.BigEndian.PutUint16(ip[22:], 9)
	binary.BigEndian.PutUint16(ip[24:], 8)
	return append(b, ip...)
}

func arpFrame(dst, src net.HardwareAddr, op uint16, sha net.HardwareAddr, sip, tip net.IP) []byte {
	b := eth(dst, src, 0x0806)
	a := make([]byte, 28)
	binary.BigEndian.PutUint16(a[0:], 1)
	binary.BigEndian.PutUint16(a[2:], 0x0800)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:], op)
	copy(a[8:], sha)
	copy(a[14:], sip.To4())
	copy(a[24:], tip.To4())
	return append(b, a...)
}

var bcast = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func (v *vlanBPF) sgDrops(t *testing.T) uint64 {
	t.Helper()
	var per []uint64
	if err := v.objs.SgDrops.Lookup(v.net, &per); err != nil {
		t.Fatal(err)
	}
	var d uint64
	for _, n := range per {
		d += n
	}
	return d
}

func (v *vlanBPF) nsVLAN(t *testing.T, in int) uint64 {
	t.Helper()
	var per []overlayVpcCounter
	if err := v.objs.VpcCounters.Lookup(v.net, &per); err != nil {
		t.Fatal(err)
	}
	var n uint64
	for _, c := range per {
		n += c.NsPackets[NSVLAN][in]
	}
	return n
}

// The from_pod VLAN arm: a VLAN Port is an L2 host on the external VLAN, with
// its identity enforced and the fabric bridge kept local.
func TestBPFVLANEgress(t *testing.T) {
	v := loadVLANBPF(t)
	fromPod := v.objs.CozyplaneFromPod
	other := net.ParseIP("10.139.0.10")
	router := net.ParseIP("10.139.0.1")

	cases := []struct {
		name     string
		frame    []byte
		wantRet  int
		wantMark uint32
		spoof    bool
	}{
		{"to an external host: the wire, unchanged",
			ipv4Frame(v.router, v.macA, v.ipA, other), tcActRedirect, vlanMark, false},
		{"to a Port on this node: delivered locally",
			ipv4Frame(v.macB, v.macA, v.ipA, v.ipB), tcActRedirect, vlanEW, false},
		{"forged source IP",
			ipv4Frame(v.router, v.macA, v.ipB, other), tcActShot, 0, true},
		{"forged source MAC",
			ipv4Frame(v.router, v.macB, v.ipA, other), tcActShot, 0, true},
		{"other link-local destination never reaches the router",
			ipv4Frame(v.router, v.macA, v.ipA, net.ParseIP("169.254.7.7")), tcActShot, 0, false},
		{"IPv6 is not carried yet",
			eth(v.router, v.macA, 0x86dd), tcActShot, 0, false},
		{"guest 802.1Q tag",
			eth(v.router, v.macA, 0x8100), tcActShot, 0, false},
		{"ARP for the bridge address: the host veth answers",
			arpFrame(bcast, v.macA, 1, v.macA, v.ipA, net.ParseIP("169.254.1.1")), tcActOK, 0, false},
		{"ARP for a Port on this node: to that Port only",
			arpFrame(bcast, v.macA, 1, v.macA, v.ipA, v.ipB), tcActRedirect, vlanEW, false},
		{"ARP for the router: the wire",
			arpFrame(bcast, v.macA, 1, v.macA, v.ipA, router), tcActRedirect, vlanMark, false},
		{"ARP probe (sender 0.0.0.0)",
			arpFrame(bcast, v.macA, 1, v.macA, net.IPv4zero, v.ipA), tcActRedirect, vlanMark, false},
		{"GARP claiming the router's address",
			arpFrame(bcast, v.macA, 1, v.macA, router, router), tcActShot, 0, true},
		{"ARP with a forged sender MAC",
			arpFrame(bcast, v.macA, 1, v.macB, v.ipA, router), tcActShot, 0, true},
		{"RARP self-announce",
			arpFrame(bcast, v.macA, 3, v.macA, net.IPv4zero, net.IPv4zero)[:14+28], tcActRedirect, vlanMark, false},
	}
	// RARP shares the ARP layout with its own ethertype.
	binary.BigEndian.PutUint16(cases[len(cases)-1].frame[12:], 0x8035)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			drops := v.sgDrops(t)
			wire := v.nsVLAN(t, 0)
			ret, mark := run(t, fromPod, v.portA, 0, tc.frame)
			if ret != tc.wantRet {
				t.Fatalf("verdict %d, want %d", ret, tc.wantRet)
			}
			if tc.wantRet == tcActRedirect && mark&(vlanMark|vlanEW) != tc.wantMark {
				t.Fatalf("mark %#x, want %#x", mark, tc.wantMark)
			}
			if got := v.sgDrops(t) - drops; tc.spoof != (got == 1) {
				t.Fatalf("sg_drops grew by %d, spoof=%v", got, tc.spoof)
			}
			if got := v.nsVLAN(t, 0) - wire; (tc.wantMark == vlanMark) != (got == 1) {
				t.Fatalf("north-south vlan out grew by %d", got)
			}
		})
	}

	// Revocation: without vlan_nets the Port is isolated.
	if err := v.objs.VlanNets.Delete(v.net); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, fromPod, v.portA, 0, ipv4Frame(v.router, v.macA, v.ipA, other)); ret != tcActShot {
		t.Fatalf("revoked Port: verdict %d, want drop", ret)
	}
}

// The from_uplink VLAN arm: delivery by destination MAC, targeted ARP, and
// nothing on the wire posing as a local Port or the bridge.
func TestBPFVLANIngress(t *testing.T) {
	v := loadVLANBPF(t)
	fromUplink := v.objs.CozyplaneFromUplink
	ext := net.HardwareAddr{0x00, 0x50, 0x56, 0, 0, 0x10}
	extIP := net.ParseIP("10.139.0.10")

	cases := []struct {
		name    string
		frame   []byte
		wantRet int
	}{
		{"unicast to a local Port", ipv4Frame(v.macA, ext, extIP, v.ipA), tcActRedirect},
		{"unicast from off the subnet, via the router", ipv4Frame(v.macA, v.router, net.ParseIP("192.0.2.7"), v.ipA), tcActRedirect},
		{"flooded unknown unicast: not ours", ipv4Frame(ext, v.router, extIP, extIP), tcActOK},
		{"posing as a local Port", ipv4Frame(v.macB, v.macA, v.ipA, v.ipB), tcActShot},
		{"posing as the bridge", ipv4Frame(v.macA, ext, net.ParseIP("169.254.1.1"), v.ipA), tcActShot},
		{"ARP request for a local Port", arpFrame(bcast, ext, 1, ext, extIP, v.ipA), tcActRedirect},
		{"ARP request for someone else", arpFrame(bcast, ext, 1, ext, extIP, net.ParseIP("10.139.0.99")), tcActOK},
		{"ARP reply to a local Port", arpFrame(v.macA, ext, 2, ext, extIP, v.ipA), tcActRedirect},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ret, mark := run(t, fromUplink, v.link, 0, tc.frame)
			if ret != tc.wantRet {
				t.Fatalf("verdict %d, want %d", ret, tc.wantRet)
			}
			if ret == tcActRedirect && mark&vlanMark == 0 {
				t.Fatalf("delivered without VLAN_MARK (mark %#x)", mark)
			}
		})
	}
}

// to_pod's VLAN short path: wire frames are counted as the VPC's crossing and
// admitted only into a VLAN Port; nothing else of to_pod runs for them.
func TestBPFVLANToPod(t *testing.T) {
	v := loadVLANBPF(t)
	toPod := v.objs.CozyplaneToPod
	frame := ipv4Frame(v.macA, v.router, net.ParseIP("192.0.2.7"), v.ipA)

	in := v.nsVLAN(t, 1)
	if ret, _ := run(t, toPod, v.portA, vlanMark, frame); ret != tcActOK {
		t.Fatalf("wire frame into a VLAN Port: verdict %d", ret)
	}
	if v.nsVLAN(t, 1)-in != 1 {
		t.Fatal("wire frame not counted as north-south vlan in")
	}
	if ret, _ := run(t, toPod, v.other, vlanMark, frame); ret != tcActShot {
		t.Fatalf("VLAN-marked frame into an overlay pod: verdict %d, want drop", ret)
	}
	// Without the mark, an off-subnet source into a VLAN Port is an
	// isolation failure like any other.
	if ret, _ := run(t, toPod, v.portA, 0, frame); ret != tcActShot {
		t.Fatalf("unmarked off-net frame into a VLAN Port: verdict %d, want drop", ret)
	}
}

// The uplink egress lets a frame the VLAN arm sent out pass untouched.
func TestBPFVLANUplinkEgressGuard(t *testing.T) {
	v := loadVLANBPF(t)
	frame := ipv4Frame(v.router, v.macA, v.ipA, net.ParseIP("10.139.0.10"))
	if ret, mark := run(t, v.objs.CozyplaneFromPod, v.link, vlanMark, frame); ret != tcActOK || mark != vlanMark {
		t.Fatalf("verdict %d mark %#x, want pass untouched", ret, mark)
	}
}

// An overlay pod is untouched by the VLAN arms: its ARP still goes to the
// host veth, and a VLAN mark on a frame from it (impossible from a pod, whose
// mark the kernel clears) does not divert it either.
func TestBPFOverlayPodUnaffected(t *testing.T) {
	v := loadVLANBPF(t)
	mac := net.HardwareAddr{0x02, 0xbb, 0, 0, 0, 1}
	frame := arpFrame(bcast, mac, 1, mac, net.ParseIP("10.70.0.2"), net.ParseIP("169.254.1.1"))
	if ret, mark := run(t, v.objs.CozyplaneFromPod, v.other, 0, frame); ret != tcActOK || mark != 0 {
		t.Fatalf("overlay pod ARP: verdict %d mark %#x, want to the host stack", ret, mark)
	}
}

// txPackets reads a dummy link's transmit counter: a bpf_clone_redirect to the
// link's egress is a transmit there.
func txPackets(t *testing.T, ifindex int) uint64 {
	t.Helper()
	l, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/sys/class/net/" + l.Attrs().Name + "/statistics/tx_packets")
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Increment 4 (docs/vlan-vpc.md §5.5): broadcast and multicast reach every
// local Port of the net, both from the wire and from a Port (never back to
// the sender), and a shared link's broadcast still reaches the node.
func TestBPFVLANFlood(t *testing.T) {
	v := loadVLANBPF(t)
	ext := net.HardwareAddr{0x00, 0x50, 0x56, 0, 0, 0x10}
	extIP := net.ParseIP("10.139.0.10")
	garp := arpFrame(bcast, ext, 1, ext, extIP, extIP)
	mcast := ipv4Frame(net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 0xfb}, ext, extIP, net.ParseIP("224.0.0.251"))

	copies := func(t *testing.T, f func()) (a, b uint64) {
		t.Helper()
		a0, b0 := txPackets(t, v.portA), txPackets(t, v.portB)
		f()
		return txPackets(t, v.portA) - a0, txPackets(t, v.portB) - b0
	}

	for _, tc := range []struct {
		name  string
		frame []byte
	}{{"GARP from the wire", garp}, {"multicast from the wire", mcast}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := copies(t, func() {
				if ret, _ := run(t, v.objs.CozyplaneFromUplink, v.link, 0, tc.frame); ret != tcActOK {
					t.Fatalf("verdict %d, want the original to the kernel", ret)
				}
			})
			if a != 1 || b != 1 {
				t.Fatalf("copies: port A %d, port B %d, want one each", a, b)
			}
		})
	}

	t.Run("GARP from a Port", func(t *testing.T) {
		own := arpFrame(bcast, v.macA, 1, v.macA, v.ipA, v.ipA)
		wire := v.nsVLAN(t, 0)
		var mark uint32
		a, b := copies(t, func() {
			var ret int
			ret, mark = run(t, v.objs.CozyplaneFromPod, v.portA, 0, own)
			if ret != tcActRedirect {
				t.Fatalf("verdict %d, want the original to the wire", ret)
			}
		})
		if mark&vlanMark == 0 {
			t.Fatalf("original left without VLAN_MARK (%#x)", mark)
		}
		if a != 0 || b != 1 {
			t.Fatalf("copies: sender %d, other Port %d, want 0 and 1", a, b)
		}
		if v.nsVLAN(t, 0)-wire != 1 {
			t.Fatal("the frame to the wire was not counted once")
		}
	})

	t.Run("shared link: copies, then the uplink logic", func(t *testing.T) {
		if err := v.objs.VlanLinks.Put(uint32(v.link), overlayVlanLinkVal{Net: v.net, Flags: vlanLinkFlagShared}); err != nil {
			t.Fatal(err)
		}
		var (
			ret  int
			mark uint32
		)
		a, b := copies(t, func() { ret, mark = run(t, v.objs.CozyplaneFromUplink, v.link, 0, garp) })
		if ret != tcActOK || mark != 0 {
			t.Fatalf("verdict %d mark %#x, want the kernel with a clean mark", ret, mark)
		}
		if a != 1 || b != 1 {
			t.Fatalf("copies: port A %d, port B %d, want one each", a, b)
		}
	})
}

// Increment 5 (docs/vlan-vpc.md §6): a staged Port is a migration target not
// yet cut over, or the source after it. The wire reaches it (the switch sends
// its MAC here only once the guest announced from here), its own frames pass
// the identity checks, a same-node peer reaches it through the switch, and a
// frame from its guest living elsewhere is not taken for an impostor.
func TestBPFVLANStaged(t *testing.T) {
	v := loadVLANBPF(t)
	fk, _ := vlanFdbKey(v.net, v.macB)
	a, _ := addr128(v.ipB)
	if err := v.objs.VlanFdb.Put(fk, overlayVlanFdbVal{Ifindex: uint32(v.portB), Flags: vlanFdbFlagStaged, Ip: a}); err != nil {
		t.Fatal(err)
	}
	lk, _ := localKey(v.net, v.ipB)
	if err := v.objs.Locals.Delete(lk); err != nil {
		t.Fatal(err)
	}
	ext := net.HardwareAddr{0x00, 0x50, 0x56, 0, 0, 0x10}
	extIP := net.ParseIP("10.139.0.10")

	if ret, mark := run(t, v.objs.CozyplaneFromUplink, v.link, 0, ipv4Frame(v.macB, ext, extIP, v.ipB)); ret != tcActRedirect || mark&vlanMark == 0 {
		t.Fatalf("wire to a staged Port: verdict %d mark %#x, want delivered", ret, mark)
	}
	if ret, _ := run(t, v.objs.CozyplaneFromUplink, v.link, 0, ipv4Frame(v.macA, v.macB, v.ipB, v.ipA)); ret != tcActRedirect {
		t.Fatalf("the staged guest's frame from elsewhere: verdict %d, want delivered, not taken for an impostor", ret)
	}
	if ret, mark := run(t, v.objs.CozyplaneFromPod, v.portA, 0, ipv4Frame(v.macB, v.macA, v.ipA, v.ipB)); ret != tcActRedirect || mark&vlanMark == 0 {
		t.Fatalf("a peer to a staged Port: verdict %d mark %#x, want the wire", ret, mark)
	}
	if ret, mark := run(t, v.objs.CozyplaneFromPod, v.portB, 0, arpFrame(bcast, v.macB, 1, v.macB, v.ipB, v.ipB)); ret != tcActRedirect || mark&vlanMark == 0 {
		t.Fatalf("the staged guest's GARP: verdict %d mark %#x, want the wire", ret, mark)
	}
	rarp := arpFrame(bcast, v.macB, 3, v.macB, net.IPv4zero, net.IPv4zero)
	binary.BigEndian.PutUint16(rarp[12:], 0x8035)
	if ret, mark := run(t, v.objs.CozyplaneFromPod, v.portB, 0, rarp); ret != tcActRedirect || mark&vlanMark == 0 {
		t.Fatalf("QEMU's RARP from a staged Port: verdict %d mark %#x, want the wire", ret, mark)
	}
}
