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
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// These tests build a node in network namespaces: an uplink to a wire nobody
// answers on, and pods behind veths, with the compiled programs attached. A
// connection to an external address can only succeed by turning back at the
// uplink. They need root and skip without it.

const (
	hairpinNet    = 7
	hairpinNode   = "198.51.100.1"
	hairpinRouter = "198.51.100.254"
	hairpinPort   = 8080
)

type hairpinPod struct {
	ns  netns.NsHandle
	ip  string
	idx int
}

type hairpinBed struct {
	t      *testing.T
	mgr    *Manager
	node   netns.NsHandle
	wire   netns.NsHandle
	uplink int
	pods   int
	// The program that turns frames back.
	uplinkEgress link.Link
}

func (b *hairpinBed) must(what string, err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatalf("%s: %v", what, err)
	}
}

// in runs fn in ns and comes back to the node.
func (b *hairpinBed) in(ns netns.NsHandle, fn func()) {
	b.t.Helper()
	b.must("enter namespace", netns.Set(ns))
	defer func() { b.must("return to the node", netns.Set(b.node)) }()
	fn()
}

func (b *hairpinBed) newNS() netns.NsHandle {
	b.t.Helper()
	ns, err := netns.New()
	b.must("new namespace", err)
	b.t.Cleanup(func() { _ = ns.Close() })
	lo, err := netlink.LinkByName("lo")
	b.must("lo", err)
	b.must("lo up", netlink.LinkSetUp(lo))
	return ns
}

func (b *hairpinBed) attach(idx int, prog *ebpf.Program, at ebpf.AttachType) link.Link {
	b.t.Helper()
	l, err := link.AttachTCX(link.TCXOptions{Interface: idx, Program: prog, Attach: at})
	if errors.Is(err, ebpf.ErrNotSupported) {
		b.t.Skipf("attach: %v", err)
	}
	b.must("attach", err)
	b.t.Cleanup(func() { _ = l.Close() })
	return l
}

// veth makes a pair: name on the node, eth0 in peer.
func (b *hairpinBed) veth(name string, peer netns.NsHandle) (host, inner netlink.Link) {
	b.t.Helper()
	tmp := name + "p"
	b.must("add veth", netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: tmp}))
	p, err := netlink.LinkByName(tmp)
	b.must("veth peer", err)
	b.must("move veth peer", netlink.LinkSetNsFd(p, int(peer)))
	b.in(peer, func() {
		inner, err = netlink.LinkByName(tmp)
		b.must("veth peer", err)
		b.must("veth peer up", netlink.LinkSetUp(inner))
	})
	host, err = netlink.LinkByName(name)
	b.must("veth", err)
	b.must("veth up", netlink.LinkSetUp(host))
	return host, inner
}

func newHairpinBed(t *testing.T) *hairpinBed {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to load the datapath")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("remove memlock: %v", err)
	}
	spec, err := loadOverlay()
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	b := &hairpinBed{t: t, mgr: New()}
	if err := spec.LoadAndAssign(&b.mgr.objs, nil); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("load datapath: %v", err)
		}
		t.Fatalf("load datapath: %+v", err)
	}
	t.Cleanup(func() { _ = b.mgr.objs.Close() })

	// The thread changes namespaces, so it is not handed back to the runtime.
	runtime.LockOSThread()
	b.wire = b.newNS()
	b.node = b.newNS()
	sysctl := func(f, v string) {
		// /proc/sys/net follows the namespace of the calling thread.
		b.must(f, os.WriteFile("/proc/sys/net/ipv4/"+f, []byte(v), 0o644))
	}
	sysctl("ip_forward", "1")
	sysctl("conf/all/rp_filter", "0")
	sysctl("conf/default/rp_filter", "0")

	up, _ := b.veth("up0", b.wire)
	// Neighbour entries age in seconds, not in half a minute.
	sysctl("neigh/up0/base_reachable_time_ms", "1000")
	sysctl("neigh/up0/delay_first_probe_time", "1")
	b.uplink = up.Attrs().Index
	addr, _ := netlink.ParseAddr(hairpinNode + "/24")
	b.must("node address", netlink.AddrAdd(up, addr))
	b.must("default route", netlink.RouteAdd(&netlink.Route{LinkIndex: b.uplink, Gw: net.ParseIP(hairpinRouter)}))

	m := b.mgr
	b.must("uplink ifindex", m.objs.Params.Put(cfgUplinkIfindex, uint32(b.uplink)))
	b.must("node IP", m.SetNodeIP(net.ParseIP(hairpinNode)))
	b.must("masquerade address", m.SetMasqIP(net.ParseIP(hairpinNode)))
	b.must("masquerade sources", m.SyncMasqSources([]string{"10.244.0.0/16"}))
	b.must("own addresses", m.SyncHFSelf([]net.IP{net.ParseIP(hairpinNode)}))
	b.must("network", m.SetNetwork(hairpinNet, "10.10.0.0/24", hairpinNet))
	for slot, prog := range map[uint32]*ebpf.Program{
		0: m.objs.CozyplaneLbIngress, 2: m.objs.CozyplaneHfIngress, 3: m.objs.CozyplaneHfEgress,
		4: m.objs.CozyplaneVpcEgress, 5: m.objs.CozyplaneFromPod, 6: m.objs.CozyplaneNatReverse,
		10: m.objs.CozyplaneMasquerade,
	} {
		b.must("tail call", m.objs.LbProg.Put(slot, uint32(prog.FD())))
	}
	b.uplinkEgress = b.attach(b.uplink, m.objs.CozyplaneFromPod, ebpf.AttachTCXEgress)
	b.attach(b.uplink, m.objs.CozyplaneFromUplink, ebpf.AttachTCXIngress)
	return b
}

// pod adds a pod of network vni with one address; table is its route table.
func (b *hairpinBed) pod(ip string, vni, table uint32) hairpinPod {
	b.t.Helper()
	b.pods++
	ns := b.newNS()
	b.must("return to the node", netns.Set(b.node))
	host, inner := b.veth(fmt.Sprintf("pod%d", b.pods), ns)
	p := hairpinPod{ns: ns, ip: ip, idx: host.Attrs().Index}
	gw := net.ParseIP("169.254.1.1")
	addr, _ := netlink.ParseAddr(ip + "/32")
	b.in(ns, func() {
		b.must("pod address", netlink.AddrAdd(inner, addr))
		b.must("pod gateway", netlink.NeighSet(&netlink.Neigh{
			LinkIndex: inner.Attrs().Index, Family: netlink.FAMILY_V4, State: netlink.NUD_PERMANENT,
			IP: gw, HardwareAddr: host.Attrs().HardwareAddr,
		}))
		b.must("pod route", netlink.RouteAdd(&netlink.Route{
			LinkIndex: inner.Attrs().Index, Gw: gw, Flags: int(netlink.FLAG_ONLINK),
		}))
	})

	o := &b.mgr.objs
	a, err := addr128Str(ip)
	b.must("pod address", err)
	b.must("ports", o.Ports.Put(uint32(p.idx), vni))
	ep := overlayEndpoint{Ifindex: uint32(p.idx)}
	copy(ep.Mac[:], inner.Attrs().HardwareAddr)
	b.must("locals", o.Locals.Put(&overlayLocalKey{Net: vni, Ip: a}, &ep))
	if vni == 0 {
		b.must("pod host route", netlink.RouteAdd(&netlink.Route{LinkIndex: p.idx, Dst: addr.IPNet}))
		b.must("pod neighbour", addFabricNeigh(ip, host.Attrs().Name, inner.Attrs().HardwareAddr))
	} else {
		b.must("port_rt", o.PortRt.Put(&overlayLocalKey{Net: vni, Ip: a}, table))
	}
	b.attach(p.idx, o.CozyplaneFromPod, ebpf.AttachTCXIngress)
	b.attach(p.idx, o.CozyplaneToPod, ebpf.AttachTCXEgress)
	return p
}

// serve answers each connection in the pod with the client's address.
func (b *hairpinBed) serve(p hairpinPod) {
	b.t.Helper()
	b.in(p.ns, func() {
		l, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", p.ip, hairpinPort))
		b.must("listen", err)
		b.t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, c.RemoteAddr().(*net.TCPAddr).IP.String())
				_ = c.Close()
			}
		}()
	})
}

// dial connects from ns and returns the client address the server saw.
func (b *hairpinBed) dial(ns netns.NsHandle, to string) (string, error) {
	b.t.Helper()
	var got []byte
	var err error
	try := func() {
		// A raw connect stays on this thread, which net.Dialer does not promise.
		var fd int
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); err != nil {
			return
		}
		defer func() { _ = unix.Close(fd) }()
		tv := unix.Timeval{Sec: 2}
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		sa := &unix.SockaddrInet4{Port: hairpinPort}
		copy(sa.Addr[:], net.ParseIP(to).To4())
		if err = unix.Connect(fd, sa); err != nil {
			return
		}
		buf := make([]byte, 64)
		var n int
		n, err = unix.Read(fd, buf)
		if err == nil {
			got = buf[:n]
		}
	}
	// The runtime's preemption signals interrupt a call that has a timeout.
	for err = unix.EINTR; errors.Is(err, unix.EINTR); {
		b.in(ns, try)
	}
	return string(got), err
}

// selfNeigh reports whether the node resolves addr to its own uplink.
func (b *hairpinBed) selfNeigh(addr string) bool {
	b.t.Helper()
	up, err := netlink.LinkByIndex(b.uplink)
	b.must("uplink", err)
	ns, err := netlink.NeighList(b.uplink, netlink.FAMILY_V4)
	b.must("neighbours", err)
	for _, n := range ns {
		if n.IP.Equal(net.ParseIP(addr)) {
			return n.State&netlink.NUD_FAILED == 0 && bytes.Equal(n.HardwareAddr, up.Attrs().HardwareAddr)
		}
	}
	return false
}

func TestExternalAddressFromItsOwnNode(t *testing.T) {
	const (
		serverPub = "198.51.100.9"
		peerPub   = "198.51.100.10"
		natPub    = "198.51.100.11"
	)
	b := newHairpinBed(t)
	m := b.mgr
	server := b.pod("10.10.0.5", hairpinNet, 1)
	peer := b.pod("10.10.0.6", hairpinNet, 1)
	natted := b.pod("10.10.0.7", hairpinNet, 2)
	plain := b.pod("10.244.0.9", 0, 0)
	b.serve(server)

	b.must("routes", m.SyncRoutes([]Route{
		{Table: 1, CIDR: "0.0.0.0/0", Kind: RouteInternet},
		{Table: 2, CIDR: "0.0.0.0/0", Kind: RouteNAT, NATGateway: 3},
	}))
	b.must("NAT gateway", m.SyncNATGateways(map[uint32]NATGateway{
		3: {V4: natPub, Net: hairpinNet, BlockSize: 1024, Blocks: []uint16{2}},
	}))
	b.must("NAT blocks", m.SyncNATBlockOwners(map[NATBlock]net.IP{{NATGateway: 3, Block: 2}: net.ParseIP(hairpinNode)}))
	b.must("server floating IP", m.SetFloating(serverPub, server.ip, hairpinNet))
	b.must("peer floating IP", m.SetFloating(peerPub, peer.ip, hairpinNet))

	clients := []struct {
		name string
		ns   netns.NsHandle
		from string // the address the server sees
	}{
		{"node", b.node, hairpinNode},
		{"default-network pod", plain.ns, hairpinNode},
		{"pod with a floating IP", peer.ns, peerPub},
		{"pod behind a NAT gateway", natted.ns, natPub},
	}
	_, serverNet, _ := net.ParseCIDR(serverPub + "/32")
	for _, armed := range []bool{false, true} {
		b.must("host firewall", m.SetHFEgressEnabled(armed))
		if armed {
			b.must("host firewall rule", m.SyncHFEgressAllows([]HFAllow{{Proto: unix.IPPROTO_TCP, Port: hairpinPort, CIDR: serverNet, Allow: true}}))
		}
		for _, c := range clients {
			got, err := b.dial(c.ns, serverPub)
			if err != nil || got != c.from {
				t.Errorf("host firewall %v: %s: server saw %q, %v; want %q", armed, c.name, got, err, c.from)
			}
		}
	}

	// The uplink loses its neighbours when it goes down or gets another MAC.
	for name, change := range map[string]func(netlink.Link) error{
		"down and up": func(l netlink.Link) error { return errors.Join(netlink.LinkSetDown(l), netlink.LinkSetUp(l)) },
		"new MAC": func(l netlink.Link) error {
			return netlink.LinkSetHardwareAddr(l, net.HardwareAddr{2, 0, 0, 0, 0, 0x77})
		},
	} {
		up, err := netlink.LinkByIndex(b.uplink)
		b.must("uplink", err)
		b.must(name, change(up))
		b.must("default route", netlink.RouteReplace(&netlink.Route{LinkIndex: b.uplink, Gw: net.ParseIP(hairpinRouter)}))
		for _, c := range clients {
			if got, err := b.dial(c.ns, serverPub); err != nil || got != c.from {
				t.Errorf("uplink %s: %s: server saw %q, %v; want %q", name, c.name, got, err, c.from)
			}
		}
	}

	// The turn back does not go around the host firewall.
	b.must("host firewall rule", m.SyncHFEgressAllows(nil))
	if _, err := b.dial(b.node, serverPub); err == nil {
		t.Error("the node reached an address its egress policy does not admit")
	}
	b.must("host firewall", m.SetHFEgressEnabled(false))

	// With no live target the frame is dropped, not passed around until its TTL ends.
	sa, _ := addr128Str(server.ip)
	b.must("remove target", m.objs.Locals.Delete(&overlayLocalKey{Net: hairpinNet, Ip: sa}))
	rx := func() uint64 {
		l, err := netlink.LinkByIndex(b.uplink)
		b.must("uplink", err)
		return l.Attrs().Statistics.RxPackets
	}
	before := rx()
	b.in(peer.ns, func() {
		c, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		b.must("socket", err)
		defer func() { _ = unix.Close(c) }()
		to := &unix.SockaddrInet4{Port: hairpinPort}
		copy(to.Addr[:], net.ParseIP(serverPub).To4())
		b.must("send", unix.Sendto(c, []byte("x"), 0, to))
	})
	time.Sleep(200 * time.Millisecond)
	if n := rx() - before; n > 2 {
		t.Errorf("one datagram to an address without a target entered the uplink %d times", n)
	}
}

// The node must forget the answer once the program is gone: one that does not turn
// the frame back would otherwise cut the address off from the node.
func TestSelfNeighExpires(t *testing.T) {
	const pub = "198.51.100.9"
	b := newHairpinBed(t)
	server := b.pod("10.10.0.5", hairpinNet, 1)
	b.must("routes", b.mgr.SyncRoutes([]Route{{Table: 1, CIDR: "0.0.0.0/0", Kind: RouteInternet}}))
	b.must("floating IP", b.mgr.SetFloating(pub, server.ip, hairpinNet))
	b.serve(server)
	if _, err := b.dial(b.node, pub); err != nil || !b.selfNeigh(pub) {
		t.Fatalf("dial: %v, own neighbour %v", err, b.selfNeigh(pub))
	}

	b.must("detach the uplink's egress program", b.uplinkEgress.Close())
	deadline := time.Now().Add(30 * time.Second)
	for b.selfNeigh(pub) {
		if time.Now().After(deadline) {
			t.Fatal("the node still resolves the address to itself")
		}
		_, _ = b.dial(b.node, pub)
	}
}

func TestUplinkARPAnswer(t *testing.T) {
	const uplink = 1
	coll := lbVPCLoad(t)
	served, nat := net.IPv4(198, 51, 100, 9).To4(), net.IPv4(198, 51, 100, 11).To4()
	other, node, none := net.IPv4(198, 51, 100, 20).To4(), net.IPv4(198, 51, 100, 1).To4(), net.IPv4zero.To4()
	mac := []byte{2, 0, 0, 0, 0, 1}
	f, _ := addr128(served)
	n, _ := addr128(nat)
	for name, row := range map[string][2]any{
		"params":    {cfgUplinkIfindex, uint32(uplink)},
		"floating":  {&f, &overlayBridgeEp{Net: hairpinNet}},
		"nat_addrs": {&n, &overlayNatAddrVal{Natgw: 3, Net: hairpinNet, BlockSize: 1024}},
	} {
		if err := coll.Maps[name].Put(row[0], row[1]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		bridged  bool
		op       byte
		sip, tip net.IP
		answer   bool
	}{
		"the node asks for a floating IP":     {false, 1, node, served, true},
		"the node asks for a NAT address":     {false, 1, node, nat, true},
		"the node asks for somebody else":     {false, 1, node, other, false},
		"the node asks for the pod gateway":   {false, 1, node, net.IPv4(169, 254, 1, 1).To4(), false},
		"an announcer's gratuitous request":   {false, 1, served, served, false},
		"another host asks, through a bridge": {true, 1, other, served, false},
		"an announcer's reply":                {false, 2, served, other, false},
		"a probe for a duplicate address":     {false, 1, none, served, false},
	} {
		frame := append(bytes.Repeat([]byte{0xff}, 6), mac...)
		frame = append(frame, 8, 6, 0, 1, 8, 0, 6, 4, 0, c.op)
		frame = append(append(frame, mac...), c.sip...)
		frame = append(append(frame, make([]byte, 6)...), c.tip...)
		out := make([]byte, 128)
		in := lbVPCSkb{Ifindex: uplink}
		if c.bridged {
			in.IngressIfindex = uplink
		}
		opts := ebpf.RunOptions{Data: frame, DataOut: out, Context: in}
		ret, err := coll.Programs["cozyplane_from_pod"].Run(&opts)
		if err != nil {
			t.Fatalf("%s: test run: %v", name, err)
		}
		if got := ret == lbVPCActRedirect; got != c.answer {
			t.Errorf("%s: answered %v, want %v", name, got, c.answer)
		}
		want := frame
		if c.answer {
			want = append(append([]byte{}, mac...), GatewayMAC...)
			want = append(want, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2)
			want = append(append(want, mac...), c.tip...)
			want = append(append(want, mac...), c.sip...)
		}
		if !bytes.Equal(opts.DataOut, want) {
			t.Errorf("%s: frame %x, want %x", name, opts.DataOut, want)
		}
	}
}
