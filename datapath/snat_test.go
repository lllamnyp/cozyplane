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
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// These tests put a remote host on the wire of the hairpin bed and look at what
// reaches it, and at who holds the masquerade ports.

const (
	masqPod     = "10.244.0.5"
	masqPod6    = "fd00:10:244::5"
	masqNode6   = "2001:db8:1::1"
	masqRemote6 = "2001:db8:1::fe"
	masqPort    = 5353
)

type masqBed struct {
	*hairpinBed
	pod    hairpinPod
	remote netns.NsHandle
	sweep  *SNATSweeper
	late   time.Duration   // how far ahead the sweeper's clock runs
	live   map[string]bool // pod ports the pretended kernel tracks, by "proto port"
}

func newMasqBed(t *testing.T) *masqBed {
	t.Helper()
	b := &masqBed{hairpinBed: newHairpinBed(t), live: map[string]bool{}}
	m := b.mgr
	b.must("node IPv6", m.SetNodeIP6(net.ParseIP(masqNode6)))
	b.must("masquerade sources", m.SyncMasqSources([]string{"10.244.0.0/16", "fd00:10:244::/64"}))
	b.pod = b.hairpinBed.pod(masqPod, 0, 0)
	b.remote = b.wire
	addr := func(l netlink.Link, s string) {
		a, err := netlink.ParseAddr(s)
		b.must("address", err)
		a.Flags = unix.IFA_F_NODAD
		if strings.Contains(s, ".") {
			a.Flags = 0
		}
		b.must("address "+s, netlink.AddrAdd(l, a))
	}
	up, err := netlink.LinkByIndex(b.uplink)
	b.must("uplink", err)
	addr(up, masqNode6+"/64")
	b.in(b.remote, func() {
		l, err := netlink.LinkByName("up0p")
		b.must("wire", err)
		addr(l, hairpinRouter+"/24")
		addr(l, masqRemote6+"/64")
	})
	s, noConntrack, err := NewSNATSweeper(m)
	b.must("sweeper", err)
	if noConntrack != nil {
		t.Logf("no conntrack here: %v", noConntrack)
	}
	real := s.now
	s.now = func() (uint64, error) {
		n, err := real()
		return n + uint64(b.late), err
	}
	s.tracked = func(proto uint8, _, _ net.IP, podPort, _ uint16) (bool, error) {
		return b.live[fmt.Sprint(proto, " ", htons(podPort))], nil
	}
	b.sweep = s
	return b
}

func (b *masqBed) mustSweep(expired, flows, legacy int) SNATSweep {
	b.t.Helper()
	res := b.sweepOnly()
	if n := res.Masquerade + res.Bridge; res.Expired != expired || n != flows || res.Legacy != legacy {
		b.t.Fatalf("sweep: expired %d, flows %d, legacy %d; want %d, %d, %d",
			res.Expired, n, res.Legacy, expired, flows, legacy)
	}
	return res
}

func (b *masqBed) socket(ns netns.NsHandle, typ int, ip string, port int) int {
	b.t.Helper()
	fd := -1
	b.in(ns, func() {
		var err error
		if v4 := net.ParseIP(ip).To4(); v4 != nil {
			fd, err = unix.Socket(unix.AF_INET, typ, 0)
			b.must("socket", err)
			sa := &unix.SockaddrInet4{Port: port}
			copy(sa.Addr[:], v4)
			b.must("bind", unix.Bind(fd, sa))
		} else {
			fd, err = unix.Socket(unix.AF_INET6, typ, 0)
			b.must("socket", err)
			sa := &unix.SockaddrInet6{Port: port}
			copy(sa.Addr[:], net.ParseIP(ip))
			b.must("bind", unix.Bind(fd, sa))
		}
		b.must("timeout", unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 700000}))
	})
	b.t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func sockaddr(ip string, port int) unix.Sockaddr {
	if v4 := net.ParseIP(ip).To4(); v4 != nil {
		sa := &unix.SockaddrInet4{Port: port}
		copy(sa.Addr[:], v4)
		return sa
	}
	sa := &unix.SockaddrInet6{Port: port}
	copy(sa.Addr[:], net.ParseIP(ip))
	return sa
}

// recv returns who sent the next datagram, or "" when none came.
func (b *masqBed) recv(fd int) (string, int) {
	b.t.Helper()
	buf := make([]byte, 64)
	for {
		_, from, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			return "", 0
		}
		b.must("receive", err)
		switch sa := from.(type) {
		case *unix.SockaddrInet4:
			return net.IP(sa.Addr[:]).String(), sa.Port
		case *unix.SockaddrInet6:
			return net.IP(sa.Addr[:]).String(), sa.Port
		}
		b.t.Fatalf("receive: address %T", from)
	}
}

func (b *masqBed) send(fd int, to unix.Sockaddr) {
	b.t.Helper()
	b.must("send", unix.Sendto(fd, []byte("x"), 0, to))
}

// ask sends a datagram from the pod and returns the port the remote saw, or 0.
// Whatever arrives must come from the node.
func (b *masqBed) ask(pod, remote int, to, node string) int {
	b.t.Helper()
	b.send(pod, sockaddr(to, masqPort))
	ip, port := b.recv(remote)
	if ip == "" {
		return 0
	}
	if ip != node {
		b.t.Fatalf("the remote saw %s, want the node's %s", ip, node)
	}
	if port < 16384 || port >= 16384+MasqPorts {
		b.t.Fatalf("the remote saw port %d, outside the masquerade range", port)
	}
	return port
}

func (b *masqBed) answer(pod, remote int, node string, port int, from string) {
	b.t.Helper()
	b.send(remote, sockaddr(node, port))
	if ip, p := b.recv(pod); ip != from || p != masqPort {
		b.t.Fatalf("the pod got an answer from %q port %d, want %s port %d", ip, p, from, masqPort)
	}
}

func (b *masqBed) drops(reason string) uint64 {
	b.t.Helper()
	d, err := b.mgr.SNATDrops()
	b.must("counters", err)
	return d[reason]
}

func masqRevKey(proto uint8, remote string, port, gw uint16) overlayCtRevKey {
	a, _ := addr128(net.ParseIP(remote))
	return overlayCtRevKey{Proto: proto, GwPort: htons(gw), VpcIp: a, PodPort: htons(port)}
}

// occupy gives every port towards the remote except the listed ones to another
// pod: in snat_rev, or in ct_rev and ct_fwd as an older agent left them.
func (b *masqBed) occupy(proto uint8, legacy bool, but ...uint16) {
	b.t.Helper()
	skip := map[uint16]bool{}
	for _, p := range but {
		skip[p] = true
	}
	other, _ := addr128(net.ParseIP("10.244.0.99"))
	now, err := monotonicNow()
	b.must("clock", err)
	o := &b.mgr.objs
	for i := 0; i < MasqPorts; i++ {
		p := uint16(16384 + i)
		if skip[p] {
			continue
		}
		k := masqRevKey(proto, hairpinRouter, masqPort, p)
		fk := overlayCtFwdKey{Proto: proto, ClientIp: other, FabricIp: k.VpcIp, ClientPort: htons(p), PodPort: k.PodPort}
		to := overlayCtRevVal{FabricIp: other, ClientIp: other, ClientPort: htons(p)}
		rev, fwd := o.SnatRev, o.SnatFwd
		var v any = &overlaySnatRevVal{To: to, LastSeen: now, Flags: snatFlagReply}
		if legacy {
			rev, fwd = o.CtRev, o.CtFwd
			v = &to
		}
		b.must("fill the reverse map", rev.Put(&k, v))
		b.must("fill the forward map", fwd.Put(&fk, k.GwPort))
	}
}

func count(t *testing.T, m *ebpf.Map) int {
	t.Helper()
	k, v := make([]byte, m.KeySize()), make([]byte, m.ValueSize())
	n := 0
	it := m.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("count %s: %v", m, err)
	}
	return n
}

func TestMasqueradeUDPPortLifetime(t *testing.T) {
	for _, f := range []struct{ name, pod, node, remote string }{
		{"IPv4", masqPod, hairpinNode, hairpinRouter},
		{"IPv6", masqPod6, masqNode6, masqRemote6},
	} {
		t.Run(f.name, func(t *testing.T) {
			b := newMasqBed(t)
			if f.pod == masqPod6 {
				b.pod6()
			}
			pod := b.socket(b.pod.ns, unix.SOCK_DGRAM, f.pod, 40000)
			remote := b.socket(b.remote, unix.SOCK_DGRAM, f.remote, masqPort)

			port := 0
			for i := 0; i < 10 && port == 0; i++ { // IPv6 neighbours take a while to settle
				port = b.ask(pod, remote, f.remote, f.node)
			}
			if port == 0 {
				t.Fatal("nothing reached the remote")
			}
			for ip := "-"; ip != ""; { // the repeats
				ip, _ = b.recv(remote)
			}
			b.answer(pod, remote, f.node, port, f.remote)
			b.late = 25 * time.Second
			b.mustSweep(0, 1, 0)
			b.late = 35 * time.Second
			b.live["17 40000"] = true
			b.mustSweep(0, 1, 0) // the kernel still tracks it
			delete(b.live, "17 40000")
			b.mustSweep(1, 0, 0)
			for _, m := range []*ebpf.Map{b.mgr.objs.SnatFwd, b.mgr.objs.SnatUse} {
				if n := count(t, m); n != 0 {
					t.Fatalf("%d entries left in %s", n, m)
				}
			}

			// A conversation, as opposed to one question, lives longer.
			b.late = 0
			port = b.ask(pod, remote, f.remote, f.node)
			b.answer(pod, remote, f.node, port, f.remote)
			if again := b.ask(pod, remote, f.remote, f.node); again != port {
				t.Fatalf("the flow moved from port %d to %d", port, again)
			}
			b.late = 100 * time.Second
			b.mustSweep(0, 1, 0)
			b.late = 125 * time.Second
			b.mustSweep(1, 0, 0)
		})
	}
}

// pod6 gives the pod an IPv6 address and routes for it.
func (b *masqBed) pod6() {
	b.t.Helper()
	b.must("IPv6 forwarding", os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644))
	host, err := netlink.LinkByIndex(b.pod.idx)
	b.must("pod link", err)
	addr, _ := netlink.ParseAddr(masqPod6 + "/128")
	addr.Flags = unix.IFA_F_NODAD
	gw := net.ParseIP("fe80::1")
	var mac net.HardwareAddr
	b.in(b.pod.ns, func() {
		l, err := netlink.LinkByName("pod1p")
		b.must("pod link", err)
		mac = l.Attrs().HardwareAddr
		b.must("pod address", netlink.AddrAdd(l, addr))
		b.must("pod gateway", netlink.NeighSet(&netlink.Neigh{
			LinkIndex: l.Attrs().Index, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
			IP: gw, HardwareAddr: host.Attrs().HardwareAddr,
		}))
		b.must("pod route", netlink.RouteAdd(&netlink.Route{
			LinkIndex: l.Attrs().Index, Gw: gw, Flags: int(netlink.FLAG_ONLINK),
			Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}))
	})
	a, err := addr128Str(masqPod6)
	b.must("pod address", err)
	ep := overlayEndpoint{Ifindex: uint32(b.pod.idx)}
	copy(ep.Mac[:], mac)
	b.must("locals", b.mgr.objs.Locals.Put(&overlayLocalKey{Ip: a}, &ep))
	b.must("pod host route", netlink.RouteAdd(&netlink.Route{LinkIndex: b.pod.idx, Dst: addr.IPNet}))
	b.must("pod neighbour", addFabricNeigh(masqPod6, host.Attrs().Name, mac))
}

func TestMasqueradeOutOfPorts(t *testing.T) {
	b := newMasqBed(t)
	pod := b.socket(b.pod.ns, unix.SOCK_DGRAM, masqPod, 40000)
	remote := b.socket(b.remote, unix.SOCK_DGRAM, hairpinRouter, masqPort)
	b.occupy(unix.IPPROTO_UDP, false)

	if port := b.ask(pod, remote, hairpinRouter, hairpinNode); port != 0 {
		t.Fatalf("got port %d with none free", port)
	}
	if n := b.drops("exhausted"); n != 1 {
		t.Fatalf("exhausted counter is %d, want 1", n)
	}
	res := b.mustSweep(0, MasqPorts, 0)
	if want := "udp " + hairpinRouter + ":5353"; res.Busiest != want || res.Taken != MasqPorts || res.Limit != MasqPorts {
		t.Fatalf("busiest destination is %s with %d ports, want %s with %d", res.Busiest, res.Taken, want, MasqPorts)
	}

	b.late = 35 * time.Second
	b.mustSweep(MasqPorts, 0, 0)
	port := b.ask(pod, remote, hairpinRouter, hairpinNode)
	if port == 0 {
		t.Fatal("nothing reached the remote after the ports were freed")
	}
	b.answer(pod, remote, hairpinNode, port, hairpinRouter)
}

// tcpFlow opens a connection from the pod to the remote and returns both ends
// and the port the remote saw.
func (b *masqBed) tcpFlow() (pod, remote, port int) {
	b.t.Helper()
	l := b.socket(b.remote, unix.SOCK_STREAM, hairpinRouter, masqPort)
	b.must("listen", unix.Listen(l, 1))
	pod = b.socket(b.pod.ns, unix.SOCK_STREAM, masqPod, 40000)
	b.must("timeout", unix.SetsockoptTimeval(pod, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 3}))
	b.must("connect", unix.Connect(pod, sockaddr(hairpinRouter, masqPort)))
	remote, from, err := unix.Accept(l)
	b.must("accept", err)
	b.t.Cleanup(func() { _ = unix.Close(remote) })
	b.must("timeout", unix.SetsockoptTimeval(remote, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}))
	return pod, remote, from.(*unix.SockaddrInet4).Port
}

func (b *masqBed) say(from, to int) {
	b.t.Helper()
	_, err := unix.Write(from, []byte("x"))
	b.must("write", err)
	buf := make([]byte, 8)
	n, err := unix.Read(to, buf)
	b.must("read", err)
	if n != 1 {
		b.t.Fatalf("read %d bytes, want 1", n)
	}
}

func TestMasqueradeTCPPortLifetime(t *testing.T) {
	b := newMasqBed(t)
	pod, remote, _ := b.tcpFlow()
	b.say(pod, remote)

	// Quiet for two days, and the kernel still has it.
	b.late = 48 * time.Hour
	b.live["6 40000"] = true
	b.mustSweep(0, 1, 0)
	b.say(remote, pod)
	b.say(pod, remote)
	// Quiet for two days where the kernel knows no flow at all: nothing says the
	// connection is over.
	delete(b.live, "6 40000")
	b.sweep.conntrack = false
	b.mustSweep(0, 1, 0)
	b.say(remote, pod)
	b.say(pod, remote)
	// The kernel knows others and has forgotten this one.
	b.sweep.conntrack = true
	b.late = 2 * time.Hour
	b.mustSweep(0, 1, 0)
	b.late = 0
	b.must("close", unix.Shutdown(pod, unix.SHUT_RDWR))
	b.must("close", unix.Shutdown(remote, unix.SHUT_RDWR))
	time.Sleep(100 * time.Millisecond)
	b.late = 100 * time.Second
	b.mustSweep(0, 1, 0)
	b.late = 125 * time.Second
	b.mustSweep(1, 0, 0)
}

// asOlderAgent moves the pod's flow to where an older agent kept it.
func (b *masqBed) asOlderAgent(proto uint8, port int) {
	b.t.Helper()
	o := &b.mgr.objs
	k := masqRevKey(proto, hairpinRouter, masqPort, uint16(port))
	pod, _ := addr128(net.ParseIP(masqPod))
	fk := overlayCtFwdKey{Proto: proto, ClientIp: pod, FabricIp: k.VpcIp, ClientPort: htons(40000), PodPort: k.PodPort}
	b.must("snat_rev", o.SnatRev.Delete(&k))
	b.must("snat_fwd", o.SnatFwd.Delete(&fk))
	b.must("ct_rev", o.CtRev.Put(&k, &overlayCtRevVal{FabricIp: pod, ClientIp: pod, ClientPort: htons(40000)}))
	b.must("ct_fwd", o.CtFwd.Put(&fk, k.GwPort))
}

func TestMasqueradeUpgradeWithFullTable(t *testing.T) {
	b := newMasqBed(t)
	pod, remote, port := b.tcpFlow()
	b.asOlderAgent(unix.IPPROTO_TCP, port)
	b.occupy(unix.IPPROTO_TCP, true, uint16(port))

	b.say(remote, pod) // the reply path before the pod has sent anything; its ACK moves the flow
	time.Sleep(50 * time.Millisecond)
	if n := count(t, b.mgr.objs.SnatRev); n != 1 {
		t.Fatalf("%d flows moved to snat_rev, want 1", n)
	}
	b.live["6 40000"] = true
	b.mustSweep(0, 1, MasqPorts-1)
	b.late = 100 * time.Second
	b.mustSweep(0, 1, MasqPorts-1) // a quiet pod gets its time to speak up
	b.late = 125 * time.Second
	b.mustSweep(MasqPorts-1, 1, 0)
	b.say(pod, remote)
	b.say(remote, pod)
	if n := count(t, b.mgr.objs.CtFwd); n != 0 {
		t.Fatalf("%d entries left in ct_fwd", n)
	}
}

func TestMasqueradeUpgradeKeepsQuietFlow(t *testing.T) {
	b := newMasqBed(t)
	pod, remote, port := b.tcpFlow()
	b.asOlderAgent(unix.IPPROTO_TCP, port)
	b.occupy(unix.IPPROTO_TCP, true, uint16(port))
	b.live["6 40000"] = true
	b.sweep.conntrack = true
	b.mustSweep(0, 0, MasqPorts)
	b.late = 48 * time.Hour
	b.mustSweep(MasqPorts-1, 0, 1)
	b.say(remote, pod)
	b.say(pod, remote)
	b.mustSweep(0, 1, 0)
}

func TestMasqueradeUpgradeWithoutConntrack(t *testing.T) {
	b := newMasqBed(t)
	b.sweep.tracked = nil
	b.occupy(unix.IPPROTO_TCP, true)
	b.late = 14 * time.Minute
	b.mustSweep(0, 0, MasqPorts)
	b.late = 16 * time.Minute // some have to go, or nobody gets a port
	const kept = MasqPorts / 100 * snatFreeQuiet
	if res := b.mustSweep(0, 0, kept); res.Evicted != MasqPorts-kept {
		t.Fatalf("%d flows evicted, want %d", res.Evicted, MasqPorts-kept)
	}
	b.mustSweep(0, 0, kept)
	b.late = 2 * time.Hour
	b.mustSweep(0, 0, kept)
	b.late = snatTCPForgotten + time.Minute
	b.mustSweep(kept, 0, 0)
}

func TestMasqueradeMakesRoom(t *testing.T) {
	b := newMasqBed(t)
	const (
		closed, live, old, older, half = 500, 600, 700, 800, 300
		hours                          = 4 * time.Hour
	)
	other, _ := addr128(net.ParseIP("10.244.0.99"))
	now, err := monotonicNow()
	b.must("clock", err)
	b.late = hours
	key := func(i int) overlayCtRevKey {
		return masqRevKey(unix.IPPROTO_TCP, hairpinRouter, masqPort, uint16(16384+i))
	}
	for i := 0; i < MasqPorts; i++ {
		v := overlaySnatRevVal{Flags: snatFlagReply, To: overlayCtRevVal{FabricIp: other, ClientIp: other, ClientPort: htons(uint16(i + 1))}}
		age := time.Minute
		switch {
		case i < closed:
			v.Flags |= snatFlagFin | snatFlagFinReply
			age = 20 * time.Second
		case i < closed+live:
			age = hours // quiet, and tracked by the kernel
			b.live[fmt.Sprint("6 ", i+1)] = true
		case i < closed+live+old:
			age = hours - time.Hour
		case i < closed+live+old+older:
			age = hours - time.Minute
		case i < closed+live+old+older+half:
			v.Flags |= snatFlagFin // the other side may still have much to say
		}
		v.LastSeen = now + uint64(hours-age)
		k := key(i)
		b.must("snat_rev", b.mgr.objs.SnatRev.Put(&k, &v))
	}
	const kept = MasqPorts / 100 * snatFreeQuiet // 1376 have to go: the closed, the older, and some of the old
	if res := b.mustSweep(0, kept, 0); res.Evicted != MasqPorts-kept {
		t.Fatalf("%d flows evicted, want %d", res.Evicted, MasqPorts-kept)
	}
	left := func(from, n int) (c int) {
		for i := from; i < from+n; i++ {
			k := key(i)
			if b.mgr.objs.SnatRev.Lookup(&k, &overlaySnatRevVal{}) == nil {
				c++
			}
		}
		return c
	}
	const spare = closed + older + old - (MasqPorts - kept)
	for _, c := range []struct {
		name          string
		from, n, want int
	}{
		{"closed", 0, closed, 0}, {"tracked", closed, live, live}, {"old", closed + live, old, spare},
		{"older", closed + live + old, older, 0}, {"in use", closed + live + old + older, MasqPorts - closed - live - old - older, MasqPorts - closed - live - old - older},
	} {
		if got := left(c.from, c.n); got != c.want {
			t.Errorf("%s: %d flows left, want %d", c.name, got, c.want)
		}
	}
}

const (
	bridgeVPC    = "10.10.0.5"
	bridgeFabric = "10.244.0.77"
	bridgeGW     = "169.254.1.1"
)

// bridgePod adds a VPC pod that the node reaches at a fabric address.
func (b *masqBed) bridgePod() hairpinPod {
	b.t.Helper()
	p := b.hairpinBed.pod(bridgeVPC, hairpinNet, 0)
	host, err := netlink.LinkByIndex(p.idx)
	b.must("pod link", err)
	var mac net.HardwareAddr
	b.in(p.ns, func() {
		l, err := netlink.LinkByName(host.Attrs().Name + "p")
		b.must("pod link", err)
		mac = l.Attrs().HardwareAddr
	})
	f, _ := addr128Str(bridgeFabric)
	v, _ := addr128Str(bridgeVPC)
	b.must("bridges", b.mgr.objs.Bridges.Put(&f, &overlayBridgeEp{Net: hairpinNet, VpcIp: v}))
	dst, _ := netlink.ParseIPNet(bridgeFabric + "/32")
	b.must("fabric route", netlink.RouteAdd(&netlink.Route{LinkIndex: p.idx, Dst: dst, Src: net.ParseIP(hairpinNode)}))
	b.must("fabric neighbour", addFabricNeigh(bridgeFabric, host.Attrs().Name, mac))
	return p
}

func TestBridgeUDPPortLifetime(t *testing.T) {
	b := newMasqBed(t)
	p := b.bridgePod()
	pod := b.socket(p.ns, unix.SOCK_DGRAM, bridgeVPC, masqPort)
	node := b.socket(b.node, unix.SOCK_DGRAM, hairpinNode, 40000)
	b.send(node, sockaddr(bridgeFabric, masqPort))
	ip, port := b.recv(pod)
	if ip != bridgeGW {
		t.Fatalf("the pod saw %q, want the gateway %s", ip, bridgeGW)
	}
	b.send(pod, sockaddr(bridgeGW, port))
	if ip, p := b.recv(node); ip != bridgeFabric || p != masqPort {
		t.Fatalf("the node got an answer from %q port %d, want %s port %d", ip, p, bridgeFabric, masqPort)
	}
	b.late = 25 * time.Second
	b.mustSweep(0, 1, 0)
	b.late = 35 * time.Second
	b.mustSweep(1, 0, 0)
}

// bridgeFlow opens a connection from the node to the VPC pod.
func (b *masqBed) bridgeFlow() (pod, node, port int) {
	b.t.Helper()
	p := b.bridgePod()
	l := b.socket(p.ns, unix.SOCK_STREAM, bridgeVPC, masqPort)
	b.must("listen", unix.Listen(l, 1))
	node = b.socket(b.node, unix.SOCK_STREAM, hairpinNode, 40000)
	b.must("timeout", unix.SetsockoptTimeval(node, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 3}))
	b.must("connect", unix.Connect(node, sockaddr(bridgeFabric, masqPort)))
	pod, from, err := unix.Accept(l)
	b.must("accept", err)
	b.t.Cleanup(func() { _ = unix.Close(pod) })
	b.must("timeout", unix.SetsockoptTimeval(pod, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}))
	return pod, node, from.(*unix.SockaddrInet4).Port
}

// The connection is as quiet as the default keepalive lets it be, and the kernel
// says nothing about it, as it may not for a pod's.
func TestBridgeUpgradeKeepsQuietConnection(t *testing.T) {
	b := newMasqBed(t)
	pod, node, port := b.bridgeFlow()
	o := &b.mgr.objs
	self, _ := addr128Str(hairpinNode)
	fab, _ := addr128Str(bridgeFabric)
	dst, _ := addr128Str(bridgeVPC)
	k := overlayCtRevKey{Proto: unix.IPPROTO_TCP, GwPort: htons(uint16(port)), Net: hairpinNet, VpcIp: dst, PodPort: htons(masqPort)}
	v := overlayCtRevVal{FabricIp: fab, ClientIp: self, ClientPort: htons(40000)}
	fk := fwdKeyOf(&k, &v)
	b.must("bridge_rev", o.BridgeRev.Delete(&k))
	b.must("bridge_fwd", o.BridgeFwd.Delete(&fk))
	b.must("ct_rev", o.CtRev.Put(&k, &v))
	b.must("ct_fwd", o.CtFwd.Put(&fk, k.GwPort))
	b.late = 2 * time.Hour
	b.mustSweep(0, 0, 1)
	b.say(node, pod)
	b.say(pod, node)
	b.late = 48 * time.Hour
	b.mustSweep(0, 1, 0)
	b.say(pod, node)
	b.say(node, pod)
}

func TestBridgePortsAcrossUpgrade(t *testing.T) {
	b := newMasqBed(t)
	pod, node, port := b.bridgeFlow()

	// Quiet for two days, unknown to the kernel as a pod's connection may be.
	b.late = 48 * time.Hour
	b.mustSweep(0, 1, 0)
	b.say(pod, node)
	b.say(node, pod)
	b.late = 0

	// The same connection as an older agent recorded it, and every other port
	// taken: half by the node's own connections, half by another pod's.
	o := &b.mgr.objs
	self, _ := addr128Str(hairpinNode)
	other, _ := addr128Str("10.244.0.99")
	fab, _ := addr128Str(bridgeFabric)
	dst, _ := addr128Str(bridgeVPC)
	left := map[overlayAddr128]int{}
	fill := func(gw uint16, client overlayAddr128, clientPort uint16) {
		k := overlayCtRevKey{Proto: unix.IPPROTO_TCP, GwPort: htons(gw), Net: hairpinNet, VpcIp: dst, PodPort: htons(masqPort)}
		v := overlayCtRevVal{FabricIp: fab, ClientIp: client, ClientPort: htons(clientPort)}
		fk := fwdKeyOf(&k, &v)
		b.must("ct_rev", o.CtRev.Put(&k, &v))
		b.must("ct_fwd", o.CtFwd.Put(&fk, k.GwPort))
		left[client]++
	}
	rk := overlayCtRevKey{Proto: unix.IPPROTO_TCP, GwPort: htons(uint16(port)), Net: hairpinNet, VpcIp: dst, PodPort: htons(masqPort)}
	fk := overlayCtFwdKey{Proto: unix.IPPROTO_TCP, Net: hairpinNet, ClientIp: self, FabricIp: fab, ClientPort: htons(40000), PodPort: htons(masqPort)}
	b.must("bridge_rev", o.BridgeRev.Delete(&rk))
	b.must("bridge_fwd", o.BridgeFwd.Delete(&fk))
	fill(uint16(port), self, 40000)
	left[self] = 0
	for i := 0; i < BridgePorts; i++ {
		clientPort := i + 1
		if clientPort == 40000 {
			clientPort = 65001
		}
		switch gw := 1024 + i; {
		case gw == port:
		case i%2 == 0:
			fill(uint16(gw), self, uint16(clientPort))
		default:
			fill(uint16(gw), other, uint16(clientPort))
		}
	}
	b.say(pod, node) // the reply path first; the node's ACK moves the flow
	b.say(node, pod)
	var got uint16
	b.must("the flow is in bridge_fwd", o.BridgeFwd.Lookup(&fk, &got))
	if htons(got) != uint16(port) {
		t.Fatalf("the flow moved from port %d to %d", port, htons(got))
	}
	drain := func(n, keep int) {
		t.Helper()
		expired := 0
		for i := 0; i <= n/snatSweepBatch; i++ {
			expired += b.sweepOnly().Expired
		}
		if expired != n {
			t.Fatalf("%d flows expired, want %d", expired, n)
		}
		b.mustSweep(0, 1, keep)
	}

	b.live["6 40000"] = true
	b.sweep.conntrack = true
	b.late = 100 * time.Second
	res := b.sweepOnly()
	if res.Expired != 0 || res.Taken != res.Limit {
		t.Fatalf("%d flows expired, %d of %d ports taken; want none, all", res.Expired, res.Taken, res.Limit)
	}
	// The kernel would know the node's own connections. About the pod's it may
	// know nothing, and they may only be quiet.
	b.late = 125 * time.Second
	drain(left[self], left[other])
	b.late = 2 * time.Hour
	b.mustSweep(0, 1, left[other])
	b.late = snatTCPForgotten + time.Minute
	drain(left[other], 0)
	b.say(pod, node)
	b.say(node, pod)
}

// put writes many entries at once.
func put[K, V any](b *masqBed, m *ebpf.Map, keys []K, values []V) {
	b.t.Helper()
	for len(keys) > 0 {
		n := min(len(keys), 8192)
		_, err := m.BatchUpdate(keys[:n], values[:n], nil)
		b.must("fill "+m.String(), err)
		keys, values = keys[n:], values[n:]
	}
}

func (b *masqBed) use(ip string, bridge bool) overlaySnatUseKey {
	k := overlaySnatUseKey{}
	if ip != "" {
		k.Ip, _ = addr128(net.ParseIP(ip))
	}
	if bridge {
		k.Bridge = 1
	}
	return k
}

func TestBridgeKeepsRoomForTheNode(t *testing.T) {
	b := newMasqBed(t)
	p := b.bridgePod()
	vpc := b.socket(p.ns, unix.SOCK_DGRAM, bridgeVPC, masqPort)
	node := b.socket(b.node, unix.SOCK_DGRAM, hairpinNode, 40000)
	pod := b.socket(b.pod.ns, unix.SOCK_DGRAM, masqPod, 40000)
	ask := func(fd int) int {
		t.Helper()
		b.send(fd, sockaddr(bridgeFabric, masqPort))
		_, port := b.recv(vpc)
		return port
	}
	const firstOfNode = 1024 + BridgePorts - BridgeNodePorts
	if port := ask(pod); port == 0 || port >= firstOfNode {
		t.Fatalf("a pod got port %d, want one below %d", port, firstOfNode)
	}
	if port := ask(node); port < firstOfNode {
		t.Fatalf("the node got port %d, want one from %d", port, firstOfNode)
	}
	b.late = time.Minute
	b.mustSweep(2, 0, 0)
	b.late = 0

	// Pods have taken all they can: first the ports, then the table.
	other, _ := addr128Str("10.244.0.99")
	fab, _ := addr128Str(bridgeFabric)
	dst, _ := addr128Str(bridgeVPC)
	now, err := monotonicNow()
	b.must("clock", err)
	keys := make([]overlayCtRevKey, BridgePorts-BridgeNodePorts)
	values := make([]overlaySnatRevVal, len(keys))
	for i := range keys {
		keys[i] = overlayCtRevKey{Proto: unix.IPPROTO_UDP, GwPort: htons(uint16(1024 + i)), Net: hairpinNet, VpcIp: dst, PodPort: htons(masqPort)}
		values[i] = overlaySnatRevVal{LastSeen: now, Flags: snatFlagReply, To: overlayCtRevVal{FabricIp: fab, ClientIp: other, ClientPort: htons(uint16(i))}}
	}
	put(b, b.mgr.objs.BridgeRev, keys, values)
	if port := ask(pod); port != 0 {
		t.Fatalf("a pod got port %d with none left for pods", port)
	}
	if n := b.drops("exhausted"); n != 1 {
		t.Fatalf("exhausted counter is %d, want 1", n)
	}
	if port := ask(node); port < firstOfNode {
		t.Fatalf("the node got port %d, want one from %d", port, firstOfNode)
	}
	b.late = time.Minute
	b.sweepOnly()
	b.late = 0
	total := b.use("", true)
	b.must("snat_use", b.mgr.objs.SnatUse.Put(&total, b.mgr.objs.BridgeRev.MaxEntries()/8*7))
	if port := ask(pod); port != 0 {
		t.Fatalf("a pod got port %d with the table full of pods' flows", port)
	}
	if n := b.drops("table_full"); n != 1 {
		t.Fatalf("table_full counter is %d, want 1", n)
	}
	if port := ask(node); port < firstOfNode {
		t.Fatalf("the node got port %d, want one from %d", port, firstOfNode)
	}
}

func TestMasqueradeSourceLimit(t *testing.T) {
	b := newMasqBed(t)
	b.pod6()
	pod := b.socket(b.pod.ns, unix.SOCK_DGRAM, masqPod, 40000)
	remote := b.socket(b.remote, unix.SOCK_DGRAM, hairpinRouter, masqPort)
	k := b.use(masqPod, false)
	over := k
	over.Over = 1
	set := func(made, ended uint32) {
		b.must("snat_use", b.mgr.objs.SnatUse.Put(&k, made))
		b.must("snat_use", b.mgr.objs.SnatUse.Put(&over, ended))
	}
	set(SNATSourceFlows+5, 5)
	if port := b.ask(pod, remote, hairpinRouter, hairpinNode); port != 0 {
		t.Fatalf("got port %d over the limit", port)
	}
	if n := b.drops("source_limit"); n != 1 {
		t.Fatalf("source_limit counter is %d, want 1", n)
	}
	set(SNATSourceFlows+5, 6)
	port := b.ask(pod, remote, hairpinRouter, hairpinNode)
	if port == 0 {
		t.Fatal("no port below the limit")
	}
	b.answer(pod, remote, hairpinNode, port, hairpinRouter)
	res := b.mustSweep(0, 1, 0)
	if res.Source != masqPod || res.SourceFlows != 1 {
		t.Fatalf("the busiest source is %s with %d flows, want %s with 1", res.Source, res.SourceFlows, masqPod)
	}
	var made, ended uint32
	b.must("snat_use", b.mgr.objs.SnatUse.Lookup(&k, &made))
	b.must("snat_use", b.mgr.objs.SnatUse.Lookup(&over, &ended))
	if made-ended != 1 {
		t.Fatalf("%d flows on the pod's account after the sweep, want 1", made-ended)
	}
}

// Two CPUs move a flow, and one is between its steps: the other finds the old index
// and the new owner.
func TestMasqueradeUpgradeRace(t *testing.T) {
	b := newMasqBed(t)
	pod, remote, port := b.tcpFlow()
	o := &b.mgr.objs
	k := masqRevKey(unix.IPPROTO_TCP, hairpinRouter, masqPort, uint16(port))
	self, _ := addr128Str(masqPod)
	to := overlayCtRevVal{FabricIp: self, ClientIp: self, ClientPort: htons(40000)}
	fk := fwdKeyOf(&k, &to)
	for _, c := range []struct {
		name string
		rev  bool
	}{{"before the old owner is gone", true}, {"after the old owner is gone", false}} {
		b.must("snat_fwd", o.SnatFwd.Delete(&fk))
		b.must("ct_fwd", o.CtFwd.Put(&fk, k.GwPort))
		if c.rev {
			b.must("ct_rev", o.CtRev.Put(&k, &to))
		}
		b.say(pod, remote)
		b.say(remote, pod)
		time.Sleep(50 * time.Millisecond)
		var got uint16
		b.must("snat_fwd "+c.name, o.SnatFwd.Lookup(&fk, &got))
		if got != k.GwPort {
			t.Fatalf("%s: the flow moved from port %d to %d", c.name, port, htons(got))
		}
		for _, m := range []*ebpf.Map{o.CtFwd, o.CtRev} {
			if n := count(t, m); n != 0 {
				t.Fatalf("%s: %d entries left in %s", c.name, n, m)
			}
		}
	}
}

// manyFlows fills snat_rev and snat_fwd with n flows of the address to different
// remotes.
func (b *masqBed) manyFlows(ip string, n int, flags uint32, lastSeen uint64) {
	b.t.Helper()
	src, err := addr128Str(ip)
	b.must("address", err)
	keys, values := make([]overlayCtRevKey, n), make([]overlaySnatRevVal, n)
	fwd, ports := make([]overlayCtFwdKey, n), make([]uint16, n)
	for i := range keys {
		remote := net.IPv4(198, 18, byte(i>>8), byte(i)).String()
		keys[i] = masqRevKey(unix.IPPROTO_TCP, remote, uint16(1+i>>16), uint16(16384+int(src.B[15])))
		values[i] = overlaySnatRevVal{LastSeen: lastSeen, Flags: flags, To: overlayCtRevVal{FabricIp: src, ClientIp: src, ClientPort: htons(uint16(i))}}
		fwd[i], ports[i] = fwdKeyOf(&keys[i], &values[i].To), keys[i].GwPort
	}
	put(b, b.mgr.objs.SnatRev, keys, values)
	put(b, b.mgr.objs.SnatFwd, fwd, ports)
}

func TestMasqueradeFullTable(t *testing.T) {
	b := newMasqBed(t)
	pod, remote, port := b.tcpFlow()
	b.asOlderAgent(unix.IPPROTO_TCP, port)
	now, err := monotonicNow()
	b.must("clock", err)
	const (
		small = 4096
		free  = snatFree
	)
	all := int(b.mgr.objs.SnatRev.MaxEntries())
	b.manyFlows("10.244.0.100", small, 0, now)
	n := small
	for i := 1; n < all; i++ {
		c := min(SNATSourceFlows, all-n)
		b.manyFlows(fmt.Sprint("10.244.0.", 100+i), c, 0, now)
		n += c
	}
	udp := b.socket(b.pod.ns, unix.SOCK_DGRAM, masqPod, 40000)
	b.send(udp, sockaddr(hairpinRouter, masqPort))
	if n := b.drops("table_full"); n != 1 {
		t.Fatalf("table_full counter is %d, want 1", n)
	}
	b.say(pod, remote) // an older agent's flow stays where it is
	b.say(remote, pod)

	began := time.Now()
	b.mustSweep(0, all, 1)
	t.Logf("a sweep of %d flows took %v", all, time.Since(began))
	b.late = 15 * time.Second
	began = time.Now()
	res := b.sweepOnly()
	// Each of the clients with many is at its own limit too, so a few more go.
	kept := res.Masquerade
	if want := all / 100 * free; kept > want || kept < want-all/100 || res.Evicted != all-kept {
		t.Fatalf("%d flows evicted, %d left; want about %d left", res.Evicted, kept, want)
	}
	t.Logf("ending %d of them took %v", all-kept, time.Since(began))
	src, _ := addr128Str("10.244.0.100")
	left := 0
	b.must("read", readMap(b.mgr.objs.SnatRev, func(_ *overlayCtRevKey, v *overlaySnatRevVal) bool {
		if v.To.ClientIp == src {
			left++
		}
		return true
	}))
	if left != small {
		t.Fatalf("%d flows left of the client with few, want all %d", left, small)
	}
	b.say(pod, remote)
	b.say(remote, pod)
	b.late = 0
	b.mustSweep(0, kept+1, 0) // there was room for it
}

func TestMasqueradeNearlyOutOfPorts(t *testing.T) {
	b := newMasqBed(t)
	var pods []int
	for i := range 40 {
		pods = append(pods, b.socket(b.pod.ns, unix.SOCK_DGRAM, masqPod, 41000+i))
	}
	for _, c := range []struct{ percent, allowed int }{{80, 0}, {90, 0}, {95, 0}, {98, -1}, {99, -1}} {
		var free []uint16
		for i, stop := 0, MasqPorts*(100-c.percent)/100; i < stop; i++ {
			free = append(free, uint16(16384+i*100/(100-c.percent)))
		}
		b.occupy(unix.IPPROTO_UDP, false, free...)
		for _, p := range free { // the last round had it taken
			k := masqRevKey(unix.IPPROTO_UDP, hairpinRouter, masqPort, p)
			if err := b.mgr.objs.SnatRev.Delete(&k); err != nil && !isNotExist(err) {
				t.Fatal(err)
			}
		}
		before, sent, gone := b.drops("exhausted"), 0, 0
		for range 25 {
			for _, fd := range pods {
				b.send(fd, sockaddr(hairpinRouter, masqPort))
				sent++
				time.Sleep(50 * time.Microsecond)
			}
			// Every packet got a port or was dropped; those ports are free again.
			self, _ := addr128Str(masqPod)
			for freed, wait := 0, time.Now().Add(5*time.Second); freed < sent-int(b.drops("exhausted")-before)-gone; {
				if time.Now().After(wait) {
					t.Fatalf("%d%% of the ports taken: %d flows out of %d, %d lost", c.percent, gone+freed, sent, b.drops("exhausted")-before)
				}
				for i := range pods {
					to := overlayCtRevVal{FabricIp: self, ClientIp: self, ClientPort: htons(uint16(41000 + i))}
					k := masqRevKey(unix.IPPROTO_UDP, hairpinRouter, masqPort, 0)
					fk := fwdKeyOf(&k, &to)
					if b.mgr.objs.SnatFwd.LookupAndDelete(&fk, &k.GwPort) == nil {
						b.must("snat_rev", b.mgr.objs.SnatRev.Delete(&k))
						freed++
					}
				}
			}
			gone = sent - int(b.drops("exhausted")-before)
		}
		lost := int(b.drops("exhausted") - before)
		t.Logf("%d%% of the ports taken: %d of %d new flows lost", c.percent, lost, sent)
		if c.allowed >= 0 && lost > c.allowed {
			t.Errorf("%d%% of the ports taken: %d of %d new flows lost, want none", c.percent, lost, sent)
		}
		for _, p := range free {
			k := masqRevKey(unix.IPPROTO_UDP, hairpinRouter, masqPort, p)
			if b.mgr.objs.SnatRev.Lookup(&k, &overlaySnatRevVal{}) == nil {
				t.Fatalf("port %d is still taken", p)
			}
		}
	}
}

func TestMasqueradeSweepUnderTraffic(t *testing.T) {
	b := newMasqBed(t)
	pod := b.socket(b.pod.ns, unix.SOCK_DGRAM, masqPod, 40000)
	stop := make(chan struct{})
	done := make(chan error)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := unix.Sendto(pod, []byte("x"), 0, sockaddr(hairpinRouter, masqPort)); err != nil {
				done <- err
				return
			}
			pause := time.Duration(rand.IntN(3000)) * time.Microsecond
			if rand.IntN(10) == 0 {
				pause *= 50 // long enough for a slow sweep to end the flow
			}
			time.Sleep(pause)
		}
	}()
	b.late = 10 * time.Minute // every flow is due at once
	ended := 0
	for began := time.Now(); time.Since(began) < 5*time.Second; {
		ended += b.sweepOnly().Expired
	}
	close(stop)
	b.must("send", <-done)
	if ended == 0 {
		t.Fatal("no flow was ended")
	}
	o := &b.mgr.objs
	if fwd, rev := count(t, o.SnatFwd), count(t, o.SnatRev); fwd != rev {
		t.Fatalf("%d entries in snat_fwd, %d in snat_rev", fwd, rev)
	}
	b.must("read", readMap(o.SnatFwd, func(fk *overlayCtFwdKey, port *uint16) bool {
		k := overlayCtRevKey{Proto: fk.Proto, GwPort: *port, VpcIp: fk.FabricIp, PodPort: fk.PodPort}
		b.must("the owner of an indexed port", o.SnatRev.Lookup(&k, &overlaySnatRevVal{}))
		return true
	}))
}

func TestSweepGoesOnWithoutAnAnswer(t *testing.T) {
	b := newMasqBed(t)
	now, err := monotonicNow()
	b.must("clock", err)
	b.manyFlows("10.244.0.100", 1, snatFlagReply, now)
	b.manyFlows("10.244.0.101", 1, snatFlagReply, now)
	b.sweep.conntrack = true
	b.sweep.tracked = func(_ uint8, client, _ net.IP, _, _ uint16) (bool, error) {
		if client.String() == "10.244.0.100" {
			return false, errors.New("no buffer space")
		}
		return false, nil
	}
	b.late = 3 * time.Hour
	if res := b.mustSweep(1, 1, 0); res.Unsure != 1 {
		t.Fatalf("%d flows without an answer, want 1", res.Unsure)
	}
}

func (b *masqBed) sweepOnly() SNATSweep {
	b.t.Helper()
	res, err := b.sweep.Sweep()
	b.must("sweep", err)
	return res
}

func TestConntrackLookup(t *testing.T) {
	b := newHairpinBed(t)
	ct, err := newConntrack()
	if err != nil {
		t.Skipf("conntrack: %v", err)
	}
	for _, f := range []struct {
		family              netlink.InetFamily
		pod, remote, target string
	}{
		{unix.AF_INET, masqPod, hairpinRouter, hairpinRouter},
		{unix.AF_INET, masqPod, hairpinRouter, "10.96.0.10"}, // a service address in front of the remote
		{unix.AF_INET6, masqPod6, masqRemote6, masqRemote6},
	} {
		for i, proto := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
			sport := uint16(41000 + i)
			if f.target != f.remote {
				sport += 10
			}
			ip := func(s string) net.IP {
				if v4 := net.ParseIP(s).To4(); v4 != nil {
					return v4 // ConntrackCreate sends the slice as it is
				}
				return net.ParseIP(s)
			}
			flow := &netlink.ConntrackFlow{
				FamilyType: uint8(f.family), TimeOut: 60,
				Forward: netlink.IPTuple{Protocol: proto, SrcIP: ip(f.pod), DstIP: ip(f.target), SrcPort: sport, DstPort: masqPort},
				Reverse: netlink.IPTuple{Protocol: proto, SrcIP: ip(f.remote), DstIP: ip(f.pod), SrcPort: masqPort, DstPort: sport},
			}
			if proto == unix.IPPROTO_TCP {
				flow.ProtoInfo = &netlink.ProtoInfoTCP{State: 3}
			}
			b.must("add to conntrack", netlink.ConntrackCreate(netlink.ConntrackTable, f.family, flow))
			for want, port := range map[bool]uint16{true: sport, false: sport + 100} {
				got, err := ct.tracks(proto, net.ParseIP(f.pod), net.ParseIP(f.remote), htons(port), htons(masqPort))
				b.must("look up", err)
				if got != want {
					t.Errorf("proto %d, %s port %d to %s: tracked %v, want %v", proto, f.pod, port, f.remote, got, want)
				}
			}
		}
	}
}

// cgroupMemory reads a figure of the test's own cgroup.
func cgroupMemory(file string) string {
	at, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "unknown"
	}
	n, err := os.ReadFile("/sys/fs/cgroup" + strings.TrimPrefix(strings.TrimSpace(string(at)), "0::") + "/" + file)
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(n))
}

// Every table is full and each flow has a destination of its own: the most there
// is to remember for a sweep. The maps are charged to the agent as well, so this is
// also what its memory limit has to hold (docs/internals.md, 6a).
func TestSweepFullTables(t *testing.T) {
	b := newMasqBed(t)
	o := &b.mgr.objs
	fill := func(rev, fwd *ebpf.Map, vni uint32) {
		at, err := monotonicNow()
		b.must("clock", err)
		const batch = 8192
		keys, values := make([]overlayCtRevKey, batch), make([]overlaySnatRevVal, batch)
		index, ports := make([]overlayCtFwdKey, batch), make([]uint16, batch)
		for from := 0; from < int(rev.MaxEntries()); from += batch {
			for i := range keys {
				n := from + i
				remote, _ := addr128(net.IPv4(203, byte(n>>16), byte(n>>8), byte(n)))
				client, _ := addr128(net.IPv4(10, 244, 0, byte(n>>16)+10))
				keys[i] = overlayCtRevKey{Proto: unix.IPPROTO_UDP, GwPort: htons(20000), Net: vni, VpcIp: remote, PodPort: htons(443)}
				values[i] = overlaySnatRevVal{LastSeen: at - uint64(20*time.Second), To: overlayCtRevVal{FabricIp: remote, ClientIp: client, ClientPort: uint16(n)}}
				index[i], ports[i] = fwdKeyOf(&keys[i], &values[i].To), keys[i].GwPort
			}
			put(b, rev, keys, values)
			put(b, fwd, index, ports)
		}
	}
	fill(o.SnatRev, o.SnatFwd, 0)
	fill(o.BridgeRev, o.BridgeFwd, hairpinNet)
	memory := func(when string) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		t.Logf("%s: heap %d MiB, from the system %d MiB, cgroup now %s, peak %s", when,
			ms.HeapAlloc>>20, ms.Sys>>20, cgroupMemory("memory.current"), cgroupMemory("memory.peak"))
	}
	memory("filled")
	for i := range 3 {
		b.late = time.Duration(i) * time.Minute
		began := time.Now()
		res := b.sweepOnly()
		t.Logf("sweep: %d expired, %d evicted, %d and %d left in %v", res.Expired, res.Evicted, res.Masquerade, res.Bridge, time.Since(began))
		if res.Expired+res.Evicted == 0 {
			t.Fatal("no flow was ended with every table full")
		}
		memory("swept")
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.Sys > 300<<20 {
		t.Fatalf("the sweeps took %d MiB, the agent's limit leaves less", ms.Sys>>20)
	}
}
