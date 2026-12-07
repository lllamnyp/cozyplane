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
	"errors"
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// These tests run the compiled datapath through BPF_PROG_TEST_RUN. They need
// CAP_BPF + CAP_NET_ADMIN and skip without them.

const (
	tcActOK       = 0
	tcActShot     = 2
	tcActRedirect = 7

	svcFSrcRanges = 2
	svcFReject    = 4

	slotLBIngress = 0
	slotFromPod   = 5
	slotLBReject  = 7
	slotLBICMPErr = 8

	lbICMPDone = 0x080000
)

// skbCtx is the prefix of struct __sk_buff that BPF_PROG_TEST_RUN accepts.
type skbCtx struct {
	Len            uint32
	PktType        uint32
	Mark           uint32
	QueueMapping   uint32
	Protocol       uint32
	VlanPresent    uint32
	VlanTCI        uint32
	VlanProto      uint32
	Priority       uint32
	IngressIfindex uint32
	Ifindex        uint32
}

// skbCtxOut has room for the whole struct __sk_buff the kernel copies back.
type skbCtxOut struct {
	skbCtx
	_ [256 - 44]byte
}

func loadProgs(t *testing.T) *ebpf.Collection {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (CAP_BPF) to load the datapath")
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
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("load datapath: %v", err)
		}
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("load datapath: %+v", ve)
		}
		t.Fatalf("load datapath: %v", err)
	}
	t.Cleanup(coll.Close)
	slots := map[uint32]string{
		slotLBIngress: "cozyplane_lb_ingress",
		slotFromPod:   "cozyplane_from_pod",
		slotLBReject:  "cozyplane_lb_reject",
		slotLBICMPErr: "cozyplane_lb_icmp_err",
	}
	for slot, name := range slots {
		p := coll.Programs[name]
		if p == nil {
			continue
		}
		if err := coll.Maps["lb_prog"].Put(slot, uint32(p.FD())); err != nil {
			t.Fatalf("lb_prog[%d] = %s: %v", slot, name, err)
		}
	}
	return coll
}

// run executes prog on frame from the loopback device (ifindex 1) and
// returns its verdict, the frame it left behind and the skb mark.
func run(t *testing.T, prog *ebpf.Program, frame []byte, mark uint32) (uint32, []byte, uint32) {
	t.Helper()
	if prog == nil {
		t.Fatal("program not in the object")
	}
	out := make([]byte, 2048)
	in := skbCtx{Mark: mark, Ifindex: 1, IngressIfindex: 1}
	var ctxOut skbCtxOut
	opts := ebpf.RunOptions{Data: frame, DataOut: out, Context: in, ContextOut: &ctxOut}
	ret, err := prog.Run(&opts)
	if err != nil {
		t.Fatalf("test run: %v", err)
	}
	return ret, opts.DataOut, ctxOut.Mark
}

var (
	clientMAC = []byte{0x02, 0, 0, 0, 0, 0xc1}
	lbIP4     = net.ParseIP("198.51.100.7").To4()
	client4   = net.ParseIP("203.0.113.10").To4()
	backend4  = net.ParseIP("10.244.1.5").To4()
	lbIP6     = net.ParseIP("2001:db8:42::7")
	client6   = net.ParseIP("2001:db8:c::10")
	backend6  = net.ParseIP("fd00:10:244:1::5")
)

const (
	cport = 40000
	vport = 80
	tport = 8080
)

func csum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func pseudo4(src, dst net.IP, proto uint8, l4len int) uint32 {
	var s uint32
	for _, a := range [][]byte{src.To4(), dst.To4()} {
		s += uint32(a[0])<<8 | uint32(a[1])
		s += uint32(a[2])<<8 | uint32(a[3])
	}
	return s + uint32(proto) + uint32(l4len)
}

func pseudo6(src, dst net.IP, proto uint8, l4len int) uint32 {
	var s uint32
	for _, a := range [][]byte{src.To16(), dst.To16()} {
		for i := 0; i < 16; i += 2 {
			s += uint32(a[i])<<8 | uint32(a[i+1])
		}
	}
	return s + uint32(proto) + uint32(l4len)
}

// l4 builds a TCP SYN (with a 20-byte option block, like a real client) or a
// UDP datagram carrying payload, checksummed over the given pseudo-header.
func l4(proto uint8, sport, dport uint16, payload []byte, pseudo func(int) uint32) []byte {
	var b []byte
	if proto == unix.IPPROTO_TCP {
		b = make([]byte, 40)
		binary.BigEndian.PutUint16(b[0:], sport)
		binary.BigEndian.PutUint16(b[2:], dport)
		binary.BigEndian.PutUint32(b[4:], 0x1000)
		b[12] = 10 << 4
		b[13] = 0x02 // SYN
		binary.BigEndian.PutUint16(b[14:], 64240)
		copy(b[20:], []byte{2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7})
		binary.BigEndian.PutUint16(b[16:], csum(b, pseudo(len(b))))
		return b
	}
	b = make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	binary.BigEndian.PutUint16(b[6:], csum(b, pseudo(len(b))))
	return b
}

func eth(proto uint16, dst, src []byte) []byte {
	b := make([]byte, 14)
	copy(b, dst)
	copy(b[6:], src)
	binary.BigEndian.PutUint16(b[12:], proto)
	return b
}

func ip4(src, dst net.IP, proto uint8, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8] = 64
	b[9] = proto
	copy(b[12:], src.To4())
	copy(b[16:], dst.To4())
	binary.BigEndian.PutUint16(b[10:], csum(b[:20], 0))
	copy(b[20:], payload)
	return b
}

func ip6(src, dst net.IP, proto uint8, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	b[6] = proto
	b[7] = 64
	copy(b[8:], src.To16())
	copy(b[24:], dst.To16())
	copy(b[40:], payload)
	return b
}

// datagram4/6 build the client's packet to the frontend, IP header onward.
func datagram4(proto uint8) []byte {
	seg := l4(proto, cport, vport, []byte("probe"), func(n int) uint32 { return pseudo4(client4, lbIP4, proto, n) })
	return ip4(client4, lbIP4, proto, seg)
}

func datagram6(proto uint8) []byte {
	seg := l4(proto, cport, vport, []byte("probe"), func(n int) uint32 { return pseudo6(client6, lbIP6, proto, n) })
	return ip6(client6, lbIP6, proto, seg)
}

// The frame arrives addressed to the loopback device's all-zero MAC, so the
// test run classifies it PACKET_HOST like a frame for the uplink's own MAC.
var hostMAC = make([]byte, 6)

func a128(ip net.IP) overlayAddr128 {
	var a overlayAddr128
	if v4 := ip.To4(); v4 != nil {
		a.B[1], a.B[2], a.B[3] = 0x64, 0xff, 0x9b
		copy(a.B[12:], v4)
		return a
	}
	copy(a.B[:], ip.To16())
	return a
}

func be16(v uint16) uint16 { return v<<8 | v>>8 }

func putRow(t *testing.T, coll *ebpf.Collection, vip net.IP, proto uint8, v overlaySvcVal) {
	t.Helper()
	k := overlaySvcKey{Vip: a128(vip), Proto: proto, Port: be16(vport)}
	if err := coll.Maps["svc_vips"].Put(&k, &v); err != nil {
		t.Fatalf("put svc_vips: %v", err)
	}
}

// checkReject4 asserts frame is an ICMPv4 port-unreachable from the frontend
// back to the client, quoting the start of orig (the client's datagram).
func checkReject4(t *testing.T, frame, orig []byte) {
	t.Helper()
	if len(frame) < 14+28+28 {
		t.Fatalf("reply too short: %d bytes", len(frame))
	}
	if string(frame[0:6]) != string(clientMAC) || string(frame[6:12]) != string(hostMAC) {
		t.Errorf("MACs not swapped: dst %x src %x", frame[0:6], frame[6:12])
	}
	if binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_IP {
		t.Fatalf("ethertype %#x", binary.BigEndian.Uint16(frame[12:]))
	}
	ip := frame[14:]
	tot := int(binary.BigEndian.Uint16(ip[2:]))
	if tot != len(frame)-14 {
		t.Errorf("tot_len %d, frame carries %d", tot, len(frame)-14)
	}
	if ip[0] != 0x45 || ip[9] != unix.IPPROTO_ICMP {
		t.Fatalf("not ICMPv4: vihl %#x proto %d", ip[0], ip[9])
	}
	if csum(ip[:20], 0) != 0 {
		t.Error("bad IPv4 header checksum")
	}
	if !net.IP(ip[12:16]).Equal(lbIP4) || !net.IP(ip[16:20]).Equal(client4) {
		t.Errorf("ICMP %v -> %v, want %v -> %v", net.IP(ip[12:16]), net.IP(ip[16:20]), lbIP4, client4)
	}
	icmp := ip[20:tot]
	if icmp[0] != 3 || icmp[1] != 3 {
		t.Errorf("ICMP type/code %d/%d, want 3/3 (port unreachable)", icmp[0], icmp[1])
	}
	if csum(icmp, 0) != 0 {
		t.Error("bad ICMP checksum")
	}
	quote := icmp[8:]
	want := orig
	if len(want) > len(quote) {
		want = want[:len(quote)]
	}
	if len(quote) < 28 || string(quote) != string(want) {
		t.Errorf("quote is not the client's datagram:\n got %x\nwant %x", quote, orig)
	}
}

func checkReject6(t *testing.T, frame, orig []byte) {
	t.Helper()
	if len(frame) < 14+48+48 {
		t.Fatalf("reply too short: %d bytes", len(frame))
	}
	if string(frame[0:6]) != string(clientMAC) || string(frame[6:12]) != string(hostMAC) {
		t.Errorf("MACs not swapped: dst %x src %x", frame[0:6], frame[6:12])
	}
	if binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_IPV6 {
		t.Fatalf("ethertype %#x", binary.BigEndian.Uint16(frame[12:]))
	}
	ip := frame[14:]
	plen := int(binary.BigEndian.Uint16(ip[4:]))
	if plen != len(frame)-14-40 {
		t.Errorf("payload_len %d, frame carries %d", plen, len(frame)-14-40)
	}
	if ip[0]>>4 != 6 || ip[6] != unix.IPPROTO_ICMPV6 {
		t.Fatalf("not ICMPv6: version %d nexthdr %d", ip[0]>>4, ip[6])
	}
	src, dst := net.IP(ip[8:24]), net.IP(ip[24:40])
	if !src.Equal(lbIP6) || !dst.Equal(client6) {
		t.Errorf("ICMPv6 %v -> %v, want %v -> %v", src, dst, lbIP6, client6)
	}
	icmp := ip[40 : 40+plen]
	if icmp[0] != 1 || icmp[1] != 4 {
		t.Errorf("ICMPv6 type/code %d/%d, want 1/4 (port unreachable)", icmp[0], icmp[1])
	}
	if csum(icmp, pseudo6(src, dst, unix.IPPROTO_ICMPV6, len(icmp))) != 0 {
		t.Error("bad ICMPv6 checksum")
	}
	quote := icmp[8:]
	want := orig
	if len(want) > len(quote) {
		want = want[:len(quote)]
	}
	if len(quote) < 48 || string(quote) != string(want) {
		t.Errorf("quote is not the client's datagram:\n got %x\nwant %x", quote, orig)
	}
}

// A frontend whose Service has no ready backend anywhere carries a reject
// row; lb_ingress must answer it with a port-unreachable instead of handing
// it to the kernel, which drops it.
func TestLBIngressRejectsWithoutBackends(t *testing.T) {
	coll := loadProgs(t)
	for _, proto := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		putRow(t, coll, lbIP4, proto, overlaySvcVal{Flags: svcFReject})
		putRow(t, coll, lbIP6, proto, overlaySvcVal{Flags: svcFReject})

		d4 := datagram4(proto)
		ret, out, _ := run(t, coll.Programs["cozyplane_lb_ingress"], append(eth(unix.ETH_P_IP, hostMAC, clientMAC), d4...), 0)
		if ret != tcActRedirect {
			t.Errorf("v4 proto %d: verdict %d, want %d (reflected reject)", proto, ret, tcActRedirect)
		} else {
			checkReject4(t, out, d4)
		}

		d6 := datagram6(proto)
		ret, out, _ = run(t, coll.Programs["cozyplane_lb_ingress"], append(eth(unix.ETH_P_IPV6, hostMAC, clientMAC), d6...), 0)
		if ret != tcActRedirect {
			t.Errorf("v6 proto %d: verdict %d, want %d (reflected reject)", proto, ret, tcActRedirect)
		} else {
			checkReject6(t, out, d6)
		}
	}
}

// from_uplink must hand v6 frames to lb_ingress the way it does v4.
func TestFromUplinkV6ReachesLBIngress(t *testing.T) {
	coll := loadProgs(t)
	putRow(t, coll, lbIP6, unix.IPPROTO_TCP, overlaySvcVal{Flags: svcFReject})
	d6 := datagram6(unix.IPPROTO_TCP)
	ret, out, _ := run(t, coll.Programs["cozyplane_from_uplink"], append(eth(unix.ETH_P_IPV6, hostMAC, clientMAC), d6...), 0)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want %d: v6 never reached lb_ingress", ret, tcActRedirect)
	}
	checkReject6(t, out, d6)
}

// No row is not a reject: under externalTrafficPolicy: Local a node without
// a local ready backend has none, and the frame goes to the kernel as before.
func TestLBIngressNoRowFallsThrough(t *testing.T) {
	coll := loadProgs(t)
	ret, _, _ := run(t, coll.Programs["cozyplane_lb_ingress"], append(eth(unix.ETH_P_IP, hostMAC, clientMAC), datagram4(unix.IPPROTO_TCP)...), 0)
	if ret != tcActOK {
		t.Errorf("verdict %d, want %d", ret, tcActOK)
	}
}

// loadBalancerSourceRanges still firewalls a backend-less frontend: a client
// outside the ranges is dropped, not told the port is closed.
func TestLBIngressRejectHonoursSourceRanges(t *testing.T) {
	coll := loadProgs(t)
	putRow(t, coll, lbIP4, unix.IPPROTO_TCP, overlaySvcVal{Flags: svcFReject | svcFSrcRanges})
	ret, _, _ := run(t, coll.Programs["cozyplane_lb_ingress"], append(eth(unix.ETH_P_IP, hostMAC, clientMAC), datagram4(unix.IPPROTO_TCP)...), 0)
	if ret != tcActShot {
		t.Errorf("verdict %d, want %d (source-range drop)", ret, tcActShot)
	}
}

// Rejects are rate limited per CPU; an exhausted bucket drops.
func TestLBRejectRateLimit(t *testing.T) {
	coll := loadProgs(t)
	putRow(t, coll, lbIP4, unix.IPPROTO_UDP, overlaySvcVal{Flags: svcFReject})
	rl := coll.Maps["lb_rej_rl"]
	if rl == nil {
		t.Fatal("lb_rej_rl not in the object")
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	// Last refill ten seconds in the future: no token accrues during the test.
	empty := struct{ Last, Tokens uint64 }{Last: uint64(ts.Nano()) + 10e9}
	n, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	vals := make([]struct{ Last, Tokens uint64 }, n)
	for i := range vals {
		vals[i] = empty
	}
	if err := rl.Put(uint32(0), vals); err != nil {
		t.Fatalf("put lb_rej_rl: %v", err)
	}
	ret, _, _ := run(t, coll.Programs["cozyplane_lb_ingress"], append(eth(unix.ETH_P_IP, hostMAC, clientMAC), datagram4(unix.IPPROTO_UDP)...), 0)
	if ret != tcActShot {
		t.Errorf("verdict %d with an empty bucket, want %d", ret, tcActShot)
	}
}

// icmpErr4 builds the backend's port-unreachable about the client's packet
// as the backend saw it (after the LB DNAT): client:cport -> backend:tport.
func icmpErr4(proto uint8) (frame, inner []byte) {
	seg := l4(proto, cport, tport, []byte("probe"), func(n int) uint32 { return pseudo4(client4, backend4, proto, n) })
	inner = ip4(client4, backend4, proto, seg)
	msg := append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, inner...)
	binary.BigEndian.PutUint16(msg[2:], csum(msg, 0))
	return append(eth(unix.ETH_P_IP, hostMAC, clientMAC), ip4(backend4, client4, unix.IPPROTO_ICMP, msg)...), inner
}

func icmpErr6(proto uint8) (frame, inner []byte) {
	seg := l4(proto, cport, tport, []byte("probe"), func(n int) uint32 { return pseudo6(client6, backend6, proto, n) })
	inner = ip6(client6, backend6, proto, seg)
	msg := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, inner...)
	binary.BigEndian.PutUint16(msg[2:], csum(msg, pseudo6(backend6, client6, unix.IPPROTO_ICMPV6, len(msg))))
	return append(eth(unix.ETH_P_IPV6, hostMAC, clientMAC), ip6(backend6, client6, unix.IPPROTO_ICMPV6, msg)...), inner
}

func pinLBFlow(t *testing.T, coll *ebpf.Collection, proto uint8, backend, client, vip net.IP) {
	t.Helper()
	k := overlaySvcRevKey{Proto: proto, Cport: be16(cport), Backend: a128(backend), Client: a128(client), Tport: be16(tport)}
	v := overlaySvcRevVal{Vip: a128(vip), Vport: be16(vport), Lb: 1, Ifindex: 1}
	if err := coll.Maps["svc_rev"].Put(&k, &v); err != nil {
		t.Fatalf("put svc_rev: %v", err)
	}
}

// A backend's ICMP error about an LB flow must leave as the frontend, with
// the quoted packet translated back to what the client sent.
func TestFromPodTranslatesLBICMPError(t *testing.T) {
	coll := loadProgs(t)
	for _, proto := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		pinLBFlow(t, coll, proto, backend4, client4, lbIP4)
		pinLBFlow(t, coll, proto, backend6, client6, lbIP6)

		frame, _ := icmpErr4(proto)
		ret, out, _ := run(t, coll.Programs["cozyplane_from_pod"], frame, 0)
		if ret != tcActRedirect {
			t.Errorf("v4 proto %d: verdict %d, want %d (redirected out the uplink)", proto, ret, tcActRedirect)
		} else {
			checkTranslated4(t, out, proto)
		}

		frame, _ = icmpErr6(proto)
		ret, out, _ = run(t, coll.Programs["cozyplane_from_pod"], frame, 0)
		if ret != tcActRedirect {
			t.Errorf("v6 proto %d: verdict %d, want %d (redirected out the uplink)", proto, ret, tcActRedirect)
		} else {
			checkTranslated6(t, out, proto)
		}
	}
}

func checkTranslated4(t *testing.T, frame []byte, proto uint8) {
	t.Helper()
	ip := frame[14:]
	if csum(ip[:20], 0) != 0 {
		t.Error("bad outer IPv4 checksum")
	}
	if !net.IP(ip[12:16]).Equal(lbIP4) || !net.IP(ip[16:20]).Equal(client4) {
		t.Errorf("outer %v -> %v, want %v -> %v", net.IP(ip[12:16]), net.IP(ip[16:20]), lbIP4, client4)
	}
	icmp := ip[20:binary.BigEndian.Uint16(ip[2:])]
	if csum(icmp, 0) != 0 {
		t.Error("bad ICMP checksum")
	}
	in := icmp[8:]
	if csum(in[:20], 0) != 0 {
		t.Error("bad quoted IPv4 checksum")
	}
	if !net.IP(in[12:16]).Equal(client4) || !net.IP(in[16:20]).Equal(lbIP4) {
		t.Errorf("quoted %v -> %v, want %v -> %v", net.IP(in[12:16]), net.IP(in[16:20]), client4, lbIP4)
	}
	if sp, dp := binary.BigEndian.Uint16(in[20:]), binary.BigEndian.Uint16(in[22:]); sp != cport || dp != vport {
		t.Errorf("quoted ports %d -> %d, want %d -> %d", sp, dp, cport, vport)
	}
	if proto == unix.IPPROTO_UDP && csum(in[20:], pseudo4(client4, lbIP4, proto, len(in)-20)) != 0 {
		t.Error("bad quoted UDP checksum")
	}
}

func checkTranslated6(t *testing.T, frame []byte, proto uint8) {
	t.Helper()
	ip := frame[14:]
	src, dst := net.IP(ip[8:24]), net.IP(ip[24:40])
	if !src.Equal(lbIP6) || !dst.Equal(client6) {
		t.Errorf("outer %v -> %v, want %v -> %v", src, dst, lbIP6, client6)
	}
	icmp := ip[40 : 40+binary.BigEndian.Uint16(ip[4:])]
	if csum(icmp, pseudo6(src, dst, unix.IPPROTO_ICMPV6, len(icmp))) != 0 {
		t.Error("bad ICMPv6 checksum")
	}
	in := icmp[8:]
	if !net.IP(in[8:24]).Equal(client6) || !net.IP(in[24:40]).Equal(lbIP6) {
		t.Errorf("quoted %v -> %v, want %v -> %v", net.IP(in[8:24]), net.IP(in[24:40]), client6, lbIP6)
	}
	if sp, dp := binary.BigEndian.Uint16(in[40:]), binary.BigEndian.Uint16(in[42:]); sp != cport || dp != vport {
		t.Errorf("quoted ports %d -> %d, want %d -> %d", sp, dp, cport, vport)
	}
	if proto == unix.IPPROTO_UDP && csum(in[40:], pseudo6(client6, lbIP6, proto, len(in)-40)) != 0 {
		t.Error("bad quoted UDP checksum")
	}
}

// ICMP that is not about a pinned LB flow goes on through from_pod untouched,
// and the hand-back mark does not leak into the kernel.
func TestFromPodICMPMissHandsBack(t *testing.T) {
	coll := loadProgs(t)
	frame, _ := icmpErr4(unix.IPPROTO_UDP) // no svc_rev pin
	ret, out, mark := run(t, coll.Programs["cozyplane_from_pod"], frame, 0)
	if ret != tcActOK {
		t.Errorf("verdict %d, want %d", ret, tcActOK)
	}
	if string(out) != string(frame) {
		t.Error("an unpinned ICMP error was modified")
	}
	if mark&lbICMPDone != 0 {
		t.Errorf("mark %#x leaks the hand-back bit", mark)
	}

	echo := []byte{8, 0, 0, 0, 0, 1, 0, 1}
	binary.BigEndian.PutUint16(echo[2:], csum(echo, 0))
	ping := append(eth(unix.ETH_P_IP, hostMAC, clientMAC), ip4(backend4, client4, unix.IPPROTO_ICMP, echo)...)
	ret, _, mark = run(t, coll.Programs["cozyplane_from_pod"], ping, 0)
	if ret != tcActOK || mark&lbICMPDone != 0 {
		t.Errorf("echo request: verdict %d mark %#x, want %d and no hand-back bit", ret, mark, tcActOK)
	}
}
