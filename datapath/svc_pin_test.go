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
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// What a closed connection leaves in svc_fwd and svc_rev must not decide where the
// next one from the same client port goes, or how its replies return. These tests
// need root and skip without it.

const (
	svcPinSyn = 0x02
	svcPinAck = 0x10

	svcPinDeadLink = 4242
)

var (
	svcPinOldPod = net.ParseIP("10.244.1.77").To4()
	svcPinNewPod = net.ParseIP("10.244.1.78").To4()
	svcPinOldVIP = net.ParseIP("198.51.100.99").To4()
)

func svcPinAddr(ip net.IP) overlayAddr128 {
	a, _ := addr128(ip)
	return a
}

// svcPinFrame is a TCP segment from src to dst.
func svcPinFrame(src, dst net.IP, sport, dport uint16, flags byte) []byte {
	if src.To4() == nil {
		f := make([]byte, 14+40+20)
		copy(f, lbVPCSyn()[:12])
		binary.BigEndian.PutUint16(f[12:], 0x86dd)
		f[14] = 6 << 4
		binary.BigEndian.PutUint16(f[18:], 20)
		f[20], f[21] = unix.IPPROTO_TCP, 64
		copy(f[22:38], src)
		copy(f[38:54], dst)
		binary.BigEndian.PutUint16(f[54:], sport)
		binary.BigEndian.PutUint16(f[56:], dport)
		f[66], f[67] = 5<<4, flags
		return f
	}
	f := lbVPCSyn()
	copy(f[26:30], src.To4())
	copy(f[30:34], dst.To4())
	binary.BigEndian.PutUint16(f[34:], sport)
	binary.BigEndian.PutUint16(f[36:], dport)
	f[47] = flags
	return f
}

func svcPinRun(t *testing.T, coll *ebpf.Collection, prog string, frame []byte) (uint32, []byte) {
	t.Helper()
	opts := ebpf.RunOptions{
		Data:    frame,
		DataOut: make([]byte, 256),
		Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
	}
	ret, err := coll.Programs[prog].Run(&opts)
	if err != nil {
		t.Fatalf("%s: test run: %v", prog, err)
	}
	return ret, opts.DataOut
}

func svcPinPut(t *testing.T, coll *ebpf.Collection, table string, key, val any) {
	t.Helper()
	if err := coll.Maps[table].Put(key, val); err != nil {
		t.Fatalf("%s: %v", table, err)
	}
}

func svcPinRev(t *testing.T, coll *ebpf.Collection, key overlaySvcRevKey) overlaySvcRevVal {
	t.Helper()
	var v overlaySvcRevVal
	if err := coll.Maps["svc_rev"].Lookup(&key, &v); err != nil {
		t.Fatalf("svc_rev: %v", err)
	}
	return v
}

func svcPinFwd(t *testing.T, coll *ebpf.Collection, key overlaySvcFwdKey) overlaySvcFwdVal {
	t.Helper()
	var v overlaySvcFwdVal
	if err := coll.Maps["svc_fwd"].Lookup(&key, &v); err != nil {
		t.Fatalf("svc_fwd: %v", err)
	}
	return v
}

// The link the previous connection arrived by is gone, or its reply entry has since
// been taken by a connection to another frontend of the same backend.
func TestLBIngressRecordsTheReplyPathOfANewConnection(t *testing.T) {
	remote := net.ParseIP("10.244.2.9").To4()
	frontend, client := svcPinAddr(lbVPCFrontend), svcPinAddr(lbVPCClient)
	for name, c := range map[string]struct {
		remote bool
		lb     uint16
		key    overlaySvcRevKey
		pin    overlaySvcFwdVal
	}{
		"local backend": {false, 1,
			overlaySvcRevKey{Proto: unix.IPPROTO_TCP, Cport: htons(lbVPCCliPort), Client: client,
				Backend: svcPinAddr(lbVPCAddr), Tport: htons(lbVPCTarget)},
			overlaySvcFwdVal{Backend: svcPinAddr(lbVPCFabric), Tport: htons(lbVPCTarget)}},
		"forwarded to a remote backend": {true, 3,
			overlaySvcRevKey{Proto: unix.IPPROTO_TCP, Cport: htons(lbVPCCliPort), Client: client,
				Backend: frontend, Tport: htons(lbVPCPort)},
			overlaySvcFwdVal{Backend: svcPinAddr(remote), Tport: htons(lbVPCTarget)}},
	} {
		t.Run(name, func(t *testing.T) {
			coll := lbVPCLoad(t)
			lbVPCAdmit(t, coll)
			lbVPCHost(t, coll)
			if c.remote {
				row := overlaySvcVal{N: 1, Flags: lbVPCFlagVia}
				row.Be[0].Ip, row.Be[0].Port = svcPinAddr(remote), htons(lbVPCTarget)
				svcPinPut(t, coll, "svc_vips", &overlaySvcKey{Vip: frontend, Proto: unix.IPPROTO_TCP, Port: htons(lbVPCPort)}, &row)
				svcPinPut(t, coll, "remotes", &overlayLpmKey{Prefixlen: 32 + 128, Addr: svcPinAddr(remote)}, uint32(0xac120003))
				svcPinPut(t, coll, "params", cfgGeneveIfindex, uint32(1))
			}
			fwd := lbVPCFwdKey()
			stale := overlaySvcRevVal{Vip: svcPinAddr(svcPinOldVIP), Vport: htons(81), Lb: c.lb, Ifindex: svcPinDeadLink}
			svcPinPut(t, coll, "svc_fwd", &fwd, &c.pin)
			svcPinPut(t, coll, "svc_rev", &c.key, &stale)

			send := func(flags byte) {
				t.Helper()
				ret, _ := svcPinRun(t, coll, "cozyplane_lb_ingress", svcPinFrame(lbVPCClient, lbVPCFrontend, lbVPCCliPort, lbVPCPort, flags))
				if ret != lbVPCActRedirect {
					t.Fatalf("flags %#x: verdict %d, want delivery (%d)", flags, ret, lbVPCActRedirect)
				}
			}
			for _, flags := range []byte{svcPinAck, svcPinSyn | svcPinAck} {
				send(flags)
				if got := svcPinRev(t, coll, c.key); got != stale {
					t.Errorf("flags %#x rewrote the reply entry: %+v", flags, got)
				}
			}
			send(svcPinSyn)
			want := overlaySvcRevVal{Vip: frontend, Vport: htons(lbVPCPort), Lb: c.lb, Ifindex: 1}
			if got := svcPinRev(t, coll, c.key); got != want {
				t.Errorf("reply entry %+v, want %+v", got, want)
			}
		})
	}
}

// The pod the previous connection went to is alive but no longer behind the address.
func TestNewConnectionLeavesAFormerBackend(t *testing.T) {
	const flagEndpoint = 4 // SVC_F_ENDPOINT
	pod, fabric := net.ParseIP("10.10.0.9").To4(), net.ParseIP("10.244.1.9").To4()
	v4 := [3]net.IP{lbVPCFrontend, svcPinOldPod, svcPinNewPod}
	v6 := [3]net.IP{net.ParseIP("2001:db8:1::7"), net.ParseIP("fd00:244::77"), net.ParseIP("fd00:244::78")}
	for name, c := range map[string]struct {
		prog  string
		net   uint32
		src   net.IP
		dst   [3]net.IP // the frontend, the former backend, the current one
		flags uint32
		udp   bool
	}{
		"load balancer":           {"cozyplane_lb_ingress", 0, lbVPCClient, v4, 0, false},
		"load balancer, IPv6":     {"cozyplane_lb_ingress", 0, net.ParseIP("2001:db8:2::10"), v6, 0, false},
		"Service from a pod":      {"cozyplane_from_pod", 0, fabric, v4, 0, false},
		"Service from a pod, v6":  {"cozyplane_from_pod", 0, net.ParseIP("fd00:244::9"), v6, 0, false},
		"endpoint from a VPC":     {"cozyplane_endpoint", lbVPCNet, pod, v4, flagEndpoint, false},
		"load balancer, UDP":      {"cozyplane_lb_ingress", 0, lbVPCClient, v4, 0, true},
		"Service from a pod, UDP": {"cozyplane_from_pod", 0, fabric, v4, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			coll := lbVPCLoad(t)
			vip, former, current := c.dst[0], c.dst[1], c.dst[2]
			if c.net != 0 {
				svcPinPut(t, coll, "ports", uint32(1), c.net)
				f := svcPinAddr(fabric)
				svcPinPut(t, coll, "fabric_of", &overlayLocalKey{Net: c.net, Ip: svcPinAddr(pod)}, &f)
			}
			for _, ip := range []net.IP{former, current} {
				svcPinPut(t, coll, "locals", &overlayLocalKey{Ip: svcPinAddr(ip)}, &overlayEndpoint{Ifindex: 1, Mac: lbVPCPodMAC})
			}
			proto, opened := uint8(unix.IPPROTO_TCP), current
			if c.udp {
				proto, opened = unix.IPPROTO_UDP, former // it opens nothing: what looks like flags is data
			}
			row := overlaySvcVal{N: 1, Flags: c.flags}
			row.Be[0].Ip, row.Be[0].Port = svcPinAddr(current), htons(lbVPCTarget)
			svcPinPut(t, coll, "svc_vips", &overlaySvcKey{Net: c.net, Vip: svcPinAddr(vip), Proto: proto, Port: htons(lbVPCPort)}, &row)
			fwd := overlaySvcFwdKey{Net: c.net, Proto: proto, Cport: htons(lbVPCCliPort),
				Client: svcPinAddr(c.src), Vip: svcPinAddr(vip), Vport: htons(lbVPCPort)}
			svcPinPut(t, coll, "svc_fwd", &fwd, &overlaySvcFwdVal{Backend: svcPinAddr(former), Tport: htons(lbVPCTarget)})

			for _, step := range []struct {
				flags byte
				want  net.IP
			}{
				{svcPinAck, former}, // an established connection stays
				{svcPinSyn | svcPinAck, former},
				{svcPinSyn, opened},
				{svcPinAck, opened},
			} {
				frame := svcPinFrame(c.src, vip, lbVPCCliPort, lbVPCPort, step.flags)
				if c.udp {
					frame[23] = unix.IPPROTO_UDP
					binary.BigEndian.PutUint16(frame[38:], 20)
				}
				ret, out := svcPinRun(t, coll, c.prog, frame)
				if ret == lbVPCActShot {
					t.Errorf("flags %#x: dropped", step.flags)
				}
				got := net.IP(out[30:34])
				if vip.To4() == nil {
					got = net.IP(out[38:54])
				}
				if !got.Equal(step.want) {
					t.Errorf("flags %#x: sent to %s, want %s", step.flags, got, step.want)
				}
				if got := svcPinFwd(t, coll, fwd).Backend; got != svcPinAddr(step.want) {
					t.Errorf("flags %#x: pinned to %v, want %s", step.flags, got, step.want)
				}
			}
		})
	}
}

// A SYN may come with the ports of an open connection, as a retransmission does: it moves nothing
// while the pinned backend is still offered, wherever the hash points now.
func TestNewConnectionKeepsABackendInTheRow(t *testing.T) {
	const affinity = 1     // SVC_F_AFFINITY
	const flagEndpoint = 4 // SVC_F_ENDPOINT
	pod, fabric := net.ParseIP("10.10.0.9").To4(), net.ParseIP("10.244.1.9").To4()
	for prog, c := range map[string]struct {
		net    uint32
		src    net.IP
		client net.IP // as the backend sees it
		flags  uint32
		pad    uint8
	}{
		"cozyplane_lb_ingress": {0, lbVPCClient, lbVPCClient, 0, 0},
		"cozyplane_from_pod":   {0, fabric, fabric, 0, 0},
		"cozyplane_endpoint":   {lbVPCNet, pod, fabric, flagEndpoint, 1}, // SVC_REV_ENDPOINT
	} {
		t.Run(prog, func(t *testing.T) {
			coll := lbVPCLoad(t)
			if c.net != 0 {
				svcPinPut(t, coll, "ports", uint32(1), c.net)
				f := svcPinAddr(fabric)
				svcPinPut(t, coll, "fabric_of", &overlayLocalKey{Net: c.net, Ip: svcPinAddr(pod)}, &f)
			}
			row := overlaySvcVal{Flags: c.flags}
			row.N = uint32(len(row.Be))
			for i := range row.Be {
				ip := svcPinAddr(net.IPv4(10, 244, 1, byte(100+i)))
				row.Be[i].Ip, row.Be[i].Port = ip, htons(lbVPCTarget)
				svcPinPut(t, coll, "locals", &overlayLocalKey{Ip: ip}, &overlayEndpoint{Ifindex: 1, Mac: lbVPCPodMAC})
			}
			svc := overlaySvcKey{Net: c.net, Vip: svcPinAddr(lbVPCFrontend), Proto: unix.IPPROTO_TCP, Port: htons(lbVPCPort)}
			fwd := overlaySvcFwdKey{Net: c.net, Proto: unix.IPPROTO_TCP, Cport: htons(lbVPCCliPort),
				Client: svcPinAddr(c.src), Vip: svcPinAddr(lbVPCFrontend), Vport: htons(lbVPCPort)}
			syn := func(pin overlaySvcFwdVal) overlaySvcFwdVal {
				t.Helper()
				svcPinPut(t, coll, "svc_vips", &svc, &row)
				svcPinPut(t, coll, "svc_fwd", &fwd, &pin)
				if ret, _ := svcPinRun(t, coll, prog, svcPinFrame(c.src, lbVPCFrontend, lbVPCCliPort, lbVPCPort, svcPinSyn)); ret == lbVPCActShot {
					t.Error("dropped")
				}
				return svcPinFwd(t, coll, fwd)
			}
			for i, be := range row.Be {
				pin := overlaySvcFwdVal{Backend: be.Ip, Tport: be.Port}
				if got := syn(pin); got != pin {
					t.Errorf("slot %d: moved to %v", i, got.Backend)
				}
				rev := overlaySvcRevKey{Net: c.net, Proto: unix.IPPROTO_TCP, Pad: c.pad, Cport: htons(lbVPCCliPort),
					Backend: be.Ip, Client: svcPinAddr(c.client), Tport: be.Port}
				if got := svcPinRev(t, coll, rev).Vip; got != svcPinAddr(lbVPCFrontend) {
					t.Errorf("slot %d: replies as %v", i, got)
				}
			}
			// The same pod on a port the Service no longer targets.
			if got := syn(overlaySvcFwdVal{Backend: row.Be[3].Ip, Tport: htons(9)}); got.Tport != htons(lbVPCTarget) {
				t.Errorf("kept target port %d", htons(got.Tport))
			}
			// Affinity sends every new connection of a client to one backend.
			row.Flags |= affinity
			seen := map[overlayAddr128]bool{}
			for _, be := range row.Be {
				seen[syn(overlaySvcFwdVal{Backend: be.Ip, Tport: be.Port}).Backend] = true
			}
			if len(seen) != 1 {
				t.Errorf("one client on %d backends", len(seen))
			}
		})
	}
}

// The backend's node learns the frontend from the packet, over a real tunnel device:
// a test run carries no tunnel metadata.
func TestLBDsrRecordsTheFrontendOfANewConnection(t *testing.T) {
	const vni = 1
	coll := lbVPCLoad(t)
	// The thread changes namespaces, so it is not handed back to the runtime.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("new network namespace: %v", err)
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	lo, err := netlink.LinkByName("lo")
	must("lo", err)
	must("lo up", netlink.LinkSetUp(lo))
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	if err := netlink.LinkAdd(&netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Name: "gnv0", HardwareAddr: mac}, Dport: 6081, FlowBased: true}); err != nil {
		t.Skipf("geneve device: %v", err)
	}
	gnv, err := netlink.LinkByName("gnv0")
	must("geneve device", err)
	must("geneve up", netlink.LinkSetUp(gnv))
	svcPinPut(t, coll, "params", cfgVNI, uint32(vni))
	svcPinPut(t, coll, "lb_prog", uint32(1), uint32(coll.Programs["cozyplane_lb_dsr"].FD()))
	l, err := link.AttachTCX(link.TCXOptions{Interface: gnv.Attrs().Index, Program: coll.Programs["cozyplane_from_overlay"], Attach: ebpf.AttachTCXIngress})
	if err != nil {
		t.Skipf("attach: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	must("socket", err)
	t.Cleanup(func() { _ = unix.Close(sock) })
	// send delivers a segment that another node's lb_ingress addressed to the pod.
	send := func(cport uint16, vip net.IP, flags byte) {
		t.Helper()
		h := []byte{6, 0, 0x65, 0x58, 0, 0, vni, 0, 0xc0, 0xfe, 2, 5}
		v := svcPinAddr(vip)
		h = append(h, v.B[:]...)
		h = binary.BigEndian.AppendUint16(h, lbVPCPort)
		h = append(h, 0, 0)
		h = append(h, svcPinFrame(lbVPCClient, svcPinNewPod, cport, lbVPCTarget, flags)...)
		must("send", unix.Sendto(sock, h, 0, &unix.SockaddrInet4{Port: 6081, Addr: [4]byte{127, 0, 0, 1}}))
	}
	key := func(cport uint16) overlaySvcRevKey {
		return overlaySvcRevKey{Proto: unix.IPPROTO_TCP, Cport: htons(cport), Client: svcPinAddr(lbVPCClient),
			Backend: svcPinAddr(svcPinNewPod), Tport: htons(lbVPCTarget)}
	}
	// frontend waits for the packets sent so far: a marker flow follows them.
	marker := uint16(50000)
	frontend := func() overlayAddr128 {
		t.Helper()
		marker++
		send(marker, lbVPCFrontend, svcPinSyn)
		k := key(marker)
		var v overlaySvcRevVal
		for end := time.Now().Add(5 * time.Second); coll.Maps["svc_rev"].Lookup(&k, &v) != nil; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the tunnel delivers nothing")
			}
		}
		return svcPinRev(t, coll, key(lbVPCCliPort)).Vip
	}

	send(lbVPCCliPort, svcPinOldVIP, svcPinSyn)
	if got := frontend(); got != svcPinAddr(svcPinOldVIP) {
		t.Fatalf("first connection answers as %v", got)
	}
	send(lbVPCCliPort, lbVPCFrontend, svcPinAck)
	if got := frontend(); got != svcPinAddr(svcPinOldVIP) {
		t.Errorf("a packet that opens nothing changed the frontend to %v", got)
	}
	send(lbVPCCliPort, lbVPCFrontend, svcPinSyn)
	if got := frontend(); got != svcPinAddr(lbVPCFrontend) {
		t.Errorf("second connection answers as %v, want %s", got, lbVPCFrontend)
	}
}
