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
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// These tests run cozyplane_to_pod on packets addressed to a floating IP whose
// pod is in a SecurityGroup that admits TCP port 80 only. They need root and
// skip without it.

const (
	floatSGActOK   = 0
	floatSGActShot = 2

	floatSGGroup = 5

	tcpSYN = 0x02
	tcpACK = 0x10
)

type floatSGFamily struct {
	name                string
	public, client, vpc net.IP
}

var floatSGFamilies = []floatSGFamily{
	{
		name:   "v4",
		public: net.ParseIP("198.51.100.9").To4(),
		client: net.ParseIP("203.0.113.10").To4(),
		vpc:    net.ParseIP("10.10.0.5").To4(),
	},
	{
		name:   "v6",
		public: net.ParseIP("2001:db8:1::9"),
		client: net.ParseIP("2001:db8:2::10"),
		vpc:    net.ParseIP("fd00:10::5"),
	},
}

// floatSGLoad loads the datapath with the floating IP and its grouped pod.
func floatSGLoad(t *testing.T, f floatSGFamily) *ebpf.Collection {
	t.Helper()
	coll := lbVPCLoad(t)

	public, _ := addr128(f.public)
	vpc, _ := addr128(f.vpc)
	if err := coll.Maps["floating"].Put(&public, &overlayBridgeEp{Net: lbVPCNet, VpcIp: vpc}); err != nil {
		t.Fatalf("floating: %v", err)
	}
	member := overlayLocalKey{Net: lbVPCNet, Ip: vpc}
	if err := coll.Maps["sg_members"].Put(&member, &overlaySgIds{Id: [16]uint16{floatSGGroup}}); err != nil {
		t.Fatalf("sg_members: %v", err)
	}
	rule := overlaySgCidrKey{
		Prefixlen: 96, // net, group, port and proto exact, any address
		Net:       lbVPCNet,
		Group:     floatSGGroup,
		Port:      htons(80),
		Proto:     unix.IPPROTO_TCP,
	}
	if err := coll.Maps["sg_cidr"].Put(&rule, uint8(1)); err != nil {
		t.Fatalf("sg_cidr: %v", err)
	}
	return coll
}

// floatSGPacket is a packet from the client to the floating IP.
func floatSGPacket(f floatSGFamily, proto, tcpFlags byte, sport, dport uint16) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	if proto == unix.IPPROTO_TCP {
		l4[12] = 5 << 4
		l4[13] = tcpFlags
	} else {
		binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	}

	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(eth[6:12], []byte{0x02, 0, 0, 0, 0, 0xc1})

	var ip []byte
	if f.public.To4() != nil {
		binary.BigEndian.PutUint16(eth[12:], unix.ETH_P_IP)
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(l4)))
		ip[8] = 64
		ip[9] = proto
		copy(ip[12:16], f.client)
		copy(ip[16:20], f.public)
	} else {
		binary.BigEndian.PutUint16(eth[12:], unix.ETH_P_IPV6)
		ip = make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
		ip[6] = proto
		ip[7] = 64
		copy(ip[8:24], f.client)
		copy(ip[24:40], f.public)
	}
	return append(append(eth, ip...), l4...)
}

// The group's ingress rules decide who may open a connection to the pod. The
// replies to a connection the pod opened itself come back to an ephemeral port
// no rule names, and they pass.
func TestFloatingSecurityGroupGatesNewConnections(t *testing.T) {
	for _, f := range floatSGFamilies {
		t.Run(f.name, func(t *testing.T) {
			coll := floatSGLoad(t, f)
			prog := coll.Programs["cozyplane_to_pod"]
			if prog == nil {
				t.Fatal("cozyplane_to_pod is not in the object")
			}
			for _, tc := range []struct {
				name         string
				proto, flags byte
				sport, dport uint16
				want         uint32
			}{
				{"a new connection to an admitted port", unix.IPPROTO_TCP, tcpSYN, 40000, 80, floatSGActOK},
				{"a new connection to another port", unix.IPPROTO_TCP, tcpSYN, 40000, 443, floatSGActShot},
				{"the SYN-ACK of the pod's own connection", unix.IPPROTO_TCP, tcpSYN | tcpACK, 443, 40000, floatSGActOK},
				{"data of the pod's own connection", unix.IPPROTO_TCP, tcpACK, 443, 40000, floatSGActOK},
				{"a datagram that answers nothing", unix.IPPROTO_UDP, 0, 53, 40000, floatSGActShot},
			} {
				opts := ebpf.RunOptions{
					Data:    floatSGPacket(f, tc.proto, tc.flags, tc.sport, tc.dport),
					DataOut: make([]byte, 256),
					Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
				}
				ret, err := prog.Run(&opts)
				if err != nil {
					t.Fatalf("%s: test run: %v", tc.name, err)
				}
				if ret != tc.want {
					t.Errorf("%s: verdict %d, want %d", tc.name, ret, tc.want)
				}
				if ret != floatSGActOK {
					continue
				}
				dst := opts.DataOut[30:34]
				if f.public.To4() == nil {
					dst = opts.DataOut[38:54]
				}
				if got := net.IP(dst); !got.Equal(f.vpc) {
					t.Errorf("%s: delivered to %s, want the pod's VPC address %s", tc.name, got, f.vpc)
				}
			}
		})
	}
}

// floatSGQuery sends a datagram from the pod out of its floating IP and returns
// the verdict of cozyplane_vpc_egress.
func floatSGQuery(t *testing.T, coll *ebpf.Collection, f floatSGFamily, sport, dport uint16) uint32 {
	t.Helper()
	prog := coll.Programs["cozyplane_vpc_egress"]
	if prog == nil {
		t.Fatal("cozyplane_vpc_egress is not in the object")
	}
	const (
		table    = 1
		internet = 4 // RT_INTERNET
		uplink   = 2 // CFG_UPLINK_IFINDEX
	)
	public, _ := addr128(f.public)
	vpc, _ := addr128(f.vpc)
	pod := overlayLocalKey{Net: lbVPCNet, Ip: vpc}
	for name, row := range map[string][2]any{
		"ports":           {uint32(1), uint32(lbVPCNet)},
		"port_rt":         {&pod, uint32(table)},
		"vpc_routes":      {&overlayLpmKey{Prefixlen: 32, ScopeNet: table}, &overlayRtVal{Kind: internet}},
		"floating_egress": {&pod, &public},
		"params":          {uint32(uplink), uint32(1)},
		"sg_egress_cidr": {&overlaySgCidrKey{
			Prefixlen: 96, Net: lbVPCNet, Group: floatSGGroup, Port: htons(53), Proto: unix.IPPROTO_UDP,
		}, uint8(1)},
	} {
		if err := coll.Maps[name].Put(row[0], row[1]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	out := f
	out.client, out.public = f.vpc, f.client
	ret, err := prog.Run(&ebpf.RunOptions{
		Data:    floatSGPacket(out, unix.IPPROTO_UDP, 0, sport, dport),
		DataOut: make([]byte, 256),
		Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
	})
	if err != nil {
		t.Fatalf("query: test run: %v", err)
	}
	return ret
}

// UDP has no SYN to gate on: the answer to a datagram the pod sent passes by the
// pin that datagram left, and nothing else does.
func TestFloatingSecurityGroupAdmitsUDPReplies(t *testing.T) {
	const redirect = 7 // TC_ACT_REDIRECT
	for _, f := range floatSGFamilies {
		t.Run(f.name, func(t *testing.T) {
			coll := floatSGLoad(t, f)
			deliver := func(from net.IP, sport, dport uint16) uint32 {
				t.Helper()
				in := f
				in.client = from
				ret, err := coll.Programs["cozyplane_to_pod"].Run(&ebpf.RunOptions{
					Data:    floatSGPacket(in, unix.IPPROTO_UDP, 0, sport, dport),
					DataOut: make([]byte, 256),
					Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
				})
				if err != nil {
					t.Fatalf("test run: %v", err)
				}
				return ret
			}

			if got := deliver(f.client, 53, 40000); got != floatSGActShot {
				t.Errorf("a datagram before the query: verdict %d, want %d", got, floatSGActShot)
			}
			if got := floatSGQuery(t, coll, f, 40000, 53); got != redirect {
				t.Fatalf("the query: verdict %d, want %d", got, redirect)
			}
			if got := floatSGQuery(t, coll, f, 40001, 123); got != floatSGActShot {
				t.Errorf("a query no egress rule admits: verdict %d, want %d", got, floatSGActShot)
			}

			stranger := append(net.IP{}, f.client...)
			stranger[len(stranger)-1]++
			for _, tc := range []struct {
				name         string
				from         net.IP
				sport, dport uint16
				want         uint32
			}{
				{"the answer", f.client, 53, 40000, floatSGActOK},
				{"another address", stranger, 53, 40000, floatSGActShot},
				{"another port of the peer", f.client, 54, 40000, floatSGActShot},
				{"another port of the pod", f.client, 53, 40002, floatSGActShot},
				{"the answer to a denied query", f.client, 123, 40001, floatSGActShot},
			} {
				if got := deliver(tc.from, tc.sport, tc.dport); got != tc.want {
					t.Errorf("%s: verdict %d, want %d", tc.name, got, tc.want)
				}
			}

			var (
				key  overlayFloatCtKey
				sent uint64
				pins int
			)
			pin := coll.Maps["float_ct"]
			for it := pin.Iterate(); it.Next(&key, &sent); {
				pins++
			}
			if pins != 1 {
				t.Fatalf("%d pins, want 1", pins)
			}
			// 180 seconds earlier; wraps on a host that booted since, as the check does.
			if err := pin.Put(&key, sent-180*uint64(time.Second)); err != nil {
				t.Fatalf("float_ct: %v", err)
			}
			if got := deliver(f.client, 53, 40000); got != floatSGActShot {
				t.Errorf("an answer after the pin expired: verdict %d, want %d", got, floatSGActShot)
			}
		})
	}
}

// A fragment carries no flags the gate can read (or no L4 header at all), so a
// grouped pod gets none. A TCP SYN split this way must not reach a port no rule
// admits, and an admitted port does not take fragments either.
func TestFloatingSecurityGroupDropsFragments(t *testing.T) {
	const moreFragments = 0x2000
	f := floatSGFamilies[0] // floating_forward6 drops a fragment by its next header
	coll := floatSGLoad(t, f)
	prog := coll.Programs["cozyplane_to_pod"]
	if prog == nil {
		t.Fatal("cozyplane_to_pod is not in the object")
	}
	for _, dport := range []uint16{443, 80} {
		whole := floatSGPacket(f, unix.IPPROTO_TCP, tcpSYN, 40000, dport)
		// The TCP header split at its eighth byte: the first fragment has the
		// ports, the second one the flags.
		const l4 = 14 + 20
		first := append([]byte{}, whole[:l4+8]...)
		binary.BigEndian.PutUint16(first[14+6:], moreFragments)
		second := append(append([]byte{}, whole[:l4]...), whole[l4+8:]...)
		binary.BigEndian.PutUint16(second[14+6:], 1) // in units of eight bytes

		for name, pkt := range map[string][]byte{"first": first, "second": second} {
			binary.BigEndian.PutUint16(pkt[14+2:], uint16(len(pkt)-14))
			ret, err := prog.Run(&ebpf.RunOptions{
				Data:    pkt,
				DataOut: make([]byte, 256),
				Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
			})
			if err != nil {
				t.Fatalf("port %d, the %s fragment: test run: %v", dport, name, err)
			}
			if ret != floatSGActShot {
				t.Errorf("port %d, the %s fragment: verdict %d, want %d", dport, name, ret, floatSGActShot)
			}
		}
	}
}
