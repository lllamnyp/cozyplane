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
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

type vpcDNSFamily struct {
	name                                    string
	cidr                                    string // covers the resolver address, as a VPC from before the reservation may
	pod, fabric, node, resolver, clusterDNS net.IP
}

var vpcDNSFamilies = []vpcDNSFamily{
	{
		name:       "v4",
		cidr:       "169.254.0.0/16",
		pod:        net.ParseIP("169.254.10.5").To4(),
		fabric:     net.ParseIP("10.244.1.9").To4(),
		node:       net.ParseIP("192.0.2.11").To4(),
		resolver:   net.ParseIP("169.254.169.253").To4(),
		clusterDNS: net.ParseIP("10.96.0.10").To4(),
	},
	{
		name:       "v6",
		cidr:       "fd00::/8",
		pod:        net.ParseIP("fd00:10::5"),
		fabric:     net.ParseIP("2001:db8:244::9"),
		node:       net.ParseIP("2001:db8::11"),
		resolver:   net.ParseIP("fd43:5a50:4c4e::53"),
		clusterDNS: net.ParseIP("2001:db8:96::a"),
	},
}

// vpcDNSSum is the ones' complement sum of b, folded; a buffer that includes a valid checksum gives 0xffff.
func vpcDNSSum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// vpcDNSSegment is the pseudo-header, transport header and payload of a frame from floatSGPacket.
func vpcDNSSegment(frame []byte) []byte {
	ip := frame[14:]
	if binary.BigEndian.Uint16(frame[12:]) == unix.ETH_P_IP {
		return append(append(append([]byte{}, ip[12:20]...), 0, ip[9], 0, 20), ip[20:40]...)
	}
	return append(append(append([]byte{}, ip[8:40]...), 0, 0, 0, 20, 0, 0, 0, ip[6]), ip[40:60]...)
}

// vpcDNSPacket is a frame with valid checksums.
func vpcDNSPacket(src, dst net.IP, proto byte, sport, dport uint16) []byte {
	f := floatSGPacket(floatSGFamily{client: src, public: dst}, proto, tcpSYN, sport, dport)
	l4 := f[14+40:]
	if dst.To4() != nil {
		binary.BigEndian.PutUint16(f[14+10:], ^vpcDNSSum(f[14:34]))
		l4 = f[14+20:]
	}
	csum := 16
	if proto == unix.IPPROTO_UDP {
		csum = 6
	}
	binary.BigEndian.PutUint16(l4[csum:], ^vpcDNSSum(vpcDNSSegment(f)))
	return f
}

// checkVPCDNSPacket compares the addresses and ports of a frame and verifies its checksums.
func checkVPCDNSPacket(t *testing.T, got []byte, src, dst net.IP, sport, dport uint16) {
	t.Helper()
	var gotSrc, gotDst net.IP
	var l4 []byte
	if dst.To4() != nil {
		gotSrc, gotDst, l4 = net.IP(got[26:30]), net.IP(got[30:34]), got[34:]
		if sum := vpcDNSSum(got[14:34]); sum != 0xffff {
			t.Errorf("IPv4 header checksum is wrong: %#x", sum)
		}
	} else {
		gotSrc, gotDst, l4 = net.IP(got[22:38]), net.IP(got[38:54]), got[54:]
	}
	if !gotSrc.Equal(src) || !gotDst.Equal(dst) {
		t.Errorf("packet %s -> %s, want %s -> %s", gotSrc, gotDst, src, dst)
	}
	if s, d := binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:]); s != sport || d != dport {
		t.Errorf("ports %d -> %d, want %d -> %d", s, d, sport, dport)
	}
	if sum := vpcDNSSum(vpcDNSSegment(got)); sum != 0xffff {
		t.Errorf("transport checksum is wrong: %#x", sum)
	}
}

// vpcDNSLoad is a node with one VPC pod behind the loopback device.
func vpcDNSLoad(t *testing.T, f vpcDNSFamily) *ebpf.Collection {
	t.Helper()
	coll := lbVPCLoad(t)
	network, err := lpmKey(lbVPCNet, f.cidr)
	if err != nil {
		t.Fatal(err)
	}
	pod, _ := addr128(f.pod)
	fabric, _ := addr128(f.fabric)
	node, _ := addr128(f.node)
	clusterDNS, _ := addr128(f.clusterDNS)
	fam := uint32(1)
	if f.node.To4() != nil {
		fam = 0
	}
	type row struct {
		table      string
		key, value any
	}
	rows := []row{
		{"params", cfgResolverPort, uint32(ResolverPort)},
		{"params", cfgVPCResolverPort, uint32(VPCResolverPort)},
		{"ports", uint32(1), uint32(lbVPCNet)},
		{"networks", &network, uint32(lbVPCNet)},
		{"locals", &overlayLocalKey{Net: lbVPCNet, Ip: pod}, &overlayEndpoint{Ifindex: 1, Mac: lbVPCPodMAC}},
		{"bridges", &fabric, &overlayBridgeEp{Net: lbVPCNet, VpcIp: pod}},
		{"fabric_of", &overlayLocalKey{Net: lbVPCNet, Ip: pod}, &fabric},
		{"dns_ips", fam, &clusterDNS},
	}
	if fam == 0 {
		rows = append(rows, row{"params", cfgNodeIP, binary.NativeEndian.Uint32(f.node)})
	} else {
		rows = append(rows, row{"node_ip6", uint32(0), &node})
	}
	for _, r := range rows {
		if err := coll.Maps[r.table].Put(r.key, r.value); err != nil {
			t.Fatalf("%s: %v", r.table, err)
		}
	}
	return coll
}

func vpcDNSRun(t *testing.T, coll *ebpf.Collection, prog string, frame []byte) (uint32, []byte) {
	t.Helper()
	opts := &ebpf.RunOptions{
		Data:    frame,
		DataOut: make([]byte, 256),
		Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
	}
	ret, err := coll.Programs[prog].Run(opts)
	if err != nil {
		t.Fatalf("%s: %v", prog, err)
	}
	return ret, opts.DataOut
}

// A query to the resolver address reaches the node's resolver under the pod's
// fabric address, and the answer comes back from the address the pod asked.
func TestVPCResolverAddress(t *testing.T) {
	const ok, sport = 0, 40000
	for _, f := range vpcDNSFamilies {
		for _, proto := range []struct {
			name string
			num  byte
		}{{"udp", unix.IPPROTO_UDP}, {"tcp", unix.IPPROTO_TCP}} {
			t.Run(f.name+"/"+proto.name, func(t *testing.T) {
				coll := vpcDNSLoad(t, f)
				ret, out := vpcDNSRun(t, coll, "cozyplane_from_pod", vpcDNSPacket(f.pod, f.resolver, proto.num, sport, 53))
				if ret != ok {
					t.Fatalf("query: verdict %d, want %d", ret, ok)
				}
				checkVPCDNSPacket(t, out, f.fabric, f.node, sport, VPCResolverPort)

				ret, out = vpcDNSRun(t, coll, "cozyplane_to_pod", vpcDNSPacket(f.node, f.fabric, proto.num, VPCResolverPort, sport))
				if ret != ok {
					t.Fatalf("answer: verdict %d, want %d", ret, ok)
				}
				checkVPCDNSPacket(t, out, f.resolver, f.pod, 53, sport)
			})
		}
	}
}

// Interception of the cluster DNS address keeps working beside the resolver address, from the same source port too.
func TestClusterDNSBesideVPCResolver(t *testing.T) {
	const ok, sport = 0, 40000
	for _, f := range vpcDNSFamilies {
		t.Run(f.name, func(t *testing.T) {
			coll := vpcDNSLoad(t, f)
			for _, q := range []struct {
				addr net.IP
				port uint16
			}{{f.clusterDNS, ResolverPort}, {f.resolver, VPCResolverPort}} {
				ret, out := vpcDNSRun(t, coll, "cozyplane_from_pod", vpcDNSPacket(f.pod, q.addr, unix.IPPROTO_UDP, sport, 53))
				if ret != ok {
					t.Fatalf("query to %s: verdict %d, want %d", q.addr, ret, ok)
				}
				checkVPCDNSPacket(t, out, f.fabric, f.node, sport, q.port)
			}
			for _, q := range []struct {
				addr net.IP
				port uint16
			}{{f.clusterDNS, ResolverPort}, {f.resolver, VPCResolverPort}} {
				ret, out := vpcDNSRun(t, coll, "cozyplane_to_pod", vpcDNSPacket(f.node, f.fabric, unix.IPPROTO_UDP, q.port, sport))
				if ret != ok {
					t.Fatalf("answer from %s: verdict %d, want %d", q.addr, ret, ok)
				}
				checkVPCDNSPacket(t, out, q.addr, f.pod, 53, sport)
			}
		})
	}
}

// Whatever is not a query the node can answer is dropped rather than routed out of the VPC.
func TestVPCResolverAddressDropsTheRest(t *testing.T) {
	const ok, shot = 0, 2
	for _, f := range vpcDNSFamilies {
		pod, _ := addr128(f.pod)
		fabricOf := &overlayLocalKey{Net: lbVPCNet, Ip: pod}
		for _, c := range []struct {
			name  string
			setup func(*ebpf.Collection) error
			proto byte
			dport uint16
			want  uint32
		}{
			{"another port", nil, unix.IPPROTO_TCP, 80, shot},
			{"another protocol", nil, unix.IPPROTO_ICMP, 53, shot},
			{"an interface with no fabric address", func(c *ebpf.Collection) error {
				return c.Maps["fabric_of"].Delete(fabricOf)
			}, unix.IPPROTO_UDP, 53, shot},
			{"no resolver on the node", func(c *ebpf.Collection) error {
				return c.Maps["params"].Put(cfgVPCResolverPort, uint32(0))
			}, unix.IPPROTO_UDP, 53, shot},
			{"a default-network pod is not touched", func(c *ebpf.Collection) error {
				return c.Maps["ports"].Put(uint32(1), uint32(0))
			}, unix.IPPROTO_UDP, 53, ok},
		} {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				coll := vpcDNSLoad(t, f)
				if c.setup != nil {
					if err := c.setup(coll); err != nil {
						t.Fatal(err)
					}
				}
				in := vpcDNSPacket(f.pod, f.resolver, c.proto, 40000, c.dport)
				ret, out := vpcDNSRun(t, coll, "cozyplane_from_pod", in)
				if ret != c.want {
					t.Errorf("verdict %d, want %d", ret, c.want)
				}
				if c.want == ok && !bytes.Equal(in, out) {
					t.Error("the packet was changed")
				}
			})
		}
	}
}
