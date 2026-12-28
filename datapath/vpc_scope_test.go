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
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// A VPC may cover addresses the default network uses. From a pod of the VPC they
// name the VPC's endpoints or nothing: never the default network's pod or node.
func TestVPCPodReachesNoDefaultNetworkAddress(t *testing.T) {
	const (
		ok, shot, redirect = 0, 2, 7 // TC_ACT_*

		otherNet = lbVPCNet + 1
		device   = 1 // loopback, standing in for every veth
	)
	for _, tc := range []struct {
		name string
		// The VPC's range covers all four; only pod and neighbour are in it.
		cidr                           string
		pod, neighbour, unused, fabric net.IP
	}{
		{
			name:      "v4",
			cidr:      "10.0.0.0/8",
			pod:       net.ParseIP("10.10.0.5").To4(),
			neighbour: net.ParseIP("10.10.0.6").To4(),
			unused:    net.ParseIP("10.96.0.10").To4(),
			fabric:    net.ParseIP("10.244.1.9").To4(),
		},
		{
			name:      "v6",
			cidr:      "fd00::/8",
			pod:       net.ParseIP("fd00:10::5"),
			neighbour: net.ParseIP("fd00:10::6"),
			unused:    net.ParseIP("fd00:96::a"),
			fabric:    net.ParseIP("fd00:244::9"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coll := lbVPCLoad(t)
			network, err := lpmKey(lbVPCNet, tc.cidr)
			if err != nil {
				t.Fatal(err)
			}
			pod, _ := addr128(tc.pod)
			neighbour, _ := addr128(tc.neighbour)
			fabric, _ := addr128(tc.fabric)
			ep := overlayEndpoint{Ifindex: device, Mac: lbVPCPodMAC}
			for _, row := range []struct {
				table      string
				key, value any
			}{
				{"networks", &network, uint32(lbVPCNet)},
				{"locals", &overlayLocalKey{Net: lbVPCNet, Ip: pod}, &ep},
				{"locals", &overlayLocalKey{Net: lbVPCNet, Ip: neighbour}, &ep},
				// Another tenant's pod on this node, by its fabric address.
				{"bridges", &fabric, &overlayBridgeEp{Net: otherNet, VpcIp: pod}},
				{"locals", &overlayLocalKey{Net: otherNet, Ip: pod}, &ep},
			} {
				if err := coll.Maps[row.table].Put(row.key, row.value); err != nil {
					t.Fatalf("%s: %v", row.table, err)
				}
			}

			send := func(srcnet uint32, dst net.IP) uint32 {
				t.Helper()
				if err := coll.Maps["ports"].Put(uint32(device), srcnet); err != nil {
					t.Fatalf("ports: %v", err)
				}
				ret, err := coll.Programs["cozyplane_from_pod"].Run(&ebpf.RunOptions{
					Data:    floatSGPacket(floatSGFamily{client: tc.pod, public: dst}, unix.IPPROTO_TCP, tcpSYN, 40000, 80),
					DataOut: make([]byte, 256),
					Context: lbVPCSkb{Ifindex: device, IngressIfindex: device},
				})
				if err != nil {
					t.Fatalf("test run: %v", err)
				}
				return ret
			}

			for _, c := range []struct {
				name   string
				srcnet uint32
				dst    net.IP
				want   uint32
			}{
				{"VPC pod to its neighbour", lbVPCNet, tc.neighbour, redirect},
				{"VPC pod to an address no endpoint has", lbVPCNet, tc.unused, shot},
				{"VPC pod to another tenant's fabric address", lbVPCNet, tc.fabric, shot},
				{"default-network pod to an off-node address", 0, tc.unused, ok},
				{"default-network pod to a fabric address", 0, tc.fabric, redirect},
			} {
				if got := send(c.srcnet, c.dst); got != c.want {
					t.Errorf("%s: verdict %d, want %d", c.name, got, c.want)
				}
			}
		})
	}
}
