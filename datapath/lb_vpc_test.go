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

// These tests run cozyplane_lb_ingress from the compiled object through
// BPF_PROG_TEST_RUN. They need root and skip without it.

const (
	lbVPCActShot     = 2
	lbVPCActRedirect = 7

	lbVPCNet     = 7
	lbVPCFlagVia = 16 // SVC_F_LB_VIA
	lbVPCPort    = 80
	lbVPCTarget  = 8080
	lbVPCCliPort = 40000
)

var (
	lbVPCFrontend = net.ParseIP("198.51.100.7").To4()
	lbVPCClient   = net.ParseIP("203.0.113.10").To4()
	lbVPCFabric   = net.ParseIP("10.244.1.5").To4()
	lbVPCAddr     = net.ParseIP("10.10.0.5").To4()
	lbVPCPodMAC   = [6]byte{0x02, 0, 0, 0, 0, 0xb1}
)

// lbVPCSkb is the prefix of struct __sk_buff that BPF_PROG_TEST_RUN accepts.
type lbVPCSkb struct {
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

// lbVPCLoad loads the datapath unpinned, with a LoadBalancer frontend whose only
// backend is a VPC pod's fabric address, bridged to its VPC address.
func lbVPCLoad(t *testing.T) *ebpf.Collection {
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
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("load datapath: %v", err)
		}
		t.Fatalf("load datapath: %+v", err)
	}
	t.Cleanup(coll.Close)

	frontend, _ := addr128(lbVPCFrontend)
	fabric, _ := addr128(lbVPCFabric)
	vpcAddr, _ := addr128(lbVPCAddr)

	row := overlaySvcVal{N: 1}
	row.Be[0].Ip = fabric
	row.Be[0].Port = htons(lbVPCTarget)
	key := overlaySvcKey{Vip: frontend, Proto: unix.IPPROTO_TCP, Port: htons(lbVPCPort)}
	if err := coll.Maps["svc_vips"].Put(&key, &row); err != nil {
		t.Fatalf("svc_vips: %v", err)
	}
	bridge := overlayBridgeEp{Net: lbVPCNet, VpcIp: vpcAddr}
	if err := coll.Maps["bridges"].Put(&fabric, &bridge); err != nil {
		t.Fatalf("bridges: %v", err)
	}
	return coll
}

// lbVPCAdmit opens the VPC to LoadBalancer ingress.
func lbVPCAdmit(t *testing.T, coll *ebpf.Collection) {
	t.Helper()
	if err := coll.Maps["vpc_ingress"].Put(uint32(lbVPCNet), uint8(1)); err != nil {
		t.Fatalf("vpc_ingress: %v", err)
	}
}

// lbVPCHost puts the VPC pod on this node, behind the loopback device.
func lbVPCHost(t *testing.T, coll *ebpf.Collection) {
	t.Helper()
	vpcAddr, _ := addr128(lbVPCAddr)
	key := overlayLocalKey{Net: lbVPCNet, Ip: vpcAddr}
	ep := overlayEndpoint{Ifindex: 1, Mac: lbVPCPodMAC}
	if err := coll.Maps["locals"].Put(&key, &ep); err != nil {
		t.Fatalf("locals: %v", err)
	}
}

// lbVPCSyn is the client's TCP SYN to the frontend.
func lbVPCSyn() []byte {
	f := make([]byte, 14+20+20)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0xc1})
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], 40)
	ip[8] = 64
	ip[9] = unix.IPPROTO_TCP
	copy(ip[12:16], lbVPCClient)
	copy(ip[16:20], lbVPCFrontend)
	tcp := f[34:]
	binary.BigEndian.PutUint16(tcp[0:], lbVPCCliPort)
	binary.BigEndian.PutUint16(tcp[2:], lbVPCPort)
	tcp[12] = 5 << 4
	tcp[13] = 0x02 // SYN
	return f
}

// lbVPCRun runs lb_ingress on the SYN and returns the verdict and the frame.
func lbVPCRun(t *testing.T, coll *ebpf.Collection) (uint32, []byte) {
	t.Helper()
	prog := coll.Programs["cozyplane_lb_ingress"]
	if prog == nil {
		t.Fatal("cozyplane_lb_ingress is not in the object")
	}
	opts := ebpf.RunOptions{
		Data:    lbVPCSyn(),
		DataOut: make([]byte, 256),
		Context: lbVPCSkb{Ifindex: 1, IngressIfindex: 1},
	}
	ret, err := prog.Run(&opts)
	if err != nil {
		t.Fatalf("test run: %v", err)
	}
	return ret, opts.DataOut
}

// lbVPCPinned reports whether lb_ingress left reply state for the flow.
func lbVPCPinned(t *testing.T, coll *ebpf.Collection) bool {
	t.Helper()
	client, _ := addr128(lbVPCClient)
	vpcAddr, _ := addr128(lbVPCAddr)
	key := overlaySvcRevKey{
		Proto:   unix.IPPROTO_TCP,
		Cport:   htons(lbVPCCliPort),
		Backend: vpcAddr,
		Client:  client,
		Tport:   htons(lbVPCTarget),
	}
	var val overlaySvcRevVal
	err := coll.Maps["svc_rev"].Lookup(&key, &val)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("svc_rev: %v", err)
	}
	return err == nil
}

func TestLBIngressDeliversToLocalVPCBackend(t *testing.T) {
	coll := lbVPCLoad(t)
	lbVPCAdmit(t, coll)
	lbVPCHost(t, coll)

	ret, out := lbVPCRun(t, coll)
	if ret != lbVPCActRedirect {
		t.Fatalf("verdict %d, want redirect (%d) into the pod's veth", ret, lbVPCActRedirect)
	}
	if got := net.IP(out[30:34]); !got.Equal(lbVPCAddr) {
		t.Errorf("destination %s, want the VPC address %s", got, lbVPCAddr)
	}
	if got := binary.BigEndian.Uint16(out[36:]); got != lbVPCTarget {
		t.Errorf("destination port %d, want %d", got, lbVPCTarget)
	}
	if got := net.IP(out[26:30]); !got.Equal(lbVPCClient) {
		t.Errorf("source %s, want the client %s untouched", got, lbVPCClient)
	}
	if !lbVPCPinned(t, coll) {
		t.Error("no reply state for a delivered flow")
	}
}

func TestLBIngressRefusesVPCWithoutIngress(t *testing.T) {
	coll := lbVPCLoad(t)
	lbVPCHost(t, coll)

	if ret, _ := lbVPCRun(t, coll); ret != lbVPCActShot {
		t.Fatalf("verdict %d, want drop (%d): the VPC's gateway admits no LoadBalancer ingress", ret, lbVPCActShot)
	}
}

// A VPC backend whose bridge entry outlives its local entry is a VM that has
// just migrated away: the frontend row still names the source pod.
func TestLBIngressDropsForVPCBackendThatLeftTheNode(t *testing.T) {
	coll := lbVPCLoad(t)
	lbVPCAdmit(t, coll)

	ret, out := lbVPCRun(t, coll)
	if ret != lbVPCActShot {
		t.Errorf("verdict %d, want drop (%d): the packet must not reach the host stack", ret, lbVPCActShot)
	}
	if got := net.IP(out[30:34]); !got.Equal(lbVPCFrontend) {
		t.Errorf("destination rewritten to %s on a packet that is not delivered", got)
	}
	if lbVPCPinned(t, coll) {
		t.Error("reply state pinned for a flow that was not delivered")
	}
}

// lbVPCFwdKey is the flow pin's key for the SYN of lbVPCSyn.
func lbVPCFwdKey() overlaySvcFwdKey {
	client, _ := addr128(lbVPCClient)
	frontend, _ := addr128(lbVPCFrontend)
	return overlaySvcFwdKey{
		Proto:  unix.IPPROTO_TCP,
		Cport:  htons(lbVPCCliPort),
		Client: client,
		Vip:    frontend,
		Vport:  htons(lbVPCPort),
	}
}

func TestLBIngressSelectsAgainWhenThePinnedBackendIsGone(t *testing.T) {
	coll := lbVPCLoad(t)
	lbVPCAdmit(t, coll)
	lbVPCHost(t, coll)

	gone, _ := addr128(net.ParseIP("10.244.9.9"))
	key := lbVPCFwdKey()
	if err := coll.Maps["svc_fwd"].Put(&key, &overlaySvcFwdVal{Backend: gone, Tport: htons(lbVPCTarget)}); err != nil {
		t.Fatalf("svc_fwd: %v", err)
	}

	// A packet of the established connection: a SYN would select at once.
	mid := svcPinFrame(lbVPCClient, lbVPCFrontend, lbVPCCliPort, lbVPCPort, svcPinAck)
	if ret, _ := svcPinRun(t, coll, "cozyplane_lb_ingress", mid); ret != lbVPCActShot {
		t.Errorf("first packet: verdict %d, want drop (%d)", ret, lbVPCActShot)
	}
	var pin overlaySvcFwdVal
	if err := coll.Maps["svc_fwd"].Lookup(&key, &pin); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("the pin to the vanished backend is still there (err %v)", err)
	}
	if ret, _ := lbVPCRun(t, coll); ret != lbVPCActRedirect {
		t.Errorf("second packet: verdict %d, want delivery (%d)", ret, lbVPCActRedirect)
	}
	fabric, _ := addr128(lbVPCFabric)
	if err := coll.Maps["svc_fwd"].Lookup(&key, &pin); err != nil || pin.Backend != fabric {
		t.Errorf("pin after selecting again = %+v (err %v), want the row's backend", pin, err)
	}
}

// A new connection does not pay a packet for the backend the previous one went to.
func TestLBIngressDeliversTheFirstSynWhenThePinnedBackendIsGone(t *testing.T) {
	coll := lbVPCLoad(t)
	lbVPCAdmit(t, coll)
	lbVPCHost(t, coll)
	key := lbVPCFwdKey()
	gone := overlaySvcFwdVal{Backend: svcPinAddr(net.ParseIP("10.244.9.9")), Tport: htons(lbVPCTarget)}
	svcPinPut(t, coll, "svc_fwd", &key, &gone)
	if ret, _ := lbVPCRun(t, coll); ret != lbVPCActRedirect {
		t.Errorf("verdict %d, want delivery (%d)", ret, lbVPCActRedirect)
	}
}

// A remote backend under SVC_F_LB_VIA is forwarded, and the receiving node keeps the arrival link for the reply.
func TestLBIngressForwardsToRemoteBackend(t *testing.T) {
	coll := lbVPCLoad(t)

	frontend, _ := addr128(lbVPCFrontend)
	client, _ := addr128(lbVPCClient)
	remote, _ := addr128(net.ParseIP("10.244.2.9"))
	row := overlaySvcVal{N: 1, Flags: lbVPCFlagVia}
	row.Be[0].Ip = remote
	row.Be[0].Port = htons(lbVPCTarget)
	svc := overlaySvcKey{Vip: frontend, Proto: unix.IPPROTO_TCP, Port: htons(lbVPCPort)}
	if err := coll.Maps["svc_vips"].Put(&svc, &row); err != nil {
		t.Fatalf("svc_vips: %v", err)
	}
	node := overlayLpmKey{Prefixlen: 32 + 128, Addr: remote}
	if err := coll.Maps["remotes"].Put(&node, uint32(0xac120003)); err != nil {
		t.Fatalf("remotes: %v", err)
	}
	if err := coll.Maps["params"].Put(cfgGeneveIfindex, uint32(1)); err != nil {
		t.Fatalf("params: %v", err)
	}

	ret, out := lbVPCRun(t, coll)
	if ret != lbVPCActRedirect {
		t.Fatalf("verdict %d, want a redirect to the overlay (%d)", ret, lbVPCActRedirect)
	}
	if got := net.IP(out[26:30]); !got.Equal(lbVPCClient) {
		t.Errorf("source rewritten to %s, want the client's address kept", got)
	}
	if got := net.IP(out[30:34]); !got.Equal(net.ParseIP("10.244.2.9")) {
		t.Errorf("destination %s, want the backend", got)
	}
	key := overlaySvcRevKey{
		Proto:   unix.IPPROTO_TCP,
		Cport:   htons(lbVPCCliPort),
		Backend: frontend,
		Client:  client,
		Tport:   htons(lbVPCPort),
	}
	var val overlaySvcRevVal
	if err := coll.Maps["svc_rev"].Lookup(&key, &val); err != nil {
		t.Fatalf("no arrival-link state for the reply: %v", err)
	}
	if val.Lb != 3 || val.Ifindex != 1 {
		t.Errorf("arrival-link state = %+v, want lb 3 on link 1", val)
	}
}
