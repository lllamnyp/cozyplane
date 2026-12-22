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
	"fmt"
	"net"

	"github.com/cilium/ebpf"
)

// SGMaxPerPort mirrors SG_MAX_PER_PORT in bpf/overlay.c.
const SGMaxPerPort = len(overlaySgIds{}.Id)

// sgCidrFixed mirrors SG_CIDR_FIXED in bpf/overlay.c.
const sgCidrFixed = 96

// SGMember is a Port's datapath membership: its VPC IP and its groups, ascending and at most SGMaxPerPort.
type SGMember struct {
	Net    uint32
	IP     net.IP
	Groups []uint16
}

// SGRule admits SrcGroup (an id in SrcNet) to Group on (Proto, Port); Port 0 is any port.
type SGRule struct {
	Net      uint32
	SrcNet   uint32
	Group    uint16
	SrcGroup uint16
	Proto    uint8
	Port     uint16 // host order; stored network order
}

// SGEgress lets Group (an id in SrcNet) send to DstGroup (an id in DstNet) on (Proto, Port); Port 0 is any port.
type SGEgress struct {
	SrcNet   uint32
	DstNet   uint32
	Group    uint16
	DstGroup uint16
	Proto    uint8
	Port     uint16 // host order; stored network order
}

// SGCidr admits the addresses of CIDR to or from Group on (Proto, Port); Port 0 is any port.
type SGCidr struct {
	Net   uint32
	Group uint16
	Proto uint8
	Port  uint16 // host order; stored network order
	CIDR  *net.IPNet
}

// SyncSGMembers makes sg_members exactly members.
func (m *Manager) SyncSGMembers(members []SGMember) error {
	want := map[overlayLocalKey]overlaySgIds{}
	for _, mem := range members {
		if len(mem.Groups) == 0 {
			continue
		}
		if len(mem.Groups) > SGMaxPerPort {
			return fmt.Errorf("sg member %s: %d groups, at most %d", mem.IP, len(mem.Groups), SGMaxPerPort)
		}
		ip, err := addr128(mem.IP)
		if err != nil {
			return fmt.Errorf("sg member IP: %w", err)
		}
		var ids overlaySgIds
		copy(ids.Id[:], mem.Groups)
		want[overlayLocalKey{Net: mem.Net, Ip: ip}] = ids
	}
	return syncMap(m.objs.SgMembers, want)
}

// sgCidrKey is the LPM key of e; a v4 range is stored in NAT64 form.
func sgCidrKey(e SGCidr) (overlaySgCidrKey, error) {
	ones, _ := e.CIDR.Mask.Size()
	ip := e.CIDR.IP
	prefix := uint32(ones)
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		prefix += 96
	}
	a, err := addr128(ip)
	if err != nil {
		return overlaySgCidrKey{}, fmt.Errorf("cidr %q: %w", e.CIDR, err)
	}
	return overlaySgCidrKey{
		Prefixlen: sgCidrFixed + prefix,
		Net:       e.Net,
		Group:     e.Group,
		Port:      htons(e.Port),
		Proto:     uint16(e.Proto),
		Addr:      a,
	}, nil
}

func syncSGCidr(mp *ebpf.Map, entries []SGCidr) error {
	want := map[overlaySgCidrKey]uint8{}
	for _, e := range entries {
		if e.CIDR == nil {
			continue
		}
		key, err := sgCidrKey(e)
		if err != nil {
			return err
		}
		want[key] = 1
	}
	return syncMap(mp, want)
}

// SyncSGCidr makes sg_cidr exactly entries.
func (m *Manager) SyncSGCidr(entries []SGCidr) error {
	return syncSGCidr(m.objs.SgCidr, entries)
}

// SyncSGEgressCidr makes sg_egress_cidr exactly entries.
func (m *Manager) SyncSGEgressCidr(entries []SGCidr) error {
	return syncSGCidr(m.objs.SgEgressCidr, entries)
}

// SyncSGRules makes sg_rules exactly rules.
func (m *Manager) SyncSGRules(rules []SGRule) error {
	want := map[overlaySgRuleKey]uint8{}
	for _, r := range rules {
		want[overlaySgRuleKey{Net: r.Net, SrcNet: r.SrcNet, Group: r.Group, SrcGroup: r.SrcGroup, Port: htons(r.Port), Proto: r.Proto}] = 1
	}
	return syncMap(m.objs.SgRules, want)
}

// SyncSGEgress makes sg_egress exactly rules.
func (m *Manager) SyncSGEgress(rules []SGEgress) error {
	want := map[overlaySgEgressKey]uint8{}
	for _, r := range rules {
		want[overlaySgEgressKey{SrcNet: r.SrcNet, DstNet: r.DstNet, Group: r.Group, DstGroup: r.DstGroup, Port: htons(r.Port), Proto: r.Proto}] = 1
	}
	return syncMap(m.objs.SgEgress, want)
}

// syncMap makes a hash map exactly `want` (prune stale, put desired).
func syncMap[K, V comparable](mp *ebpf.Map, want map[K]V) error {
	var key K
	var val V
	var stale []K
	it := mp.Iterate()
	for it.Next(&key, &val) {
		if _, ok := want[key]; !ok {
			k := key
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("iterate map: %w", err)
	}
	for _, k := range stale {
		if err := mp.Delete(&k); err != nil && !isNotExist(err) {
			return err
		}
	}
	for k, v := range want {
		if err := mp.Put(&k, &v); err != nil {
			return fmt.Errorf("put map entry: %w", err)
		}
	}
	return nil
}

// EnsureSGDrop seeds a zeroed per-CPU sg_drops entry for a net, so count_sg_drop
// (which only increments) has an entry to bump — the same agent-seeded pattern
// as EnsureVPCCounter.
func (m *Manager) EnsureSGDrop(net uint32) error {
	if net == 0 {
		return nil
	}
	var existing []uint64
	if err := m.objs.SgDrops.Lookup(net, &existing); err == nil {
		return nil
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("possible CPUs: %w", err)
	}
	zero := make([]uint64, ncpu)
	if err := m.objs.SgDrops.Put(net, zero); err != nil {
		return fmt.Errorf("seed sg_drops for net %d: %w", net, err)
	}
	return nil
}

// SGDrops returns the per-net policy-drop totals (summed across CPUs).
func (m *Manager) SGDrops() (map[uint32]uint64, error) {
	out := map[uint32]uint64{}
	var net uint32
	var perCPU []uint64
	it := m.objs.SgDrops.Iterate()
	for it.Next(&net, &perCPU) {
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		out[net] = sum
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate sg_drops: %w", err)
	}
	return out, nil
}
