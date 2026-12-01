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
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// VLAN-backed VPCs (docs/vlan-vpc.md). The agent realizes the link of every
// bound ProviderNetwork selecting its node (EnsureVLANLink, ProgramVLANNet);
// the CNI records each local VLAN Port in vlan_fdb and in the link's unicast
// filter (SetVLANPort).

// vlanLinkAliasPrefix marks a subinterface the agent created, so a restarted
// agent removes only its own links and never one an operator configured.
const vlanLinkAliasPrefix = "cozyplane:providernetwork="

// VLANLink is a provider network's link as realized on this node.
type VLANLink struct {
	Ifindex       int
	ParentIfindex int
	Name          string
	VID           int
	// MTU is the link's MTU once realized.
	MTU int
	// Shared is true when the node itself uses the link: an untagged parent,
	// or a subinterface that carries addresses of its own. The agent then
	// leaves the link's sysctls alone, and from_uplink hands a frame the VLAN
	// arm does not claim to the ordinary uplink logic.
	Shared bool
}

// VLANLinkName is the subinterface name for parent.vid, shortened when it
// would not fit IFNAMSIZ (15 bytes).
func VLANLinkName(parent string, parentIndex, vid int) string {
	if n := fmt.Sprintf("%s.%d", parent, vid); len(n) <= 15 {
		return n
	}
	return fmt.Sprintf("cpv%d.%d", parentIndex, vid)
}

// vlanLinkSysctls keep the node off a segment it does not own: no IPv6 (so no
// DAD, no router solicitation, no SLAAC address), no ARP replies, no RA
// processing (docs/vlan-vpc.md §5.1). Applied to a dedicated subinterface only.
func vlanLinkSysctls(name string) map[string]string {
	return map[string]string{
		"net/ipv6/conf/" + name + "/disable_ipv6": "1",
		"net/ipv6/conf/" + name + "/accept_ra":    "0",
		"net/ipv4/conf/" + name + "/arp_ignore":   "8",
	}
}

// EnsureVLANLink realizes a provider network's link: the parent itself when
// vid is 0 (untagged), otherwise an 8021q subinterface it creates if absent,
// brought up without addresses. from_uplink is attached at the link's ingress.
// owner names the ProviderNetwork and is recorded on a created subinterface.
func (m *Manager) EnsureVLANLink(owner, parent string, vid, mtu int) (VLANLink, error) {
	pl, err := netlink.LinkByName(parent)
	if err != nil {
		return VLANLink{}, fmt.Errorf("parent interface %q: %w", parent, err)
	}
	pidx := pl.Attrs().Index
	out := VLANLink{ParentIfindex: pidx, VID: vid}

	if vid == 0 {
		out.Ifindex, out.Name, out.Shared, out.MTU = pidx, parent, true, pl.Attrs().MTU
		if pl.Attrs().Flags&net.FlagUp == 0 {
			if err := netlink.LinkSetUp(pl); err != nil {
				return VLANLink{}, fmt.Errorf("set %s up: %w", parent, err)
			}
		}
	} else {
		name := VLANLinkName(parent, pidx, vid)
		l, err := netlink.LinkByName(name)
		if err == nil {
			v, ok := l.(*netlink.Vlan)
			if !ok || v.ParentIndex != pidx || v.VlanId != vid {
				return VLANLink{}, fmt.Errorf("interface %s exists and is not VLAN %d on %s", name, vid, parent)
			}
		} else {
			la := netlink.NewLinkAttrs()
			la.Name = name
			la.ParentIndex = pidx
			if mtu > 0 {
				la.MTU = mtu
			}
			if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: la, VlanId: vid, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}); err != nil && !isExist(err) {
				return VLANLink{}, fmt.Errorf("create %s: %w", name, err)
			}
			if l, err = netlink.LinkByName(name); err != nil {
				return VLANLink{}, fmt.Errorf("look up %s: %w", name, err)
			}
			if err := netlink.LinkSetAlias(l, vlanLinkAliasPrefix+owner); err != nil {
				return VLANLink{}, fmt.Errorf("mark %s: %w", name, err)
			}
		}
		out.Ifindex, out.Name = l.Attrs().Index, name
		shared, err := hasHostAddress(l)
		if err != nil {
			return VLANLink{}, err
		}
		out.Shared = shared
		if !shared {
			// Before the link goes up, or the kernel has already sent a
			// router solicitation and started DAD on the segment.
			for k, v := range vlanLinkSysctls(name) {
				if err := WriteProcSys(k, v); err != nil {
					return VLANLink{}, fmt.Errorf("sysctl %s: %w", k, err)
				}
			}
		}
		out.MTU = l.Attrs().MTU
		if mtu > 0 && l.Attrs().MTU != mtu {
			if err := netlink.LinkSetMTU(l, mtu); err != nil {
				return VLANLink{}, fmt.Errorf("set %s mtu %d: %w", name, mtu, err)
			}
			out.MTU = mtu
		}
		if err := netlink.LinkSetUp(l); err != nil {
			return VLANLink{}, fmt.Errorf("set %s up: %w", name, err)
		}
	}

	// The floating machinery attaches from_uplink to links too; ensureTCX is
	// not safe against a concurrent caller on the same hook (see floatMu).
	m.floatMu.Lock()
	defer m.floatMu.Unlock()
	if err := AttachIngress(out.Ifindex, m.objs.CozyplaneFromUplink); err != nil {
		return VLANLink{}, fmt.Errorf("attach from_uplink to %s: %w", out.Name, err)
	}
	return out, nil
}

// hasHostAddress reports whether the node has an address of its own on l (a
// link-local v6 address does not count: the kernel adds one to every link).
func hasHostAddress(l netlink.Link) (bool, error) {
	addrs, err := addrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return false, fmt.Errorf("list addresses of %s: %w", l.Attrs().Name, err)
	}
	for _, a := range addrs {
		if !a.IP.IsLinkLocalUnicast() {
			return true, nil
		}
	}
	return false, nil
}

// RemoveVLANLink deletes a subinterface the agent created for owner. A link it
// did not create (an untagged parent, an operator's subinterface) is left in
// place: from_uplink on it is inert once ProgramVLANNet's entries are gone.
func RemoveVLANLink(owner string, ifindex int) error {
	l, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return nil // already gone
	}
	if l.Attrs().Alias != vlanLinkAliasPrefix+owner {
		return nil
	}
	if err := netlink.LinkDel(l); err != nil {
		return fmt.Errorf("delete %s: %w", l.Attrs().Name, err)
	}
	return nil
}

// OwnedVLANLinks returns the subinterfaces the agent created, by owner.
func OwnedVLANLinks() (map[string]int, error) {
	links, err := linkList()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	out := map[string]int{}
	for _, l := range links {
		if owner, ok := strings.CutPrefix(l.Attrs().Alias, vlanLinkAliasPrefix); ok {
			out[owner] = l.Attrs().Index
		}
	}
	return out, nil
}

// ProgramVLANNet publishes a realized link for net: vlan_nets, vlan_links and,
// for a tagged link, the parent guard in vlan_vids.
func (m *Manager) ProgramVLANNet(net_ uint32, l VLANLink, mtu int) error {
	if err := m.objs.VlanNets.Put(net_, overlayVlanNetVal{Ifindex: uint32(l.Ifindex), Mtu: uint32(mtu)}); err != nil {
		return fmt.Errorf("set vlan_nets[%d]: %w", net_, err)
	}
	var flags uint32
	if l.Shared {
		flags |= vlanLinkFlagShared
	}
	if err := m.objs.VlanLinks.Put(uint32(l.Ifindex), overlayVlanLinkVal{Net: net_, Flags: flags}); err != nil {
		return fmt.Errorf("set vlan_links[%d]: %w", l.Ifindex, err)
	}
	if l.VID != 0 {
		k := overlayVlanVidKey{Ifindex: uint32(l.ParentIfindex), Vid: uint32(l.VID)}
		if err := m.objs.VlanVids.Put(k, net_); err != nil {
			return fmt.Errorf("set vlan_vids[%d/%d]: %w", l.ParentIfindex, l.VID, err)
		}
	}
	return nil
}

// vlanLinkFlagShared mirrors VLAN_LINK_F_SHARED in bpf/overlay.c.
const vlanLinkFlagShared = 1

// vlanFdbFlagStaged mirrors VLAN_FDB_STAGED in bpf/overlay.c.
const vlanFdbFlagStaged = 1

// VLANNets returns net -> link ifindex for every realized VLAN net.
func (m *Manager) VLANNets() (map[uint32]int, error) {
	out := map[uint32]int{}
	var (
		k uint32
		v overlayVlanNetVal
	)
	it := m.objs.VlanNets.Iterate()
	for it.Next(&k, &v) {
		out[k] = int(v.Ifindex)
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate vlan_nets: %w", err)
	}
	return out, nil
}

// UnprogramVLANNet removes everything ProgramVLANNet and the CNI wrote for net:
// its Ports' vlan_fdb entries (and their unicast filter entries on the link)
// first, then the link. Afterwards the net's Ports are isolated at both hooks
// (docs/vlan-vpc.md §4.2, revocation); the Ports themselves are kept.
func (m *Manager) UnprogramVLANNet(net_ uint32) error {
	var nv overlayVlanNetVal
	if err := m.objs.VlanNets.Lookup(net_, &nv); err != nil {
		if isNotExist(err) {
			return nil
		}
		return fmt.Errorf("look up vlan_nets[%d]: %w", net_, err)
	}
	// Isolate first: from_pod's VLAN arm drops a Port's frames once the net
	// is gone, so nothing leaves while the rest is torn down.
	if err := m.objs.VlanNets.Delete(net_); err != nil && !isNotExist(err) {
		return fmt.Errorf("del vlan_nets[%d]: %w", net_, err)
	}
	var errs []error
	if err := m.objs.VlanLinks.Delete(nv.Ifindex); err != nil && !isNotExist(err) {
		errs = append(errs, fmt.Errorf("del vlan_links[%d]: %w", nv.Ifindex, err))
	}
	var (
		vk     overlayVlanVidKey
		vnet   uint32
		vstale []overlayVlanVidKey
	)
	vit := m.objs.VlanVids.Iterate()
	for vit.Next(&vk, &vnet) {
		if vnet == net_ {
			vstale = append(vstale, vk)
		}
	}
	for _, k := range vstale {
		if err := m.objs.VlanVids.Delete(k); err != nil && !isNotExist(err) {
			errs = append(errs, fmt.Errorf("del vlan_vids: %w", err))
		}
	}
	var (
		fk     overlayVlanFdbKey
		fv     overlayVlanFdbVal
		fstale []overlayVlanFdbKey
	)
	fit := m.objs.VlanFdb.Iterate()
	for fit.Next(&fk, &fv) {
		if fk.Net == net_ {
			fstale = append(fstale, fk)
		}
	}
	for _, k := range fstale {
		_ = DelUnicastFilter(int(nv.Ifindex), net.HardwareAddr(k.Mac[:]))
		if err := m.objs.VlanFdb.Delete(k); err != nil && !isNotExist(err) {
			errs = append(errs, fmt.Errorf("del vlan_fdb: %w", err))
		}
	}
	if err := m.objs.VlanFlood.Delete(net_); err != nil && !isNotExist(err) {
		errs = append(errs, fmt.Errorf("del vlan_flood[%d]: %w", net_, err))
	}
	return errors.Join(errs...)
}

// VLANNetOf returns the link carrying net on this node, read from the pinned
// map (the CNI's view). ok is false when the net is not realized here.
func VLANNetOf(net_ uint32) (ifindex, mtu int, ok bool, err error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinRoot, "vlan_nets"), nil)
	if err != nil {
		return 0, 0, false, fmt.Errorf("open pinned vlan_nets map: %w", err)
	}
	defer m.Close()
	var v overlayVlanNetVal
	if err := m.Lookup(net_, &v); err != nil {
		if isNotExist(err) {
			return 0, 0, false, nil
		}
		return 0, 0, false, fmt.Errorf("look up vlan_nets[%d]: %w", net_, err)
	}
	return int(v.Ifindex), int(v.Mtu), true, nil
}

func vlanFdbKey(net_ uint32, mac net.HardwareAddr) (overlayVlanFdbKey, error) {
	if len(mac) != 6 {
		return overlayVlanFdbKey{}, fmt.Errorf("MAC %q is not 6 bytes", mac)
	}
	k := overlayVlanFdbKey{Net: net_}
	copy(k.Mac[:], mac)
	return k, nil
}

// SetVLANPort records a local VLAN Port in vlan_fdb: its host veth, its pinned
// address and whether it is a staged migration target. Pinned-map access, so
// both the CNI and the agent can call it.
func SetVLANPort(net_ uint32, mac net.HardwareAddr, ip net.IP, vethIfindex int, staged bool) error {
	k, err := vlanFdbKey(net_, mac)
	if err != nil {
		return err
	}
	a, err := addr128(ip)
	if err != nil {
		return err
	}
	v := overlayVlanFdbVal{Ifindex: uint32(vethIfindex), Ip: a}
	if staged {
		v.Flags |= vlanFdbFlagStaged
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinRoot, "vlan_fdb"), nil)
	if err != nil {
		return fmt.Errorf("open pinned vlan_fdb map: %w", err)
	}
	defer m.Close()
	if err := m.Put(k, &v); err != nil {
		return fmt.Errorf("set vlan_fdb: %w", err)
	}
	return nil
}

// DelVLANPort removes a Port from vlan_fdb, but only while the entry still
// names vethIfindex: a later ADD on another veth for the same MAC (a restart,
// a migration back) must not lose its entry to the old veth's DEL. Zero
// removes unconditionally. It reports whether an entry was removed.
func DelVLANPort(net_ uint32, mac net.HardwareAddr, vethIfindex int) (bool, error) {
	k, err := vlanFdbKey(net_, mac)
	if err != nil {
		return false, err
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinRoot, "vlan_fdb"), nil)
	if err != nil {
		return false, fmt.Errorf("open pinned vlan_fdb map: %w", err)
	}
	defer m.Close()
	if vethIfindex != 0 {
		var v overlayVlanFdbVal
		if err := m.Lookup(k, &v); err != nil {
			if isNotExist(err) {
				return false, nil
			}
			return false, fmt.Errorf("look up vlan_fdb: %w", err)
		}
		if int(v.Ifindex) != vethIfindex {
			return false, nil
		}
	}
	if err := m.Delete(k); err != nil {
		if isNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("del vlan_fdb: %w", err)
	}
	return true, nil
}

// VethRecord is a host veth's rebuild record (its alias).
type VethRecord struct {
	Net  uint32
	VLAN bool
	IPs  []net.IP
	MAC  net.HardwareAddr
}

// VethRecordOf reads a host veth's rebuild record; ok is false without one.
func VethRecordOf(l netlink.Link) (VethRecord, bool) {
	rawNet, ips, mac, ok := parseVethAlias(l.Attrs().Alias)
	if !ok {
		return VethRecord{}, false
	}
	return VethRecord{Net: PortNet(rawNet), VLAN: rawNet&PortVLANFlag != 0, IPs: ips, MAC: mac}, true
}

// AddUnicastFilter adds mac to the link's unicast address filter, so the NIC
// accepts frames for a VM without going promiscuous: the mechanism macvlan
// uses. The kernel syncs a subinterface's list to its parent and falls back
// to promiscuous mode when the NIC's filter is full.
func AddUnicastFilter(ifindex int, mac net.HardwareAddr) error {
	l, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return fmt.Errorf("link %d: %w", ifindex, err)
	}
	if macEqual(l.Attrs().HardwareAddr, mac) {
		return nil // the link's own address passes the filter already
	}
	err = netlink.NeighAdd(&netlink.Neigh{
		LinkIndex:    ifindex,
		Family:       unix.AF_BRIDGE,
		State:        netlink.NUD_PERMANENT,
		Flags:        netlink.NTF_SELF,
		HardwareAddr: mac,
	})
	if err != nil && !isExist(err) {
		return fmt.Errorf("add %s to the unicast filter of %s: %w", mac, l.Attrs().Name, err)
	}
	return nil
}

// DelUnicastFilter removes mac from the link's unicast address filter.
func DelUnicastFilter(ifindex int, mac net.HardwareAddr) error {
	l, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return nil // the link is gone, and its filter with it
	}
	if macEqual(l.Attrs().HardwareAddr, mac) {
		return nil
	}
	err = netlink.NeighDel(&netlink.Neigh{
		LinkIndex:    ifindex,
		Family:       unix.AF_BRIDGE,
		State:        netlink.NUD_PERMANENT,
		Flags:        netlink.NTF_SELF,
		HardwareAddr: mac,
	})
	if err != nil && !isNotExist(err) {
		return fmt.Errorf("remove %s from the unicast filter of %s: %w", mac, l.Attrs().Name, err)
	}
	return nil
}

// SyncVLANPorts (re)programs vlan_fdb and the link's unicast filter for every
// local Port of a VLAN net, from the veths' rebuild records: after the net is
// realized (a Port that came up first gets its entries now) and after an
// agent restart. A Port without a locals entry is a staged migration target.
func SyncVLANPorts(net_ uint32, linkIfindex int) (int, error) {
	veths, err := ListLocalPortVeths()
	if err != nil {
		return 0, err
	}
	var (
		n    int
		errs []error
	)
	for _, v := range veths {
		if v.Net != net_ || !v.VLAN || len(v.IPs) == 0 {
			continue
		}
		_, _, local, err := GetLocal(net_, v.IPs[0])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := SetVLANPort(net_, v.MAC, v.IPs[0], v.Ifindex, !local); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := AddUnicastFilter(linkIfindex, v.MAC); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// VLANFloodMax is the bound on local Ports of one VLAN net on one node: the
// size of a vlan_flood copy list. Mirrors VLAN_FLOOD_MAX in bpf/overlay.c.
const VLANFloodMax = 64

// vlanFloodLock serializes read-modify-write of vlan_flood between concurrent
// CNI invocations and the agent: kubelet runs ADDs for different pods at once,
// and a lost update would leave a Port out of every broadcast.
const vlanFloodLock = "/run/cozyplane/vlan-flood.lock"

func withVLANFloodLock(fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(vlanFloodLock), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(vlanFloodLock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", vlanFloodLock, err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("lock %s: %w", vlanFloodLock, err)
	}
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()
	return fn()
}

func openVLANFlood() (*ebpf.Map, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinRoot, "vlan_flood"), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned vlan_flood map: %w", err)
	}
	return m, nil
}

func readFlood(m *ebpf.Map, net_ uint32) ([]int, error) {
	var v overlayVlanFloodVal
	if err := m.Lookup(net_, &v); err != nil {
		if isNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("look up vlan_flood[%d]: %w", net_, err)
	}
	out := make([]int, 0, v.N)
	for i := 0; i < int(v.N) && i < VLANFloodMax; i++ {
		out = append(out, int(v.Ifindex[i]))
	}
	return out, nil
}

func writeFlood(m *ebpf.Map, net_ uint32, members []int) error {
	if len(members) == 0 {
		if err := m.Delete(net_); err != nil && !isNotExist(err) {
			return fmt.Errorf("del vlan_flood[%d]: %w", net_, err)
		}
		return nil
	}
	if len(members) > VLANFloodMax {
		return fmt.Errorf("%d Ports of net %d on this node exceed the bound of %d", len(members), net_, VLANFloodMax)
	}
	var v overlayVlanFloodVal
	v.N = uint32(len(members))
	for i, idx := range members {
		v.Ifindex[i] = uint32(idx)
	}
	if err := m.Put(net_, &v); err != nil {
		return fmt.Errorf("set vlan_flood[%d]: %w", net_, err)
	}
	return nil
}

// VLANFloodCount returns how many local Ports of net are on the copy list.
func VLANFloodCount(net_ uint32) (int, error) {
	m, err := openVLANFlood()
	if err != nil {
		return 0, err
	}
	defer m.Close()
	members, err := readFlood(m, net_)
	return len(members), err
}

// AddVLANFloodPort puts a Port's veth on its net's copy list (CNI ADD).
func AddVLANFloodPort(net_ uint32, ifindex int) error {
	return withVLANFloodLock(func() error {
		m, err := openVLANFlood()
		if err != nil {
			return err
		}
		defer m.Close()
		members, err := readFlood(m, net_)
		if err != nil {
			return err
		}
		if slices.Contains(members, ifindex) {
			return nil
		}
		return writeFlood(m, net_, append(members, ifindex))
	})
}

// DelVLANFloodPort takes a veth off its net's copy list (CNI DEL).
func DelVLANFloodPort(net_ uint32, ifindex int) error {
	return withVLANFloodLock(func() error {
		m, err := openVLANFlood()
		if err != nil {
			return err
		}
		defer m.Close()
		members, err := readFlood(m, net_)
		if err != nil {
			return err
		}
		kept := slices.DeleteFunc(members, func(i int) bool { return i == ifindex })
		return writeFlood(m, net_, kept)
	})
}

// SyncVLANFlood makes net's copy list exactly the local VLAN Ports the veth
// records name (the agent's periodic pass, authoritative over the CNI's
// incremental writes). Ports beyond the bound are left out and reported.
func SyncVLANFlood(net_ uint32) (dropped int, err error) {
	veths, err := ListLocalPortVeths()
	if err != nil {
		return 0, err
	}
	var members []int
	for _, v := range veths {
		if v.Net == net_ && v.VLAN {
			members = append(members, v.Ifindex)
		}
	}
	slices.Sort(members)
	if len(members) > VLANFloodMax {
		dropped = len(members) - VLANFloodMax
		members = members[:VLANFloodMax]
	}
	return dropped, withVLANFloodLock(func() error {
		m, err := openVLANFlood()
		if err != nil {
			return err
		}
		defer m.Close()
		return writeFlood(m, net_, members)
	})
}

// SetVLANPortStaged re-marks the local VLAN Port that owns (net, ip) at live
// migration cutover (docs/vlan-vpc.md §6): unstaged on the node the guest now
// lives on, staged on the one it left. The source keeps a staged entry rather
// than none, so a guest that resumes there after a failed migration can still
// announce itself through the anti-spoofing checks. Returns false when no
// local VLAN Port owns the address (the node never hosted it).
func SetVLANPortStaged(net_ uint32, ip net.IP, staged bool) (bool, error) {
	links, err := linkList()
	if err != nil {
		return false, fmt.Errorf("list links: %w", err)
	}
	for _, l := range links {
		name := l.Attrs().Name
		if !strings.HasPrefix(name, podVethPrefix) {
			continue
		}
		rec, ok := VethRecordOf(l)
		if !ok || !rec.VLAN || rec.Net != net_ {
			continue
		}
		for _, aip := range rec.IPs {
			if aip.Equal(ip) {
				return true, SetVLANPort(net_, rec.MAC, ip, l.Attrs().Index, staged)
			}
		}
	}
	return false, nil
}
