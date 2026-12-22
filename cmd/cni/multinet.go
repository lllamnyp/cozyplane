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

package main

// Secondary interfaces: docs/secondary-interfaces.md.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/containernetworking/cni/pkg/skel"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdnclientset "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned"
)

// The Network Plumbing Working Group's multi-network annotations: the request, and the report this plugin writes back.
const (
	networksAnnotation      = "k8s.v1.cni.cncf.io/networks"
	networkStatusAnnotation = "k8s.v1.cni.cncf.io/network-status"
)

// networkSelection is one element of the networks annotation; name and namespace are read as a VPC reference.
type networkSelection struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Interface string `json:"interface,omitempty"`
	MAC       string `json:"mac,omitempty"`
}

// networkStatus is one element of the network-status annotation.
type networkStatus struct {
	Name      string   `json:"name"`
	Interface string   `json:"interface"`
	IPs       []string `json:"ips,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	Default   bool     `json:"default,omitempty"`
}

// secondaryAttachment is one secondary interface, resolved and authorized but not yet attached.
type secondaryAttachment struct {
	sel   networkSelection
	vpc   *sdnv1alpha1.VPC
	claim *sdnv1alpha1.PortClaim
	mac   net.HardwareAddr
}

// parseNetworkSelections reads a networks annotation value, in its "[ns/]name[@interface]" list or JSON form, and fills in each element's namespace and interface name.
func parseNetworkSelections(value, podNS string) ([]networkSelection, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	var sels []networkSelection
	if strings.HasPrefix(value, "[") {
		dec := json.NewDecoder(bytes.NewReader([]byte(value)))
		// A field this plugin does not serve (ips, default-route, ...) must fail, not be dropped silently.
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sels); err != nil {
			return nil, err
		}
	} else {
		for _, item := range strings.Split(value, ",") {
			var sel networkSelection
			item = strings.TrimSpace(item)
			item, sel.Interface, _ = strings.Cut(item, "@")
			if ns, name, ok := strings.Cut(item, "/"); ok {
				sel.Namespace, sel.Name = ns, name
			} else {
				sel.Name = item
			}
			sels = append(sels, sel)
		}
	}
	if len(sels) > datapath.MaxSecondaryVeths {
		return nil, fmt.Errorf("%d networks requested, at most %d are supported", len(sels), datapath.MaxSecondaryVeths)
	}
	seen := map[string]bool{}
	for i := range sels {
		sel := &sels[i]
		if sel.Name == "" || strings.Contains(sel.Name, "/") {
			return nil, fmt.Errorf("element %d: invalid network name %q", i, sel.Name)
		}
		sel.Namespace = cmp.Or(sel.Namespace, podNS)
		sel.Interface = cmp.Or(sel.Interface, fmt.Sprintf("net%d", i+1))
		if err := validSecondaryIfName(sel.Interface); err != nil {
			return nil, fmt.Errorf("network %s/%s: %w", sel.Namespace, sel.Name, err)
		}
		if seen[sel.Interface] {
			return nil, fmt.Errorf("interface %q is requested twice", sel.Interface)
		}
		seen[sel.Interface] = true
		if sel.MAC != "" {
			if _, err := net.ParseMAC(sel.MAC); err != nil {
				return nil, fmt.Errorf("network %s/%s: %w", sel.Namespace, sel.Name, err)
			}
		}
	}
	return sels, nil
}

// validSecondaryIfName rejects an interface name the kernel would refuse or that belongs to the primary interface or a gateway leg.
func validSecondaryIfName(name string) error {
	if len(name) > 15 || strings.ContainsAny(name, "/: \t\n") || name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	if name == contVethName || name == gwVethName || name == "lo" {
		return fmt.Errorf("interface name %q is reserved", name)
	}
	return nil
}

// resolveSecondaries authorizes each selection's VPC, refuses a repeated or overlapping VPC, and matches the pod's secondary PortClaims; primaryName is empty on the default network.
func resolveSecondaries(ctx context.Context, client sdnclientset.Interface, sels []networkSelection, podNS, primaryNS, primaryName, claimNames string) ([]secondaryAttachment, error) {
	type attached struct {
		ref   string
		cidrs []string
	}
	var all []attached
	if primaryName != "" {
		vpc, err := client.SdnV1alpha1().VPCs(primaryNS).Get(ctx, primaryName, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("get vpc %s/%s: %w", primaryNS, primaryName, err)
		}
		all = append(all, attached{primaryNS + "/" + primaryName, vpc.Spec.CIDRs})
	}

	secs := make([]secondaryAttachment, 0, len(sels))
	for _, sel := range sels {
		ref := sel.Namespace + "/" + sel.Name
		if err := requireVPCBinding(ctx, client, podNS, sel.Namespace, sel.Name); err != nil {
			return nil, fmt.Errorf("interface %s: %w", sel.Interface, err)
		}
		vpc, err := client.SdnV1alpha1().VPCs(sel.Namespace).Get(ctx, sel.Name, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("interface %s: get vpc %s: %w", sel.Interface, ref, err)
		}
		if vpc.Status.VNI == 0 {
			return nil, fmt.Errorf("interface %s: vpc %s is not ready (no VNI assigned yet)", sel.Interface, ref)
		}
		if len(vpc.Spec.CIDRs) == 0 {
			return nil, fmt.Errorf("interface %s: vpc %s has no CIDR", sel.Interface, ref)
		}
		for _, other := range all {
			if other.ref == ref {
				return nil, fmt.Errorf("interface %s: the pod already attaches to VPC %s; a pod joins a VPC through one interface", sel.Interface, ref)
			}
			if sdnv1alpha1.CIDRsOverlap(other.cidrs, vpc.Spec.CIDRs) {
				return nil, fmt.Errorf("interface %s: VPC %s overlaps VPC %s, which the pod also attaches to", sel.Interface, ref, other.ref)
			}
		}
		all = append(all, attached{ref, vpc.Spec.CIDRs})
		sec := secondaryAttachment{sel: sel, vpc: vpc}
		if sel.MAC != "" {
			sec.mac, _ = net.ParseMAC(sel.MAC)
		}
		secs = append(secs, sec)
	}

	for _, name := range sdnv1alpha1.SecondaryPortClaims(claimNames) {
		claim, err := getPortClaim(ctx, client, podNS, name)
		if err != nil {
			return nil, err
		}
		if claim.Spec.ParentRef != nil {
			return nil, fmt.Errorf("PortClaim %s/%s is a secondary address; a pod lists the PortClaim of the interface, not of its secondary addresses", podNS, name)
		}
		sec := claimedSecondary(secs, claim)
		if sec == nil {
			return nil, fmt.Errorf("PortClaim %s/%s, listed in %s, is for no secondary network of the pod", podNS, name, sdnv1alpha1.AnnotationPortClaims)
		}
		if sec.claim != nil {
			return nil, fmt.Errorf("PortClaims %s and %s are both for VPC %s/%s", sec.claim.Name, name, sec.sel.Namespace, sec.sel.Name)
		}
		// The claim pins the MAC; a MAC requested for the interface has to be the same one.
		if pinned := cmp.Or(claim.Status.MAC, claim.Spec.MAC); sec.mac != nil && !strings.EqualFold(pinned, sec.mac.String()) {
			return nil, fmt.Errorf("interface %s requests MAC %s, but PortClaim %s/%s holds %q; set the claim's spec.mac",
				sec.sel.Interface, sec.mac, podNS, name, pinned)
		}
		sec.claim = claim
	}
	return secs, nil
}

// claimedSecondary returns the attachment in the claim's VPC, nil if there is none.
func claimedSecondary(secs []secondaryAttachment, claim *sdnv1alpha1.PortClaim) *secondaryAttachment {
	ref := claim.Spec.VPCRef
	if ref == nil {
		return nil
	}
	for i := range secs {
		if secs[i].sel.Namespace == ref.Namespace && secs[i].sel.Name == ref.Name {
			return &secs[i]
		}
	}
	return nil
}

// addSecondaries attaches every secondary interface and writes the network-status annotation; on failure it releases the secondary interfaces it attached.
func addSecondaries(ctx context.Context, args *skel.CmdArgs, conf *NetConf, secs []secondaryAttachment, podNS, podName, podUID, podLabels string, primary *current.Result) (err error) {
	client, err := sdnClient()
	if err != nil {
		return fmt.Errorf("sdn client: %w", err)
	}
	state, err := datapath.LoadAgentState()
	if err != nil {
		return err
	}

	var created []string
	defer func() {
		if err == nil {
			return
		}
		cctx, ccancel := cleanupContext(ctx)
		defer ccancel()
		for _, name := range created {
			_ = client.SdnV1alpha1().Ports().Delete(cctx, name, metav1.DeleteOptions{})
		}
		_ = datapath.ReleaseSecondaryVeths(args.ContainerID)
	}()

	statuses := []networkStatus{primaryStatus(conf.Name, primary)}
	for i, sec := range secs {
		ref := sec.sel.Namespace + "/" + sec.sel.Name
		_, vpcNet, err := net.ParseCIDR(sec.vpc.Spec.CIDRs[0])
		if err != nil {
			return fmt.Errorf("interface %s: parse CIDR of vpc %s: %w", sec.sel.Interface, ref, err)
		}
		// A secondary interface routes by its VPC's default table; the pod's route-table annotation is its primary interface's.
		vpcIP, pinnedMAC, port, bound, err := attachPortOn(ctx, client, sec.vpc, sec.sel.Namespace, state,
			podNS, podName, podUID, sec.sel.Interface, sec.claim, podLabels, "")
		if err != nil {
			return fmt.Errorf("interface %s in vpc %s: %w", sec.sel.Interface, ref, err)
		}
		if !bound {
			created = append(created, port.Name)
		}
		if pinnedMAC == nil {
			pinnedMAC = sec.mac
		}
		vni := uint32(sec.vpc.Status.VNI)
		mtu := cmp.Or(conf.MTU, int(sec.vpc.Spec.MTU), state.MTU)
		podMAC, err := setupSecondaryVeth(args, i, sec.sel.Interface, vpcIP, vpcNet, pinnedMAC, mtu, vni)
		if err != nil {
			return fmt.Errorf("interface %s in vpc %s: %w", sec.sel.Interface, ref, err)
		}
		// A migration target stages without local delivery until cutover (docs/live-migration.md).
		if bound && port.Spec.Node != "" && port.Spec.Node != state.NodeName {
			if err := datapath.DelLocal(vni, vpcIP); err != nil {
				return err
			}
		}
		statuses = append(statuses, networkStatus{
			Name:      ref,
			Interface: sec.sel.Interface,
			IPs:       []string{vpcIP.String()},
			MAC:       podMAC.String(),
		})
	}
	return writeNetworkStatus(ctx, podNS, podName, statuses)
}

// primaryStatus is the network-status entry of the pod's primary interface.
func primaryStatus(name string, result *current.Result) networkStatus {
	st := networkStatus{Name: name, Interface: contVethName, Default: true}
	for _, ipc := range result.IPs {
		st.IPs = append(st.IPs, ipc.Address.IP.String())
	}
	return st
}

// writeNetworkStatus records the pod's interfaces in its network-status annotation.
func writeNetworkStatus(ctx context.Context, podNS, podName string, statuses []networkStatus) error {
	value, err := json.Marshal(statuses)
	if err != nil {
		return err
	}
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": map[string]string{networkStatusAnnotation: string(value)}},
	})
	if err != nil {
		return err
	}
	core, err := coreClient()
	if err != nil {
		return err
	}
	if _, err := core.CoreV1().Pods(podNS).Patch(ctx, podName, k8stypes.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("write %s on pod %s/%s: %w", networkStatusAnnotation, podNS, podName, err)
	}
	return nil
}

// setupSecondaryVeth creates the interface ifName in the pod with vpcIP and a route to its VPC's range, wires the host side into the datapath, and returns the interface MAC.
func setupSecondaryVeth(args *skel.CmdArgs, index int, ifName string, vpcIP net.IP, vpcNet *net.IPNet, pinnedMAC net.HardwareAddr, mtu int, netID uint32) (net.HardwareAddr, error) {
	hostNS, err := ns.GetCurrentNS()
	if err != nil {
		return nil, fmt.Errorf("get host netns: %w", err)
	}
	defer hostNS.Close()

	hostVethName := datapath.SecondaryVethName(args.ContainerID, index)
	var podMAC net.HardwareAddr
	if err := ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		if e := createVeth(ifName, hostVethName, mtu, hostNS); e != nil {
			return e
		}
		link, e := netlink.LinkByName(ifName)
		if e != nil {
			return e
		}
		podMAC = link.Attrs().HardwareAddr
		if len(pinnedMAC) == 6 {
			if e := netlink.LinkSetHardwareAddr(link, pinnedMAC); e != nil {
				return fmt.Errorf("pin MAC %s: %w", pinnedMAC, e)
			}
			podMAC = pinnedMAC
		}
		addr := &netlink.Addr{IPNet: hostIPNet(vpcIP)}
		if isV6(vpcIP) {
			_ = datapath.WriteProcSys(fmt.Sprintf("net/ipv6/conf/%s/disable_ipv6", ifName), "0")
			addr.Flags = unix.IFA_F_NODAD
		}
		if e := netlink.LinkSetUp(link); e != nil {
			return e
		}
		if e := netlink.AddrAdd(link, addr); e != nil {
			return fmt.Errorf("add address: %w", e)
		}
		// Only the VPC's own range, through the hop the host veth answers for; the default route stays on the primary interface.
		if e := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       vpcNet,
			Gw:        podGateway(vpcIP),
			Flags:     int(netlink.FLAG_ONLINK),
		}); e != nil {
			return fmt.Errorf("add VPC route: %w", e)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := configureHostVeth(hostVethName, []net.IP{vpcIP}, netID, podMAC); err != nil {
		return nil, err
	}
	return podMAC, nil
}

// addrParent is a pod interface pinned by a PortClaim, which secondary addresses can name as their parent.
type addrParent struct {
	claim      *sdnv1alpha1.PortClaim
	ifName     string
	hostVeth   string
	routeTable string
}

// secondaryAddr is a PortClaim to bind as a further address of the interface its parent pins.
type secondaryAddr struct {
	claim  *sdnv1alpha1.PortClaim
	parent addrParent
}

// resolveSecondaryAddrs finds the PortClaims in the pod's namespace whose parentRef names one of the pod's interface claims.
func resolveSecondaryAddrs(ctx context.Context, client sdnclientset.Interface, podNS string, parents []addrParent) ([]secondaryAddr, error) {
	if len(parents) == 0 {
		return nil, nil
	}
	list, err := client.SdnV1alpha1().PortClaims(podNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list portclaims in %q: %w", podNS, err)
	}
	var addrs []secondaryAddr
	count := map[string]int{}
	for i := range list.Items {
		claim := &list.Items[i]
		if claim.Spec.ParentRef == nil || !claim.DeletionTimestamp.IsZero() {
			continue
		}
		idx := slices.IndexFunc(parents, func(p addrParent) bool { return p.claim.Name == claim.Spec.ParentRef.Name })
		if idx < 0 {
			continue
		}
		parent := parents[idx]
		pref, ref := parent.claim.Spec.VPCRef, claim.Spec.VPCRef
		if pref == nil {
			return nil, fmt.Errorf("PortClaim %s/%s: its parent %s is on the default network, which takes no secondary addresses", podNS, claim.Name, parent.claim.Name)
		}
		if ref == nil || ref.Name != pref.Name || cmp.Or(ref.Namespace, podNS) != cmp.Or(pref.Namespace, podNS) {
			return nil, fmt.Errorf("PortClaim %s/%s is not in the VPC of its parent %s", podNS, claim.Name, parent.claim.Name)
		}
		if claim.Spec.MAC != "" {
			return nil, fmt.Errorf("PortClaim %s/%s is a secondary address and cannot set spec.mac", podNS, claim.Name)
		}
		if count[parent.ifName]++; count[parent.ifName] > datapath.MaxSecondaryAddrs {
			return nil, fmt.Errorf("interface %s: more than %d secondary addresses", parent.ifName, datapath.MaxSecondaryAddrs)
		}
		addrs = append(addrs, secondaryAddr{claim: claim, parent: parent})
	}
	return addrs, nil
}

// addSecondaryAddrs binds each claim's Port to the pod as a further address of its parent's interface; on failure it releases the Ports it created.
func addSecondaryAddrs(ctx context.Context, args *skel.CmdArgs, addrs []secondaryAddr, podNS, podName, podUID, podLabels string) (err error) {
	client, err := sdnClient()
	if err != nil {
		return fmt.Errorf("sdn client: %w", err)
	}
	state, err := datapath.LoadAgentState()
	if err != nil {
		return err
	}
	var created []string
	defer func() {
		if err == nil {
			return
		}
		cctx, ccancel := cleanupContext(ctx)
		defer ccancel()
		for _, name := range created {
			_ = client.SdnV1alpha1().Ports().Delete(cctx, name, metav1.DeleteOptions{})
		}
	}()

	for _, a := range addrs {
		ref := a.parent.claim.Spec.VPCRef
		vpcNS := cmp.Or(ref.Namespace, podNS)
		vpc, err := client.SdnV1alpha1().VPCs(vpcNS).Get(ctx, ref.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("get vpc %s/%s: %w", vpcNS, ref.Name, err)
		}
		ifindex, vni, podMAC, err := datapath.VethRecord(a.parent.hostVeth)
		if err != nil {
			return err
		}
		// The address answers on its interface's MAC, which is what its Port records.
		claim := a.claim.DeepCopy()
		claim.Status.MAC = podMAC.String()
		ip, _, port, bound, err := attachPortOn(ctx, client, vpc, vpcNS, state, podNS, podName, podUID, a.parent.ifName, claim, podLabels, a.parent.routeTable)
		if err != nil {
			return fmt.Errorf("secondary address of PortClaim %s/%s: %w", podNS, claim.Name, err)
		}
		if !bound {
			created = append(created, port.Name)
		}
		if err := ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
			link, e := netlink.LinkByName(a.parent.ifName)
			if e != nil {
				return e
			}
			addr := &netlink.Addr{IPNet: hostIPNet(ip)}
			if isV6(ip) {
				addr.Flags = unix.IFA_F_NODAD
			}
			return netlink.AddrReplace(link, addr)
		}); err != nil {
			return fmt.Errorf("add secondary address %s to %s: %w", ip, a.parent.ifName, err)
		}
		if err := datapath.AddVethAddr(a.parent.hostVeth, ip); err != nil {
			return err
		}
		// A migration target stages without local delivery until cutover (docs/live-migration.md).
		if bound && port.Spec.Node != "" && port.Spec.Node != state.NodeName {
			continue
		}
		if err := datapath.SetLocal(vni, ip, ifindex, podMAC); err != nil {
			return err
		}
	}
	return nil
}
