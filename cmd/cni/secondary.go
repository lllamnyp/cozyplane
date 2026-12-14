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

// Secondary attachments (docs/secondary-attachments.md): an interface other than
// eth0 joins the VPC its NetworkAttachmentDefinition names. Cozyplane attaches it
// itself from the pod's network selection (multinet.go) or, in delegate mode, when
// a meta-plugin such as Multus asks for it. The interface carries only a VPC address: no
// fabric IP and no bridge — kubelet, Services and the underlay keep using eth0.

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"net"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdnclientset "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned"
)

// isSecondary reports whether the runtime asks for an interface other than the pod's primary one.
func isSecondary(args *skel.CmdArgs) bool {
	return args.IfName != "" && args.IfName != contVethName
}

// secondaryHostVethName names the host side of a secondary interface. It keeps the pod-veth prefix,
// so the agent's rebuild, GARP listener and firewall treat it as a pod port; the non-hex 'x' keeps it
// disjoint from every primary name (cph + 11 hex digits of the container ID).
func secondaryHostVethName(containerID, ifName string) string {
	id := containerID
	if len(id) > 7 {
		id = id[:7]
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(containerID + "/" + ifName))
	return fmt.Sprintf("cph%sx%04x", id, h.Sum32()&0xffff)
}

// addSecondary attaches the interface a meta-plugin delegates, args.IfName, to the VPC the network
// configuration names.
func addSecondary(ctx context.Context, args *skel.CmdArgs, conf *NetConf, podNS, podName, podUID string) error {
	result, err := attachSecondary(ctx, args, conf, conf.VPC, nil, podNS, podName, podUID)
	if err != nil {
		return err
	}
	return types.PrintResult(result, conf.CNIVersion)
}

// attachSecondary attaches the interface args.IfName to the VPC vpcRef names (AnnotationVPC syntax).
// requestedMAC, when set, is the MAC the pod's network selection asks for; a PortClaim that pins
// another one wins the argument by refusing it.
func attachSecondary(ctx context.Context, args *skel.CmdArgs, conf *NetConf, vpcRef string, requestedMAC net.HardwareAddr, podNS, podName, podUID string) (result *current.Result, err error) {
	if vpcRef == "" {
		return nil, fmt.Errorf("interface %s: the network configuration names no vpc; cozyplane serves a secondary interface only as a VPC attachment", args.IfName)
	}
	vpcNS, vpcName := parseVPCRef(vpcRef, podNS)

	client, err := sdnClient()
	if err != nil {
		return nil, fmt.Errorf("sdn client: %w", err)
	}
	if err := requireVPCBinding(ctx, client, podNS, vpcNS, vpcName); err != nil {
		return nil, err
	}

	claimNames, primaryClaim, podLabels := "", "", ""
	if pod, e := getPod(ctx, podNS, podName); e == nil {
		claimNames = pod.Annotations[sdnv1alpha1.AnnotationPortClaims]
		primaryClaim = pod.Annotations[sdnv1alpha1.AnnotationPortClaim]
		podLabels = podLabelsJSON(pod.Labels)
	}
	claim, err := secondaryClaim(ctx, client, podNS, claimNames, vpcNS, vpcName)
	if err != nil {
		return nil, err
	}
	if claim == nil && primaryClaim != "" {
		if claim, err = secondaryClaimOfPrimary(ctx, client, podNS, primaryClaim, vpcNS, vpcName); err != nil {
			return nil, err
		}
	}

	vpc, err := client.SdnV1alpha1().VPCs(vpcNS).Get(ctx, vpcName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get vpc %s/%s: %w", vpcNS, vpcName, err)
	}
	if vpc.Status.VNI == 0 {
		return nil, fmt.Errorf("vpc %s/%s is not ready (no VNI assigned yet)", vpcNS, vpcName)
	}
	if vpc.Spec.ProviderNetworkRef != nil {
		// A VLAN-backed VPC takes its interface from the provider network's link,
		// which only the primary attachment path sets up so far.
		return nil, fmt.Errorf("vpc %s/%s is backed by a provider network; it can only be a pod's primary network for now", vpcNS, vpcName)
	}
	if len(vpc.Spec.CIDRs) == 0 {
		return nil, fmt.Errorf("vpc %s/%s has no CIDR", vpcNS, vpcName)
	}
	_, ipnet, err := net.ParseCIDR(vpc.Spec.CIDRs[0])
	if err != nil {
		return nil, fmt.Errorf("parse vpc CIDR: %w", err)
	}

	state, err := datapath.LoadAgentState()
	if err != nil {
		return nil, err
	}
	mtu := cmp.Or(conf.MTU, int(vpc.Spec.MTU), state.MTU)

	// The route table is a property of the pod's primary attachment; a secondary one routes by the VPC's default table.
	vpcIP, pinnedMAC, port, bound, err := attachPortOn(ctx, client, vpc, vpcNS, state, podNS, podName, podUID, args.IfName, claim, podLabels, "", nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && !bound {
			cctx, ccancel := cleanupContext(ctx)
			defer ccancel()
			_ = client.SdnV1alpha1().Ports().Delete(cctx, port.Name, metav1.DeleteOptions{})
		}
	}()

	mac := pinnedMAC
	if len(requestedMAC) > 0 {
		if len(pinnedMAC) > 0 && !bytes.Equal(pinnedMAC, requestedMAC) {
			return nil, fmt.Errorf("interface %s: the pod asks for MAC %s, but its PortClaim pins %s", args.IfName, requestedMAC, pinnedMAC)
		}
		mac = requestedMAC
	}
	result, err = setupSecondaryVeth(args, conf.CNIVersion, vpcIP, ipnet, mac, mtu, uint32(vpc.Status.VNI))
	if err != nil {
		return nil, err
	}

	// A migration target stages without local delivery until cutover, exactly as the primary interface does.
	if bound && port.Spec.Node != "" && port.Spec.Node != state.NodeName {
		if err = datapath.DelLocal(uint32(vpc.Status.VNI), vpcIP); err != nil {
			return nil, err
		}
	}
	// The pod's per-VPC address map, so a floating IP can target this interface by its VPC. A migration target
	// records it too: the address is pinned to the claim, so both launchers carry the same one.
	stampSecondaryVPCIP(ctx, podNS, podName, vpcNS, vpcName, vpcIP)
	return result, nil
}

// secondaryClaim returns the PortClaim, among the comma-separated names, whose VPC is vpcNS/vpcName;
// nil when none is, which leaves the attachment ephemeral like an unclaimed pod's.
func secondaryClaim(ctx context.Context, client sdnclientset.Interface, podNS, names, vpcNS, vpcName string) (*sdnv1alpha1.PortClaim, error) {
	var found *sdnv1alpha1.PortClaim
	for _, name := range sdnv1alpha1.SecondaryPortClaims(names) {
		claim, err := getPortClaim(ctx, client, podNS, name)
		if err != nil {
			return nil, err
		}
		ref := claim.Spec.VPCRef
		if cmp.Or(ref.Namespace, claim.Namespace) != vpcNS || ref.Name != vpcName {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("PortClaims %s and %s both join VPC %s/%s: a pod attaches to a VPC through one interface",
				found.Name, claim.Name, vpcNS, vpcName)
		}
		found = claim
	}
	return found, nil
}

// secondaryClaimOfPrimary looks the secondary claim up in the list the pod's primary PortClaim carries,
// for a pod whose own annotation does not reach it: KubeVirt copies a VM's template annotations to the
// VMI only when the VMI is created, so after a network is added to a running VM no later launcher pod
// names that network's claim. The primary claim is in the pod's namespace and named by the pod, and every
// claim it lists is read from that namespace too, so the lookup grants nothing the pod's author could not
// already name in the pod itself.
func secondaryClaimOfPrimary(ctx context.Context, client sdnclientset.Interface, podNS, primary, vpcNS, vpcName string) (*sdnv1alpha1.PortClaim, error) {
	claim, err := getPortClaim(ctx, client, podNS, primary)
	if err != nil {
		return nil, err
	}
	return secondaryClaim(ctx, client, podNS, claim.Annotations[sdnv1alpha1.AnnotationPortClaims], vpcNS, vpcName)
}

// setupSecondaryVeth creates the interface args.IfName carrying vpcIP, routes the VPC's own range
// through it, and wires the host side into the datapath under the VPC's net id.
func setupSecondaryVeth(args *skel.CmdArgs, cniVersion string, vpcIP net.IP, vpcNet *net.IPNet, pinnedMAC net.HardwareAddr, mtu int, netID uint32) (*current.Result, error) {
	hostNS, err := ns.GetCurrentNS()
	if err != nil {
		return nil, fmt.Errorf("get host netns: %w", err)
	}
	defer hostNS.Close()

	hostVethName := secondaryHostVethName(args.ContainerID, args.IfName)
	var podMAC net.HardwareAddr
	if err := ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		if _, _, e := ip.SetupVethWithName(args.IfName, hostVethName, mtu, "", hostNS); e != nil {
			return e
		}
		link, e := netlink.LinkByName(args.IfName)
		if e != nil {
			return e
		}
		podMAC = link.Attrs().HardwareAddr
		if len(pinnedMAC) == 6 {
			if e := netlink.LinkSetHardwareAddr(link, pinnedMAC); e != nil {
				return fmt.Errorf("pin MAC %s on %s: %w", pinnedMAC, args.IfName, e)
			}
			podMAC = pinnedMAC
		}
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: vpcIP, Mask: hostMask(vpcIP)}}
		hop := linkLocalGW
		if isV6(vpcIP) {
			_ = datapath.WriteProcSys(fmt.Sprintf("net/ipv6/conf/%s/disable_ipv6", args.IfName), "0")
			addr.Flags = unix.IFA_F_NODAD
			hop = linkLocalGWv6
		}
		if e := netlink.LinkSetUp(link); e != nil {
			return e
		}
		if e := netlink.AddrAdd(link, addr); e != nil && !isExist(e) {
			return fmt.Errorf("add address on %s: %w", args.IfName, e)
		}
		// Only the VPC's own range: the primary interface keeps the default route, and the on-link hop
		// (answered by the host veth, as on eth0) needs no host route of its own, so the two never collide.
		if e := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       vpcNet,
			Gw:        hop,
			Flags:     int(netlink.FLAG_ONLINK),
		}); e != nil && !isExist(e) {
			return fmt.Errorf("add VPC route on %s: %w", args.IfName, e)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if err := configureHostVeth(hostVethName, []net.IP{vpcIP}, netID, podMAC); err != nil {
		return nil, err
	}
	return &current.Result{
		CNIVersion: cniVersion,
		Interfaces: []*current.Interface{{Name: args.IfName, Mac: podMAC.String(), Sandbox: args.Netns}},
		IPs: []*current.IPConfig{{
			Interface: current.Int(0),
			Address:   net.IPNet{IP: vpcIP, Mask: hostMask(vpcIP)},
		}},
	}, nil
}

// delSecondary releases the interface args.IfName: its datapath entries, its unclaimed Port, its entry in the
// pod's per-VPC address map and the veth. conf is nil when the network configuration could not be read.
func delSecondary(ctx context.Context, args *skel.CmdArgs, conf *NetConf) error {
	vpcNet, haveVPCNet := uint32(0), false
	if hv, e := netlink.LinkByName(secondaryHostVethName(args.ContainerID, args.IfName)); e == nil {
		if n, ok, e := datapath.GetPortNet(hv.Attrs().Index); e == nil && ok {
			vpcNet, haveVPCNet = n, true
		}
		_ = datapath.DelPortNet(hv.Attrs().Index)
		_ = datapath.DetachVeth(hv.Attrs().Index)
	}

	podNS, podName, podUID, _ := podIdentity(args)
	selector := fmt.Sprintf("%s=%s,%s=%s", labelPodNS, podNS, labelPodName, podName)
	if podUID != "" {
		selector = labelPodUID + "=" + podUID
	}
	selector += "," + sdnv1alpha1.LabelPodInterface + "=" + args.IfName
	if client, e := sdnClient(); e == nil && (podUID != "" || (podNS != "" && podName != "")) {
		if list, e := client.SdnV1alpha1().Ports().List(ctx, metav1.ListOptions{LabelSelector: selector}); e == nil {
			for i := range list.Items {
				p := &list.Items[i]
				if net_, ok := netFromPortName(p.Name); ok {
					_ = datapath.DelLocal(net_, net.ParseIP(p.Spec.IP))
				}
				// A claimed Port lives as long as its PortClaim, not its pod.
				if p.Labels[sdnv1alpha1.LabelClaimUID] != "" {
					continue
				}
				_ = client.SdnV1alpha1().Ports().Delete(ctx, p.Name, metav1.DeleteOptions{})
			}
		}
	}
	// Keyed by the VPC the configuration names, not by a Port: a migration source's claimed Port already points
	// at the target, and an interface whose ADD failed half way may have no Port at all.
	if conf != nil && conf.VPC != "" {
		vpcNS, vpcName := parseVPCRef(conf.VPC, podNS)
		stampSecondaryVPCIP(ctx, podNS, podName, vpcNS, vpcName, nil)
	}

	if args.Netns == "" {
		return nil
	}
	return ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		addrs, e := ip.DelLinkByNameAddr(args.IfName)
		if e == ip.ErrLinkNotFound {
			return nil
		}
		// Cleared from the veth address as well, so a migration source whose claimed Port already points
		// at the target still drops its own local delivery entry.
		for _, a := range addrs {
			if a.IP != nil && haveVPCNet && vpcNet != 0 {
				_ = datapath.DelLocal(vpcNet, a.IP)
			}
		}
		return e
	})
}
