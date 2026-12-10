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
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// overlayRouteProto marks the cluster-CIDR routes the agent owns on the Geneve device.
const overlayRouteProto = netlink.RouteProtocol(unix.RTPROT_STATIC)

// SetNet0Direct selects redirect (true) or kernel (false) delivery of default-network traffic to local pods.
func (m *Manager) SetNet0Direct(on bool) error {
	var v uint32
	if on {
		v = 1
	}
	if err := m.objs.Params.Put(cfgNet0Direct, v); err != nil {
		return fmt.Errorf("set net0 direct: %w", err)
	}
	return nil
}

// SyncOverlayRoutes makes the agent's Geneve-device routes exactly cidrs, sourced from src4 or src6, at mtu.
func (m *Manager) SyncOverlayRoutes(cidrs []string, src4, src6 net.IP, mtu int) error {
	if m.geneveIfindex == 0 {
		return fmt.Errorf("geneve device not initialized")
	}
	want, err := overlayRoutes(m.geneveIfindex, cidrs, src4, src6, mtu)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	var errs []error
	for _, r := range want {
		keep[r.Dst.String()] = true
		if err := netlink.RouteReplace(&r); err != nil {
			errs = append(errs, fmt.Errorf("route %s dev %s: %w", r.Dst, GeneveDevice, err))
		}
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		have, err := netlink.RouteListFiltered(fam, &netlink.Route{LinkIndex: m.geneveIfindex, Protocol: overlayRouteProto},
			netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			errs = append(errs, fmt.Errorf("list routes on %s: %w", GeneveDevice, err))
			continue
		}
		for _, r := range have {
			if r.Dst != nil && !keep[r.Dst.String()] {
				if err := netlink.RouteDel(&r); err != nil {
					errs = append(errs, fmt.Errorf("del route %s dev %s: %w", r.Dst, GeneveDevice, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// overlayRoutes builds the Geneve-device routes for cidrs, skipping a family with no source.
func overlayRoutes(ifindex int, cidrs []string, src4, src6 net.IP, mtu int) ([]netlink.Route, error) {
	var out []netlink.Route
	for _, c := range cidrs {
		_, dst, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("cluster CIDR %q: %w", c, err)
		}
		src := src6
		if dst.IP.To4() != nil {
			src = src4.To4()
		}
		if src == nil {
			continue
		}
		out = append(out, netlink.Route{
			LinkIndex: ifindex,
			Dst:       dst,
			Src:       src,
			Scope:     netlink.SCOPE_LINK,
			Protocol:  overlayRouteProto,
			MTU:       mtu,
		})
	}
	return out, nil
}

// SetVethMAC records a host veth's own MAC in the veth_macs map.
func SetVethMAC(ifindex int, mac net.HardwareAddr) error {
	if len(mac) != 6 {
		return fmt.Errorf("veth MAC %q is not 6 bytes", mac)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinRoot, "veth_macs"), nil)
	if err != nil {
		return fmt.Errorf("open pinned veth_macs map: %w", err)
	}
	defer m.Close()
	var v overlayCozyMac
	copy(v.Addr[:], mac)
	if err := m.Put(uint32(ifindex), &v); err != nil {
		return fmt.Errorf("set veth mac: %w", err)
	}
	return nil
}

// DelVethMAC removes a host veth from the veth_macs map.
func DelVethMAC(ifindex int) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(PinRoot, "veth_macs"), nil)
	if err != nil {
		return fmt.Errorf("open pinned veth_macs map: %w", err)
	}
	defer m.Close()
	if err := m.Delete(uint32(ifindex)); err != nil && !isNotExist(err) {
		return fmt.Errorf("del veth mac: %w", err)
	}
	return nil
}
