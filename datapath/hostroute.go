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

	"github.com/vishvananda/netlink"
)

// hostRoute is the on-link /32 (or /128) route of a default-network pod address through its host veth.
func hostRoute(ifindex int, ip net.IP) *netlink.Route {
	bits := 128
	if v4 := ip.To4(); v4 != nil {
		ip, bits = v4, 32
	}
	return &netlink.Route{
		LinkIndex: ifindex,
		Scope:     netlink.SCOPE_LINK,
		Dst:       &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)},
	}
}

// SetHostRoute routes ip through the host veth ifindex, replacing a route through another veth.
func SetHostRoute(ifindex int, ip net.IP) error {
	if err := netlink.RouteReplace(hostRoute(ifindex, ip)); err != nil {
		return fmt.Errorf("set host route %s: %w", ip, err)
	}
	return nil
}

// DelHostRoute removes ip's route through the host veth ifindex.
func DelHostRoute(ifindex int, ip net.IP) error {
	if err := netlink.RouteDel(hostRoute(ifindex, ip)); err != nil && !isNotExist(err) {
		return fmt.Errorf("del host route %s: %w", ip, err)
	}
	return nil
}

// EnsureDefaultLocalFromVeth delivers a default-network address to the newest local veth whose alias record covers it; false when no veth does.
func EnsureDefaultLocalFromVeth(ip net.IP) (bool, error) {
	ifindex, mac, ok, err := vethForAddr(0, ip)
	if err != nil || !ok {
		return false, err
	}
	if err := SetHostRoute(ifindex, ip); err != nil {
		return true, err
	}
	return true, SetLocal(0, ip, ifindex, mac)
}

// DropDefaultLocal stops delivering a default-network address to every local veth carrying it; false when none does.
func DropDefaultLocal(ip net.IP) (bool, error) {
	veths, err := vethsForAddr(0, ip)
	if err != nil || len(veths) == 0 {
		return false, err
	}
	for _, v := range veths {
		if err := DelHostRoute(v.Ifindex, ip); err != nil {
			return true, err
		}
		if err := DelLocalOn(0, ip, v.Ifindex); err != nil {
			return true, err
		}
	}
	return true, nil
}
