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
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
)

// SecondaryVethPrefix starts the name of the host side of a pod's secondary interface.
const SecondaryVethPrefix = "cps"

// MaxSecondaryVeths is how many secondary interfaces one sandbox can have.
const MaxSecondaryVeths = 16

// secondaryVethStem is the part of a secondary host veth's name shared by every secondary interface of one sandbox.
func secondaryVethStem(containerID string) string {
	id := containerID
	if len(id) > 10 {
		id = id[:10]
	}
	return SecondaryVethPrefix + id
}

// SecondaryVethName names the host side of a sandbox's index-th secondary interface.
func SecondaryVethName(containerID string, index int) string {
	return fmt.Sprintf("%s%02x", secondaryVethStem(containerID), index)
}

// ReleaseSecondaryVeths removes the datapath state and the host veth of every secondary interface of a sandbox.
func ReleaseSecondaryVeths(containerID string) error {
	links, err := linkList()
	if err != nil {
		return fmt.Errorf("list links: %w", err)
	}
	stem := secondaryVethStem(containerID)
	var errs []error
	for _, l := range links {
		name := l.Attrs().Name
		if !strings.HasPrefix(name, stem) || len(name) != len(stem)+2 {
			continue
		}
		idx := l.Attrs().Index
		// Only this veth's own entries: after a migration the address may already live on another veth.
		if rawNet, ips, _, ok := parseVethAlias(l.Attrs().Alias); ok {
			for _, ip := range ips {
				if err := DelLocalOn(PortNet(rawNet), ip, idx); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
				}
			}
		}
		for _, release := range []func(int) error{DelPortNet, DetachVeth} {
			if err := release(idx); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
		}
		if err := netlink.LinkDel(l); err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// MaxSecondaryAddrs is how many secondary addresses one pod interface can carry.
const MaxSecondaryAddrs = 8

// VethRecord returns the index, network and pod MAC in hostVeth's rebuild record.
func VethRecord(hostVeth string) (ifindex int, net_ uint32, mac net.HardwareAddr, err error) {
	link, err := netlink.LinkByName(hostVeth)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("look up %s: %w", hostVeth, err)
	}
	rawNet, _, mac, ok := parseVethAlias(link.Attrs().Alias)
	if !ok {
		return 0, 0, nil, fmt.Errorf("%s carries no rebuild record", hostVeth)
	}
	return link.Attrs().Index, PortNet(rawNet), mac, nil
}

// AddVethAddr records ip as a further address of the pod behind hostVeth in its rebuild record.
func AddVethAddr(hostVeth string, ip net.IP) error {
	link, err := netlink.LinkByName(hostVeth)
	if err != nil {
		return fmt.Errorf("look up %s: %w", hostVeth, err)
	}
	rawNet, ips, mac, ok := parseVethAlias(link.Attrs().Alias)
	if !ok {
		return fmt.Errorf("%s carries no rebuild record", hostVeth)
	}
	if slices.ContainsFunc(ips, ip.Equal) {
		return nil
	}
	return SetVethAlias(link, rawNet, append(ips, ip), mac)
}

// ReleaseVethLocals removes the delivery entries of every address in the veth's rebuild record that still point at it.
func ReleaseVethLocals(link netlink.Link) {
	rawNet, ips, _, ok := parseVethAlias(link.Attrs().Alias)
	if !ok {
		return
	}
	for _, ip := range ips {
		_ = DelLocalOn(PortNet(rawNet), ip, link.Attrs().Index)
	}
}

// dropSecondaryAddr removes ip from the veth's rebuild record if it is a secondary address there, and reports whether it was.
func dropSecondaryAddr(ifindex int, ip net.IP) bool {
	link, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return false
	}
	rawNet, ips, mac, ok := parseVethAlias(link.Attrs().Alias)
	if !ok || len(ips) < 2 || ips[0].Equal(ip) || !slices.ContainsFunc(ips, ip.Equal) {
		return false
	}
	_ = SetVethAlias(link, rawNet, slices.DeleteFunc(ips, ip.Equal), mac)
	return true
}
