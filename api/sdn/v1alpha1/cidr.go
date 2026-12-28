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

package v1alpha1

import (
	"net"
	"slices"
)

// CIDRsOverlap reports whether any CIDR in a overlaps any CIDR in b.
// Unparsable entries are ignored (validation rejects them elsewhere).
//
// This is the address-space invariant behind two rules: overlapping VPCs can
// coexist (isolation is by overlay, not address space) but can never *peer* —
// peered traffic is routed natively, and one address cannot mean two things
// on a shared path.
func CIDRsOverlap(a, b []string) bool {
	for _, as := range a {
		_, an, err := net.ParseCIDR(as)
		if err != nil {
			continue
		}
		for _, bs := range b {
			_, bn, err := net.ParseCIDR(bs)
			if err != nil {
				continue
			}
			if an.Contains(bn.IP) || bn.Contains(an.IP) {
				return true
			}
		}
	}
	return false
}

// CIDRsContain reports whether ip is in any of the CIDRs. Unparsable entries
// are ignored, as in CIDRsOverlap.
func CIDRsContain(cidrs []string, ip net.IP) bool {
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// notPublic are the unicast and special ranges a public address is not in, with
// the IPv6 ranges that embed an IPv4 address. IPv6 is public only in 2000::/3.
var notPublic = mustParseCIDRs(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"224.0.0.0/3",            // multicast, reserved, broadcast
	"2001::/32", "2002::/16", // Teredo, 6to4
)

var globalUnicast6 = mustParseCIDRs("2000::/3")

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, len(cidrs))
	for i, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out[i] = n
	}
	return out
}

// IsPublicIP reports whether ip is an address of the public internet.
func IsPublicIP(ip net.IP) bool {
	in := func(n *net.IPNet) bool { return n.Contains(ip) }
	if ip.To4() == nil && !slices.ContainsFunc(globalUnicast6, in) {
		return false
	}
	return !slices.ContainsFunc(notPublic, in)
}
