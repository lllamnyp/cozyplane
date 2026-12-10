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

	"github.com/vishvananda/netlink"
)

func TestOverlayRoutes(t *testing.T) {
	src4 := net.ParseIP("192.0.2.10")
	src6 := net.ParseIP("2001:db8::10")
	cidrs := []string{"10.244.0.0/16", "fd00:10:244::/56"}

	got, err := overlayRoutes(7, cidrs, src4, src6, 1450)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d routes, want 2", len(got))
	}
	for i, want := range []struct{ dst, src string }{{"10.244.0.0/16", "192.0.2.10"}, {"fd00:10:244::/56", "2001:db8::10"}} {
		r := got[i]
		if r.Dst.String() != want.dst || !r.Src.Equal(net.ParseIP(want.src)) {
			t.Errorf("route %d = %s src %s, want %s src %s", i, r.Dst, r.Src, want.dst, want.src)
		}
		if r.LinkIndex != 7 || r.Scope != netlink.SCOPE_LINK || r.Protocol != overlayRouteProto || r.MTU != 1450 {
			t.Errorf("route %d: link %d scope %d proto %d mtu %d", i, r.LinkIndex, r.Scope, r.Protocol, r.MTU)
		}
	}
}

func TestOverlayRoutesSkipsFamilyWithoutSource(t *testing.T) {
	got, err := overlayRoutes(7, []string{"10.244.0.0/16", "fd00:10:244::/56"}, net.ParseIP("192.0.2.10"), nil, 1450)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Dst.String() != "10.244.0.0/16" {
		t.Errorf("got %v, want only the v4 route", got)
	}
}

func TestOverlayRoutesRejectsBadCIDR(t *testing.T) {
	if _, err := overlayRoutes(7, []string{"10.244.0.0"}, net.ParseIP("192.0.2.10"), nil, 1450); err == nil {
		t.Error("want an error for a CIDR without a prefix length")
	}
}
