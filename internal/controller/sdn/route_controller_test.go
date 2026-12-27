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

package sdn

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func route(name, table, dst string, target sdnv1alpha1.RouteTarget, age time.Duration) sdnv1alpha1.Route {
	return sdnv1alpha1.Route{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "t", UID: types.UID(name),
			CreationTimestamp: metav1.NewTime(time.Unix(1_000_000, 0).Add(-age))},
		Spec: sdnv1alpha1.RouteSpec{RouteTableRef: sdnv1alpha1.LocalRouteTableRef{Name: table}, Destination: dst, Target: target},
	}
}

var (
	toNAT       = sdnv1alpha1.RouteTarget{NATGateway: &sdnv1alpha1.LocalNATGatewayRef{Name: "egress"}}
	toBlackhole = sdnv1alpha1.RouteTarget{Blackhole: &sdnv1alpha1.RouteBlackholeTarget{}}
)

// resolveRoute's verdicts follow docs/vpc-egress.md §3.3.
func TestResolveRoute(t *testing.T) {
	table := &sdnv1alpha1.RouteTable{
		ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "t"},
		Spec:       sdnv1alpha1.RouteTableSpec{VPCRef: sdnv1alpha1.LocalVPCRef{Name: "v"}},
	}
	vpc := vpcWithCIDRs("t", "v", 100, "10.0.0.0/16")
	gw := *natgw("t", "egress", "v", "", "")
	gw.Status.ID = 3
	gw.Status.Address = "203.0.113.7"
	other := *natgw("t", "egress", "other", "", "")
	other.Status.ID = 4
	other.Status.Address = "203.0.113.8"

	for _, tc := range []struct {
		name   string
		r      sdnv1alpha1.Route
		table  *sdnv1alpha1.RouteTable
		vpc    *sdnv1alpha1.VPC
		natgws []sdnv1alpha1.NATGateway
		others []sdnv1alpha1.Route
		want   sdnv1alpha1.RouteState
		reason string
	}{
		{"active NAT route", route("r", "main", "0.0.0.0/0", toNAT, 0), table, vpc, []sdnv1alpha1.NATGateway{gw}, nil,
			sdnv1alpha1.RouteStateActive, "Resolved"},
		{"missing table", route("r", "main", "0.0.0.0/0", toBlackhole, 0), nil, nil, nil, nil,
			sdnv1alpha1.RouteStateUnresolved, "RouteTableNotFound"},
		{"inside the VPC", route("r", "main", "10.0.5.0/24", toBlackhole, 0), table, vpc, nil, nil,
			sdnv1alpha1.RouteStateUnresolved, "InsideVPC"},
		{"the VPC's own CIDR", route("r", "main", "10.0.0.0/16", toBlackhole, 0), table, vpc, nil, nil,
			sdnv1alpha1.RouteStateUnresolved, "InsideVPC"},
		{"missing NAT gateway", route("r", "main", "0.0.0.0/0", toNAT, 0), table, vpc, nil, nil,
			sdnv1alpha1.RouteStateUnresolved, "NATGatewayNotFound"},
		{"NAT gateway of another VPC", route("r", "main", "0.0.0.0/0", toNAT, 0), table, vpc, []sdnv1alpha1.NATGateway{other}, nil,
			sdnv1alpha1.RouteStateUnresolved, "NATGatewayInAnotherVPC"},
		{"no address of the family", route("r", "main", "::/0", toNAT, 0), table, vpc, []sdnv1alpha1.NATGateway{gw}, nil,
			sdnv1alpha1.RouteStateUnresolved, "NoAddressOfFamily"},
		{"older route wins", route("r", "main", "192.0.2.0/24", toBlackhole, 0), table, vpc, nil,
			[]sdnv1alpha1.Route{route("older", "main", "192.0.2.0/24", toBlackhole, time.Hour)},
			sdnv1alpha1.RouteStateConflict, "OlderRouteExists"},
		{"same destination in another table", route("r", "main", "192.0.2.0/24", toBlackhole, 0), table, vpc, nil,
			[]sdnv1alpha1.Route{route("older", "other", "192.0.2.0/24", toBlackhole, time.Hour)},
			sdnv1alpha1.RouteStateActive, "Resolved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.r
			got := resolveRoute(&r, tc.table, tc.vpc, tc.natgws, nil, append(tc.others, r))
			if got.state != tc.want || got.reason != tc.reason {
				t.Errorf("verdict = %s/%s (%s), want %s/%s", got.state, got.reason, got.message, tc.want, tc.reason)
			}
		})
	}
}

// A route to a PortClaim is Active only for a claim of the table's own VPC that
// has an address: its Port may forward into that VPC.
func TestResolveRouteToPortClaim(t *testing.T) {
	table := &sdnv1alpha1.RouteTable{
		ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "t"},
		Spec:       sdnv1alpha1.RouteTableSpec{VPCRef: sdnv1alpha1.LocalVPCRef{Name: "v"}},
	}
	claim := func(vpc *sdnv1alpha1.VPCRef, parent string, ips ...string) sdnv1alpha1.PortClaim {
		c := sdnv1alpha1.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: "router", Namespace: "t"}}
		c.Spec.VPCRef = vpc
		if parent != "" {
			c.Spec.ParentRef = &sdnv1alpha1.LocalPortClaimRef{Name: parent}
		}
		c.Status.IPs = ips
		return c
	}
	own := &sdnv1alpha1.VPCRef{Name: "v"}
	for _, tc := range []struct {
		name   string
		dst    string
		claims []sdnv1alpha1.PortClaim
		want   sdnv1alpha1.RouteState
		reason string
	}{
		{"a claim of the VPC", "192.0.2.0/24", []sdnv1alpha1.PortClaim{claim(own, "", "10.0.0.4")}, sdnv1alpha1.RouteStateActive, "Resolved"},
		{"the VPC's namespace spelled out", "192.0.2.0/24", []sdnv1alpha1.PortClaim{claim(&sdnv1alpha1.VPCRef{Namespace: "t", Name: "v"}, "", "10.0.0.4")},
			sdnv1alpha1.RouteStateActive, "Resolved"},
		{"missing", "192.0.2.0/24", nil, sdnv1alpha1.RouteStateUnresolved, "PortClaimNotFound"},
		{"of another VPC", "192.0.2.0/24", []sdnv1alpha1.PortClaim{claim(&sdnv1alpha1.VPCRef{Name: "other"}, "", "10.0.0.4")},
			sdnv1alpha1.RouteStateUnresolved, "PortClaimInAnotherVPC"},
		{"of another tenant's VPC with the same name", "192.0.2.0/24",
			[]sdnv1alpha1.PortClaim{claim(&sdnv1alpha1.VPCRef{Namespace: "u", Name: "v"}, "", "10.0.0.4")},
			sdnv1alpha1.RouteStateUnresolved, "PortClaimInAnotherVPC"},
		{"on the default network", "192.0.2.0/24", []sdnv1alpha1.PortClaim{claim(nil, "", "10.0.0.4")},
			sdnv1alpha1.RouteStateUnresolved, "PortClaimInAnotherVPC"},
		{"a secondary address", "192.0.2.0/24", []sdnv1alpha1.PortClaim{claim(own, "nic", "10.0.0.4")},
			sdnv1alpha1.RouteStateUnresolved, "PortClaimIsSecondary"},
		{"never bound", "192.0.2.0/24", []sdnv1alpha1.PortClaim{claim(own, "")}, sdnv1alpha1.RouteStateUnresolved, "PortClaimPending"},
		{"no address of the family", "2001:db8::/32", []sdnv1alpha1.PortClaim{claim(own, "", "10.0.0.4")},
			sdnv1alpha1.RouteStateUnresolved, "NoAddressOfFamily"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := route("r", "main", tc.dst, sdnv1alpha1.RouteTarget{PortClaim: &sdnv1alpha1.LocalPortClaimRef{Name: "router"}}, 0)
			got := resolveRoute(&r, table, vpcWithCIDRs("t", "v", 100, "10.0.0.0/16"), nil, tc.claims, nil)
			if got.state != tc.want || got.reason != tc.reason {
				t.Errorf("verdict = %s/%s (%s), want %s/%s", got.state, got.reason, got.message, tc.want, tc.reason)
			}
		})
	}
}

// At most maxForwardPorts Ports may forward from one prefix of a VPC. The newest
// route is the one refused, never a working one, and its status says so.
func TestRouteForwardPortsLimit(t *testing.T) {
	to := func(i int) sdnv1alpha1.RouteTarget {
		return sdnv1alpha1.RouteTarget{PortClaim: &sdnv1alpha1.LocalPortClaimRef{Name: fmt.Sprintf("router-%d", i)}}
	}
	for _, tc := range []struct {
		name string
		// The destination of the i-th of the eight older routes.
		dst    func(i int) string
		table  func(i int) string
		target func(i int) sdnv1alpha1.RouteTarget
		// The newest route is the ninth.
		newest  string
		claim   int
		refused string
	}{
		{"a ninth Port for the prefix", nil, nil, nil, "192.0.2.0/24", 9, "192.0.2.0/24"},
		{"within the prefix", nil, nil, nil, "192.0.2.128/25", 9, "192.0.2.128/25"},
		{"around the prefix", nil, nil, nil, "0.0.0.0/0", 9, "192.0.2.0/24"},
		{"another prefix", nil, nil, nil, "198.51.100.0/24", 9, ""},
		{"a Port that has the prefix", nil, nil, nil, "0.0.0.0/0", 3, ""},
		{"prefixes that share nothing", func(i int) string { return fmt.Sprintf("192.0.2.%d/32", i) }, nil, nil, "0.0.0.0/0", 9, ""},
		{"one of the older ones in another VPC", nil, func(i int) string {
			if i == 1 {
				return "elsewhere"
			}
			return fmt.Sprintf("table-%d", i)
		}, nil, "192.0.2.0/24", 9, ""},
		{"one of the older ones to nowhere", nil, nil, func(i int) sdnv1alpha1.RouteTarget {
			if i == 1 {
				return sdnv1alpha1.RouteTarget{Blackhole: &sdnv1alpha1.RouteBlackholeTarget{}}
			}
			return to(i)
		}, "192.0.2.0/24", 9, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vpc := vpcWithCIDRs("t", "v", 100, "10.0.0.0/16")
			objs := []client.Object{vpc}
			addTable := func(name, vpc string) {
				objs = append(objs, &sdnv1alpha1.RouteTable{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "t", UID: types.UID(name)},
					Spec:       sdnv1alpha1.RouteTableSpec{VPCRef: sdnv1alpha1.LocalVPCRef{Name: vpc}},
				})
			}
			addTable("elsewhere", "other")
			var names []string
			for i := 1; i <= 9; i++ {
				claim := &sdnv1alpha1.PortClaim{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("router-%d", i), Namespace: "t"}}
				claim.Spec.VPCRef = &sdnv1alpha1.VPCRef{Name: "v"}
				claim.Status.IPs = []string{fmt.Sprintf("10.0.0.%d", 100-i)}
				addTable(fmt.Sprintf("table-%d", i), "v")

				dst, table, target := "192.0.2.0/24", fmt.Sprintf("table-%d", i), to(i)
				if i == 9 {
					dst, target = tc.newest, to(tc.claim)
				} else {
					if tc.dst != nil {
						dst = tc.dst(i)
					}
					if tc.table != nil {
						table = tc.table(i)
					}
					if tc.target != nil {
						target = tc.target(i)
					}
				}
				r := route(fmt.Sprintf("r%d", i), table, dst, target, time.Duration(10-i)*time.Hour)
				names = append(names, r.Name)
				objs = append(objs, claim, &r)
			}
			rec := &RouteReconciler{Client: egressClient(t, egressScheme(t), objs...)}
			for i, name := range names {
				key := types.NamespacedName{Namespace: "t", Name: name}
				if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
					t.Fatal(err)
				}
				got := &sdnv1alpha1.Route{}
				if err := rec.Get(context.Background(), key, got); err != nil {
					t.Fatal(err)
				}
				if got.Spec.RouteTableRef.Name == "elsewhere" {
					continue
				}
				cond := meta.FindStatusCondition(got.Status.Conditions, sdnv1alpha1.RouteConditionResolved)
				if i < 8 || tc.refused == "" {
					if got.Status.State != sdnv1alpha1.RouteStateActive {
						t.Errorf("%s: %+v, want Active", name, cond)
					}
					continue
				}
				if got.Status.State != sdnv1alpha1.RouteStateUnresolved || cond == nil || cond.Reason != "TooManyForwardingPorts" ||
					!strings.Contains(cond.Message, "from "+tc.refused+",") {
					t.Errorf("%s: %s, %+v; want it refused over %s", name, got.Status.State, cond, tc.refused)
				}
			}
		})
	}
}

// What counts toward the limit: a claim once, however many routes it has, and only
// routes that may take effect.
func TestForwardPortsFullCounts(t *testing.T) {
	const p, q = "192.0.2.0/24", "198.51.100.0/24"
	type spec struct {
		claim, table int
		dst          string
	}
	eight := func(dst string, n int) (out []spec) {
		for i := 1; i <= n; i++ {
			out = append(out, spec{i, i, dst})
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		routes []spec // oldest first; the last one is asked about
	}{
		{"a claim that already has the prefix", append(eight(p, 8), spec{9, 9, q}, spec{3, 3, "0.0.0.0/0"})},
		{"a route in Conflict", append(eight(p, 7), spec{8, 1, p}, spec{9, 9, p})},
		{"a refused route", append(append(eight(p, 8), eight(q, 7)...), spec{9, 9, "0.0.0.0/0"}, spec{10, 10, q})},
	} {
		tables := map[string]bool{}
		var routes []sdnv1alpha1.Route
		for i, r := range tc.routes {
			table := fmt.Sprintf("table-%d", r.table)
			tables[table] = true
			routes = append(routes, route(fmt.Sprintf("r%d", i), table, r.dst,
				sdnv1alpha1.RouteTarget{PortClaim: &sdnv1alpha1.LocalPortClaimRef{Name: fmt.Sprintf("router-%d", r.claim)}},
				time.Duration(100-i)*time.Hour))
		}
		if at, full := forwardPortsFull(&routes[len(routes)-1], tables, routes); full {
			t.Errorf("%s counts: refused over %s", tc.name, at)
		}
	}
}

// Of two tables with spec.default, the older is the VPC's default.
func TestRouteTableDefaultOldestWins(t *testing.T) {
	s := egressScheme(t)
	mk := func(name string, age time.Duration) *sdnv1alpha1.RouteTable {
		return &sdnv1alpha1.RouteTable{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "t", UID: types.UID(name),
				CreationTimestamp: metav1.NewTime(time.Now().Add(-age))},
			Spec: sdnv1alpha1.RouteTableSpec{VPCRef: sdnv1alpha1.LocalVPCRef{Name: "v"}, Default: true},
		}
	}
	c := egressClient(t, s, vpcWithCIDRs("t", "v", 100, "10.0.0.0/24"), mk("first", time.Hour), mk("second", 0))
	r := &RouteTableReconciler{Client: c}
	for _, n := range []string{"first", "second"} {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "t", Name: n}}); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[int32]bool{}
	for n, want := range map[string]metav1.ConditionStatus{"first": metav1.ConditionTrue, "second": metav1.ConditionFalse} {
		rt := &sdnv1alpha1.RouteTable{}
		if err := c.Get(context.Background(), types.NamespacedName{Namespace: "t", Name: n}, rt); err != nil {
			t.Fatal(err)
		}
		cond := meta.FindStatusCondition(rt.Status.Conditions, sdnv1alpha1.RouteTableConditionDefault)
		if cond == nil || cond.Status != want {
			t.Errorf("%s: Default = %+v, want %s", n, cond, want)
		}
		if rt.Status.ID == 0 || ids[rt.Status.ID] {
			t.Errorf("%s: id %d is zero or shared", n, rt.Status.ID)
		}
		ids[rt.Status.ID] = true
	}
}
