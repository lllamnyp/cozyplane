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

import "fmt"

// RouteKind is a vpc_routes entry kind (RT_* in bpf/overlay.c).
type RouteKind uint8

const (
	RouteLocal      RouteKind = 1
	RoutePeer       RouteKind = 2
	RouteNAT        RouteKind = 3
	RouteInternet   RouteKind = 4
	RouteBlackhole  RouteKind = 5
	RouteUnresolved RouteKind = 6
	RoutePort       RouteKind = 7
)

// Route is one vpc_routes entry: within route table Table, CIDR goes to Kind
// (and, for RouteNAT, NAT gateway NATGateway; for RoutePort, the Port with VPC
// address Port).
type Route struct {
	Table      uint32
	CIDR       string
	Kind       RouteKind
	NATGateway uint16
	Port       string
}

// SyncRoutes makes vpc_routes and rt_port exactly `want` (docs/vpc-egress.md
// §5.1). rt_port goes first: a new route to a Port finds its Port. Two
// entries for one {table, CIDR} are an error: the agent resolves precedence
// before it calls this.
func (m *Manager) SyncRoutes(want []Route) error {
	w := map[overlayLpmKey]overlayRtVal{}
	hops := map[overlayLpmKey]overlayAddr128{}
	for _, r := range want {
		key, err := lpmKey(r.Table, r.CIDR)
		if err != nil {
			return err
		}
		if _, dup := w[key]; dup {
			return fmt.Errorf("route table %d: two entries for %s", r.Table, r.CIDR)
		}
		w[key] = overlayRtVal{Kind: uint8(r.Kind), Natgw: r.NATGateway}
		if r.Kind == RoutePort {
			hop, err := addr128Str(r.Port)
			if err != nil {
				return fmt.Errorf("route table %d: %s: %w", r.Table, r.CIDR, err)
			}
			hops[key] = hop
		}
	}
	if err := syncMap(m.objs.RtPort, hops); err != nil {
		return err
	}
	return syncMap(m.objs.VpcRoutes, w)
}

// ForwardPorts is how many Ports of a VPC may forward from one prefix (FWD_PORTS
// in bpf/overlay.c, maxForwardPorts in the controller).
const ForwardPorts = 8

// ForwardSource is a prefix outside VPC Net that Ports of it may forward from.
type ForwardSource struct {
	Net  uint32
	CIDR string
}

// SyncForwardSources makes fwd_src exactly `want`: the VPC addresses of the Ports
// that may send packets into the VPC from each prefix (docs/vpc-egress.md §3.4).
func (m *Manager) SyncForwardSources(want map[ForwardSource][]string) error {
	w := map[overlayLpmKey]overlayFwdPorts{}
	for src, ips := range want {
		key, err := lpmKey(src.Net, src.CIDR)
		if err != nil {
			return err
		}
		if len(ips) > ForwardPorts {
			return fmt.Errorf("net %d: %d Ports forward from %s, at most %d fit", src.Net, len(ips), src.CIDR, ForwardPorts)
		}
		var v overlayFwdPorts
		for i, s := range ips {
			if v.Ip[i], err = addr128Str(s); err != nil {
				return err
			}
		}
		w[key] = v
	}
	return syncMap(m.objs.FwdSrc, w)
}

// PortTable assigns a local Port {net, VPC IP} its route table.
type PortTable struct {
	Net uint32
	IP  string
}

// SyncPortTables makes port_rt exactly `want`.
func (m *Manager) SyncPortTables(want map[PortTable]uint32) error {
	w := map[overlayLocalKey]uint32{}
	for p, table := range want {
		ip, err := addr128Str(p.IP)
		if err != nil {
			return err
		}
		w[overlayLocalKey{Net: p.Net, Ip: ip}] = table
	}
	return syncMap(m.objs.PortRt, w)
}

// route_drops reasons (RTD_* in bpf/overlay.c), named as in
// docs/vpc-egress.md §4.6.
var routeDropNames = map[uint32]string{
	0: "blackhole",
	1: "unresolved",
	2: "no_floating_ip",
	3: "no_route",
	4: "no_port",
}

// RouteDrops returns route_drops as {net: {reason: count}}.
func (m *Manager) RouteDrops() (map[uint32]map[string]uint64, error) {
	out := map[uint32]map[string]uint64{}
	var k overlayRouteDropKey
	var v uint64
	it := m.objs.RouteDrops.Iterate()
	for it.Next(&k, &v) {
		name, ok := routeDropNames[k.Reason]
		if !ok {
			continue
		}
		if out[k.Net] == nil {
			out[k.Net] = map[string]uint64{}
		}
		out[k.Net][name] = v
	}
	return out, it.Err()
}
