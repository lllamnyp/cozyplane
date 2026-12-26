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
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The ports the datapath rewrites sources to (docs/internals.md). It takes one
// with an insert into snat_rev or bridge_rev; SNATSweeper gives it back.

// How many source ports a node has towards one destination, and how many flows it
// holds: the constants of the same meaning in bpf/overlay.c.
const (
	MasqPorts       = 13616
	BridgePorts     = 64000
	BridgeNodePorts = 4096 // the last of BridgePorts, for the node's own connections
	SNATSourceFlows = 65536

	bridgePortBase = 1024
)

// Idle timeouts of the flows. They follow the kernel's conntrack: a connection
// must not lose its port here before the kernel would have forgotten it.
const (
	snatTCPEstablished = 5 * 24 * time.Hour
	snatTCPTransitory  = 120 * time.Second
	snatUDP            = 30 * time.Second
	snatUDPStream      = 120 * time.Second
	snatICMP           = 60 * time.Second

	// The quiet after which an established connection is over when the kernel sees
	// it and no longer tracks it, or when an older agent recorded it. Keepalive
	// every two hours, the default, shows within it (RFC 5382 REQ-5).
	snatTCPForgotten = 7440 * time.Second
	// The flows of an older agent say nothing about when they were last used.
	// Their pods get this long after the agent's start to use them, when the
	// kernel can be asked about them too.
	snatLegacyGrace = 120 * time.Second
	// The same when it can not, and only once their ports are needed.
	snatLegacyShort = 15 * time.Minute
	// A connection that is closed or was never answered, when others need room.
	snatOverGrace = 10 * time.Second
)

// Room is made when more than Full percent of the ports towards a destination, of
// a table or of what one client may have are taken, down to Free percent. The
// first pair is for flows that are over in all but name, the second for
// established connections that have only been quiet.
const (
	snatFull, snatFree           = 80, 70
	snatFullQuiet, snatFreeQuiet = 95, 90
)

// Bounds of the flows one sweep ends, and of those it chooses from to make room,
// and with them of its memory.
const (
	snatSweepBatch = 100000
	snatRoomBatch  = 200000
)

// snat_rev flags (SNAT_F_* in bpf/overlay.c).
const (
	snatFlagReply    = 1
	snatFlagFin      = 2
	snatFlagStream   = 4
	snatFlagFinReply = 8
	snatFlagRst      = 16
)

// SNATSweep is what one sweep did, and what it left.
type SNATSweep struct {
	Expired int // flows that were over
	Evicted int // flows ended early to make room for new ones
	// Unsure counts the flows kept because the kernel gave no answer about them.
	Unsure int
	// Masquerade and Bridge are the flows in each pair of tables.
	Masquerade, Bridge int
	// Legacy counts the flows still kept in ct_rev, where an older agent put them.
	Legacy int
	// Busiest names the destination closest to running out of ports: it has Taken
	// of its Limit.
	Busiest      string
	Taken, Limit int
	// Source names the client with the most flows, SourceFlows of SNATSourceFlows.
	Source      string
	SourceFlows int
}

// conntrackLookup reports whether the kernel tracks a client's connection to a
// server. Ports are in network order.
type conntrackLookup func(proto uint8, client, server net.IP, clientPort, serverPort uint16) (bool, error)

// SNATSweeper frees source ports. It is not safe for concurrent use.
type SNATSweeper struct {
	m       *Manager
	tracked conntrackLookup
	now     func() (uint64, error)
	start   uint64
	// conntrack is set once the kernel has known one of the flows: only then
	// does its silence about another one mean anything.
	conntrack bool
}

// NewSNATSweeper returns a sweeper of m's flows. Without conntrack in the kernel
// it still works, by the timeouts alone, and noConntrack says why.
func NewSNATSweeper(m *Manager) (s *SNATSweeper, noConntrack, err error) {
	start, err := monotonicNow()
	if err != nil {
		return nil, nil, err
	}
	s = &SNATSweeper{m: m, now: monotonicNow, start: start}
	ct, noConntrack := newConntrack()
	if noConntrack == nil {
		s.tracked = ct.tracks
	}
	return s, noConntrack, nil
}

// snatFlow is a flow of snat_rev or bridge_rev, or of ct_rev when an older agent
// recorded it.
type snatFlow struct {
	k      overlayCtRevKey
	v      overlaySnatRevVal
	legacy bool
}

func (f *snatFlow) bridge() bool { return f.k.Net != 0 }

// closed reports whether nothing more is expected of the connection.
func (f *snatFlow) closed() bool {
	const fins = snatFlagFin | snatFlagFinReply
	return f.v.Flags&fins == fins || f.v.Flags&snatFlagRst != 0
}

func (f *snatFlow) established() bool {
	return f.k.Proto == unix.IPPROTO_TCP && f.v.Flags&snatFlagReply != 0 &&
		f.v.Flags&(snatFlagFin|snatFlagFinReply|snatFlagRst) == 0
}

func (f *snatFlow) source() snatSource {
	return snatSource{bridge: f.bridge(), ip: f.v.To.ClientIp}
}

func (f *snatFlow) destination() snatDestination {
	p := int(htons(f.k.GwPort)) - bridgePortBase
	return snatDestination{
		net: f.k.Net, proto: f.k.Proto, remote: f.k.VpcIp, port: f.k.PodPort,
		node: f.bridge() && p >= BridgePorts-BridgeNodePorts,
	}
}

// snatSource is a client whose packets are rewritten.
type snatSource struct {
	bridge bool // it talks to a VPC pod through the north-south bridge
	ip     overlayAddr128
}

func (c snatSource) String() string {
	if c.bridge {
		return addr128ToIP(c.ip).String() + " to VPC pods"
	}
	return addr128ToIP(c.ip).String()
}

// snatDestination is an endpoint the rewritten packets go to. Each has the whole
// port range to itself.
type snatDestination struct {
	net    uint32 // the pod's VPC for the north-south bridge, 0 for the masquerade
	proto  uint8
	remote overlayAddr128
	port   uint16 // network order
	node   bool   // the bridge's ports for the node's own connections
}

func (d snatDestination) limit() int {
	switch {
	case d.net == 0:
		return MasqPorts
	case d.node:
		return BridgeNodePorts
	}
	return BridgePorts - BridgeNodePorts
}

func (d snatDestination) String() string {
	s := "icmp " + addr128ToIP(d.remote).String()
	to := net.JoinHostPort(addr128ToIP(d.remote).String(), fmt.Sprint(htons(d.port)))
	switch d.proto {
	case unix.IPPROTO_TCP:
		s = "tcp " + to
	case unix.IPPROTO_UDP:
		s = "udp " + to
	}
	if d.net != 0 {
		s += fmt.Sprintf(" in network %d", d.net)
	}
	if d.node {
		s += " from the node"
	}
	return s
}

// snatShare is something that is running out: over and quiet are how many of the
// flows that have a part of it must go, of those that are over in all but name and
// of any. It is nil while there is enough.
type snatShare struct {
	over, quiet int
}

func shareOf(flows int32, limit int) *snatShare {
	n := int(flows)
	if n <= limit/100*snatFull {
		return nil
	}
	s := &snatShare{over: n - limit/100*snatFree}
	if n > limit/100*snatFullQuiet {
		s.quiet = n - limit/100*snatFreeQuiet
	}
	return s
}

func (s *snatShare) pressed(f *snatFlow) bool {
	if s == nil {
		return false
	}
	if f.established() {
		return s.quiet > 0
	}
	return s.over > 0
}

func (s *snatShare) less() {
	if s != nil {
		s.over--
		s.quiet--
	}
}

// snatPass is one sweep in progress.
type snatPass struct {
	*SNATSweeper
	now uint64
	own map[overlayAddr128]bool
	// How many flows each has. Plain numbers: with every flow to a destination of
	// its own there are as many of these as flows.
	destinations map[snatDestination]int32
	sources      map[snatSource]int32
	tables       [2]int32 // the masquerade's and the bridge's
	out          SNATSweep
}

// Sweep frees the ports of flows that are over. A connection the kernel still
// tracks keeps its port however long it has been quiet.
func (s *SNATSweeper) Sweep() (SNATSweep, error) {
	now, err := s.now()
	if err != nil {
		return SNATSweep{}, err
	}
	own, err := ownAddrs()
	if err != nil {
		return SNATSweep{}, err
	}
	p := &snatPass{
		SNATSweeper: s, now: now, own: own,
		destinations: map[snatDestination]int32{}, sources: map[snatSource]int32{},
	}
	made, over, err := s.use()
	if err != nil {
		return p.out, err
	}
	if err := p.expire(); err != nil {
		return p.out, err
	}
	if err := p.makeRoom(); err != nil {
		return p.out, err
	}
	if err := p.settle(made, over); err != nil {
		return p.out, err
	}
	p.out.Masquerade, p.out.Bridge = int(p.tables[0]), int(p.tables[1])
	p.out.Limit = MasqPorts
	var busiest snatDestination
	for d, n := range p.destinations {
		if l := d.limit(); int(n)*p.out.Limit > p.out.Taken*l {
			busiest, p.out.Taken, p.out.Limit = d, int(n), l
		}
	}
	if p.out.Taken > 0 {
		p.out.Busiest = busiest.String()
	}
	for c, n := range p.sources {
		if int(n) > p.out.SourceFlows {
			p.out.Source, p.out.SourceFlows = c.String(), int(n)
		}
	}
	return p.out, nil
}

// readMap calls fn for every entry until it returns false. It reads in batches:
// the maps may have hundreds of thousands of entries.
func readMap[K, V any](m *ebpf.Map, fn func(*K, *V) bool) error {
	const batch = 4096
	keys, values := make([]K, batch), make([]V, batch)
	var cur ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cur, keys, values, nil)
		if err != nil && !isNotExist(err) {
			return fmt.Errorf("read %s: %w", m, err)
		}
		for i := range n {
			if !fn(&keys[i], &values[i]) {
				return nil
			}
		}
		if err != nil {
			return nil // that was the last batch
		}
	}
}

// each calls fn for every flow until it returns false. The flow is reused.
func (p *snatPass) each(fn func(f *snatFlow) bool) error {
	var f snatFlow
	more := true
	for _, m := range []*ebpf.Map{p.m.objs.SnatRev, p.m.objs.BridgeRev} {
		if err := readMap(m, func(k *overlayCtRevKey, v *overlaySnatRevVal) bool {
			f.k, f.v = *k, *v
			more = fn(&f)
			return more
		}); err != nil || !more {
			return err
		}
	}
	f = snatFlow{legacy: true}
	return readMap(p.m.objs.CtRev, func(k *overlayCtRevKey, v *overlayCtRevVal) bool {
		f.k, f.v.To = *k, *v
		f.v.LastSeen, f.v.Flags = p.start, snatFlagReply|snatFlagStream
		return fn(&f)
	})
}

func (p *snatPass) idle(f *snatFlow) time.Duration {
	if p.now <= f.v.LastSeen {
		return 0
	}
	return time.Duration(p.now - f.v.LastSeen)
}

// visible reports whether the flow passes through the kernel's stack, so that
// conntrack would know it. The bridge also serves pods, whose packets eBPF may
// hand over on its own.
func (p *snatPass) visible(f *snatFlow) bool {
	return p.conntrack && (!f.bridge() || p.own[f.v.To.ClientIp])
}

func (p *snatPass) timeout(f *snatFlow) time.Duration {
	switch f.k.Proto {
	case unix.IPPROTO_TCP:
		switch {
		case !f.established():
			return snatTCPTransitory
		case p.visible(f) && f.legacy:
			return snatLegacyGrace
		case p.visible(f) || f.legacy:
			return snatTCPForgotten
		}
		return snatTCPEstablished
	case unix.IPPROTO_UDP:
		if f.v.Flags&snatFlagStream != 0 {
			return snatUDPStream
		}
		return snatUDP
	default:
		return snatICMP
	}
}

func (p *snatPass) expire() error {
	if !p.conntrack {
		// See whether the kernel knows any of the flows in use.
		var fresh []snatFlow
		if err := p.each(func(f *snatFlow) bool {
			if f.legacy || p.idle(f) < snatUDP {
				fresh = append(fresh, *f)
			}
			return len(fresh) < 256
		}); err != nil {
			return err
		}
		for i := range fresh {
			if live, err := p.track(&fresh[i]); err == nil && live {
				break
			}
		}
	}
	var quiet []snatFlow
	if err := p.each(func(f *snatFlow) bool {
		if p.idle(f) > p.timeout(f) && len(quiet) < snatSweepBatch {
			quiet = append(quiet, *f)
		} else {
			p.count(f, 1)
		}
		return true
	}); err != nil {
		return err
	}
	for i := range quiet {
		f := &quiet[i]
		live, err := p.end(f, true)
		if err != nil {
			return err
		}
		if live {
			p.count(f, 1)
		} else {
			p.out.Expired++
		}
	}
	return nil
}

func (f *snatFlow) table() int {
	if f.bridge() {
		return 1
	}
	return 0
}

// count adds n to all that a flow has a part of. An older agent's flow only takes
// a port: it is in none of the tables that are counted.
func (p *snatPass) count(f *snatFlow, n int32) {
	p.destinations[f.destination()] += n
	if f.legacy {
		p.out.Legacy += int(n)
		return
	}
	p.sources[f.source()] += n
	p.tables[f.table()] += n
}

// makeRoom ends flows where ports, a table or a client's allowance run out: the
// closed ones first, then those that were never answered, then the quietest, and
// in each group those of clients with a large part of the table before the rest.
// Those the kernel tracks stay.
func (p *snatPass) makeRoom() error {
	destinations, sources := map[snatDestination]*snatShare{}, map[snatSource]*snatShare{}
	for d, n := range p.destinations {
		if s := shareOf(n, d.limit()); s != nil {
			destinations[d] = s
		}
	}
	for c, n := range p.sources {
		if s := shareOf(n, SNATSourceFlows); s != nil && (!c.bridge || !p.own[c.ip]) {
			sources[c] = s
		}
	}
	tables := [2]*snatShare{
		shareOf(p.tables[0], int(p.m.objs.SnatRev.MaxEntries())),
		shareOf(p.tables[1], int(p.m.objs.BridgeRev.MaxEntries())/8*7), // BRIDGE_POD_FLOWS
	}
	if len(destinations)+len(sources) == 0 && tables == [2]*snatShare{} {
		return nil
	}
	// needed reports whether a flow has to go. One on the node's own ports is not
	// ended for the sake of others.
	needed := func(f *snatFlow) bool {
		d := f.destination()
		if destinations[d].pressed(f) {
			return true
		}
		return !f.legacy && !d.node && (sources[f.source()].pressed(f) || tables[f.table()].pressed(f))
	}

	type candidate struct {
		snatFlow
		rank int
		big  bool
	}
	var room []candidate
	if err := p.each(func(f *snatFlow) bool {
		if !needed(f) {
			return true
		}
		c := candidate{snatFlow: *f, rank: 2}
		least := p.timeout(f)
		switch {
		case f.closed():
			c.rank, least = 0, snatOverGrace
		case f.v.Flags&snatFlagReply == 0:
			c.rank, least = 1, snatOverGrace
		case f.established() && f.legacy:
			least = min(least, snatLegacyShort)
		case f.established():
			least = min(least, snatTCPForgotten)
		case f.k.Proto == unix.IPPROTO_UDP:
			least = snatUDP
		}
		if p.idle(f) > least {
			c.big = p.sources[f.source()] > SNATSourceFlows/8
			room = append(room, c)
		}
		return len(room) < snatRoomBatch
	}); err != nil {
		return err
	}
	sort.Slice(room, func(i, j int) bool {
		a, b := &room[i], &room[j]
		switch {
		case a.rank != b.rank:
			return a.rank < b.rank
		case a.big != b.big:
			return a.big
		}
		return a.v.LastSeen < b.v.LastSeen
	})
	for i := range room {
		f := &room[i].snatFlow
		if !needed(f) {
			continue
		}
		// The kernel holds on to a connection for a while after both sides have
		// closed it, and to one that nobody answers.
		ask := room[i].rank == 2 || f.v.Flags&snatFlagRst != 0
		live, err := p.end(f, ask)
		if err != nil {
			return err
		}
		if live {
			continue
		}
		p.out.Evicted++
		p.count(f, -1)
		destinations[f.destination()].less()
		if !f.legacy {
			sources[f.source()].less()
			tables[f.table()].less()
		}
	}
	return nil
}

// end deletes a flow and with it frees its port, unless a packet has passed since
// the sweep read it, or ask is set and the kernel tracks it.
func (p *snatPass) end(f *snatFlow, ask bool) (live bool, err error) {
	if ask {
		live, err := p.track(f)
		if err != nil {
			p.out.Unsure++ // one more turn
			return true, nil
		}
		if live {
			return true, nil
		}
	}
	o := &p.m.objs
	rev, fwd := o.SnatRev, o.SnatFwd
	switch {
	case f.legacy:
		rev, fwd = o.CtRev, o.CtFwd
	case f.bridge():
		rev, fwd = o.BridgeRev, o.BridgeFwd
	}
	touched := func() (bool, error) {
		if f.legacy {
			return false, nil // the datapath moves it when it is used
		}
		var v overlaySnatRevVal
		if err := rev.Lookup(&f.k, &v); err != nil {
			if isNotExist(err) {
				return false, nil
			}
			return false, err
		}
		used := v.LastSeen != f.v.LastSeen
		if used {
			f.v = v
		}
		return used, nil
	}
	if used, err := touched(); err != nil || used {
		return used, err
	}
	// The index first: it must never name a port that already belongs to
	// another flow.
	fk := fwdKeyOf(&f.k, &f.v.To)
	var port uint16
	if err := fwd.Lookup(&fk, &port); err == nil && port == f.k.GwPort {
		if err := fwd.Delete(&fk); err != nil && !isNotExist(err) {
			return false, err
		}
		// A packet may have come in between. Put the index back, unless the
		// next one has already got another port.
		used, err := touched()
		if err != nil {
			return false, err
		}
		if used {
			err := fwd.Update(&fk, port, ebpf.UpdateNoExist)
			if err == nil {
				return true, nil
			}
			if !errors.Is(err, ebpf.ErrKeyExist) {
				return false, err
			}
		}
	}
	if err := rev.Delete(&f.k); err != nil && !isNotExist(err) {
		return false, err
	}
	return false, nil
}

// use reads the flow counts of snat_use: how many the datapath made for a client,
// and how many of them are over by the agent's last word.
func (s *SNATSweeper) use() (made, over map[snatSource]uint32, err error) {
	made, over = map[snatSource]uint32{}, map[snatSource]uint32{}
	err = readMap(s.m.objs.SnatUse, func(k *overlaySnatUseKey, n *uint32) bool {
		c := snatSource{bridge: k.Bridge != 0, ip: k.Ip}
		if k.Over != 0 {
			over[c] = *n
		} else {
			made[c] = *n
		}
		return true
	})
	return made, over, err
}

// settle writes down how many of the flows made by the start of the sweep are over
// now. Those made while it ran may count twice until the next one.
func (p *snatPass) settle(made, over map[snatSource]uint32) error {
	use := p.m.objs.SnatUse
	for c, n := range made {
		left := 0
		if c.ip == (overlayAddr128{}) {
			left = int(p.tables[1])
		} else {
			left = int(p.sources[c])
		}
		k := overlaySnatUseKey{Ip: c.ip}
		if c.bridge {
			k.Bridge = 1
		}
		kOver := k
		kOver.Over = 1
		if left == 0 {
			// Gone, unless it is back already.
			var now uint32
			if err := use.Lookup(&k, &now); err == nil && now == n {
				// In this order a client is never charged for what is over.
				for _, k := range []*overlaySnatUseKey{&k, &kOver} {
					if err := use.Delete(k); err != nil && !isNotExist(err) {
						return fmt.Errorf("forget a client: %w", err)
					}
				}
				continue
			}
		}
		want := n - uint32(left)
		if have, ok := over[c]; ok && have == want {
			continue
		}
		if err := use.Put(&kOver, want); err != nil {
			return fmt.Errorf("count the flows of a client: %w", err)
		}
	}
	return nil
}

// track asks the kernel about a flow.
func (s *SNATSweeper) track(f *snatFlow) (bool, error) {
	if s.tracked == nil || (f.k.Proto != unix.IPPROTO_TCP && f.k.Proto != unix.IPPROTO_UDP) {
		return false, nil
	}
	v := &f.v.To
	live, err := s.tracked(f.k.Proto, addr128ToIP(v.ClientIp), addr128ToIP(serverOf(&f.k, v)), v.ClientPort, f.k.PodPort)
	if err != nil {
		return false, fmt.Errorf("look a flow up in conntrack: %w", err)
	}
	s.conntrack = s.conntrack || live
	return live, nil
}

// ownAddrs is the node's own addresses.
func ownAddrs() (map[overlayAddr128]bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list the node's addresses: %w", err)
	}
	own := map[overlayAddr128]bool{}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, err := addr128(n.IP); err == nil {
				own[ip] = true
			}
		}
	}
	return own, nil
}

// serverOf is the address the client itself talks to.
func serverOf(k *overlayCtRevKey, v *overlayCtRevVal) overlayAddr128 {
	if k.Net == 0 {
		return k.VpcIp // the masquerade: the roles are inverted
	}
	return v.FabricIp
}

func fwdKeyOf(k *overlayCtRevKey, v *overlayCtRevVal) overlayCtFwdKey {
	return overlayCtFwdKey{
		Proto: k.Proto, Net: k.Net, ClientIp: v.ClientIp, FabricIp: serverOf(k, v),
		ClientPort: v.ClientPort, PodPort: k.PodPort,
	}
}

// snat_stats counters (SNATS_* in bpf/overlay.c).
var snatStatNames = []string{"exhausted", "table_full", "source_limit"}

// SNATDrops returns the packets dropped for want of a port, by reason.
func (m *Manager) SNATDrops() (map[string]uint64, error) {
	out := map[string]uint64{}
	for i, name := range snatStatNames {
		var n uint64
		if err := m.objs.SnatStats.Lookup(uint32(i), &n); err != nil {
			return nil, err
		}
		out[name] = n
	}
	return out, nil
}

// conntrack asks the kernel about single connections, over one netlink socket.
type conntrack struct {
	sockets map[int]*nl.SocketHandle
}

func newConntrack() (*conntrack, error) {
	s, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("open a conntrack socket: %w", err)
	}
	if err := s.SetReceiveTimeout(&nl.SocketTimeoutTv); err != nil {
		return nil, err
	}
	c := &conntrack{sockets: map[int]*nl.SocketHandle{unix.NETLINK_NETFILTER: {Socket: s}}}
	// A kernel without conntrack refuses the question itself.
	if _, err := c.tracks(unix.IPPROTO_UDP, net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1), 0, 0); err != nil {
		return nil, fmt.Errorf("query conntrack: %w", err)
	}
	return c, nil
}

type ctGetHeader struct{ family uint8 }

func (h ctGetHeader) Len() int          { return 4 }
func (h ctGetHeader) Serialize() []byte { return []byte{h.family, 0, 0, 0} } // struct nfgenmsg

// tracks looks for the reply direction, server to client: unlike the original
// one it is the same when a service address was translated to the server.
func (c *conntrack) tracks(proto uint8, client, server net.IP, clientPort, serverPort uint16) (bool, error) {
	family, src, dst := uint8(unix.AF_INET6), nl.CTA_IP_V6_SRC, nl.CTA_IP_V6_DST
	if c4, s4 := client.To4(), server.To4(); c4 != nil && s4 != nil {
		family, src, dst, client, server = unix.AF_INET, nl.CTA_IP_V4_SRC, nl.CTA_IP_V4_DST, c4, s4
	}
	port := func(p uint16) []byte { return binary.NativeEndian.AppendUint16(nil, p) }
	tuple := nl.NewRtAttr(unix.NLA_F_NESTED|nl.CTA_TUPLE_ORIG, nil)
	ips := tuple.AddRtAttr(unix.NLA_F_NESTED|nl.CTA_TUPLE_IP, nil)
	ips.AddRtAttr(src, server)
	ips.AddRtAttr(dst, client)
	l4 := tuple.AddRtAttr(unix.NLA_F_NESTED|nl.CTA_TUPLE_PROTO, nil)
	l4.AddRtAttr(nl.CTA_PROTO_NUM, []byte{proto})
	l4.AddRtAttr(nl.CTA_PROTO_SRC_PORT, port(serverPort))
	l4.AddRtAttr(nl.CTA_PROTO_DST_PORT, port(clientPort))

	req := nl.NewNetlinkRequest(unix.NFNL_SUBSYS_CTNETLINK<<8|nl.IPCTNL_MSG_CT_GET, unix.NLM_F_ACK)
	req.Sockets = c.sockets
	req.AddData(ctGetHeader{family: family})
	req.AddData(tuple)
	_, err := req.Execute(unix.NETLINK_NETFILTER, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return err == nil, err
}
