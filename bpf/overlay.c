// SPDX-License-Identifier: GPL-2.0
//
// cozyplane datapath: per-network (VPC) Geneve overlay with placement-independent
// enforcement.
//
// Every packet is inspected at two hooks it always traverses regardless of pod
// placement:
//
//   - cozyplane_from_pod, at the ingress of a pod's host-side veth: all egress.
//   - cozyplane_to_pod, at the egress of a pod's host-side veth: all ingress
//     (every delivery path — same-node redirect, cross-node decap+redirect, the
//     node->pod bridge — leaves via the destination veth, so this hook sees it).
//
// Pod locality determines only *transport*, never whether a packet is checked:
// same-node pod-to-pod is delivered by an eBPF redirect (through to_pod), not a
// kernel-routing shortcut, so co-located pods cannot bypass policy.
//
// Everything a tenant pod addresses is keyed by (network id, IP), never by IP
// alone, so two VPCs may use overlapping CIDRs: their pods can share an IP and
// still be told apart by the network scope. The default/system network (id 0,
// tunnel VNI = the configured default) keeps unique cluster-pod-CIDR addresses
// and is delivered by the kernel (the fabric bridge relies on that), so only
// genuine VPC overlay traffic takes the eBPF delivery path below.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_ARP  0x0806
#define ARPOP_REQUEST 1
#define ARPOP_REPLY   2
#define AF_INET 2 // for bpf_redir_neigh.nh_family (vmlinux.h carries no macros)
#define AF_INET6 10
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#define PACKET_HOST      0 // skb->pkt_type: addressed to this host
#define PACKET_OTHERHOST 3 // skb->pkt_type: addressed to another host's MAC
#define LINK_LOCAL_GW 0xA9FE0101 // 169.254.1.1 (host order)

// The hairpin loopback: when a ServiceVIP backend dials its own service and
// selects itself, the client half is SNAT'd to this address so the two
// directions of the flow stay distinguishable inside one pod. Never routed —
// the whole flow lives on one veth (out and straight back in).
#define SVC_LOOPBACK 0xA9FE2A01 // 169.254.42.1 (host order)
#define SVC_LOOPBACK6 { { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0x01 } }

// ARP over Ethernet/IPv4 (the 28-byte payload after the Ethernet header).
struct arp_eth {
	__be16 htype;
	__be16 ptype;
	__u8   hlen;
	__u8   plen;
	__be16 op;
	__u8   sha[6]; // sender hardware address
	__be32 sip;    // sender IP
	__u8   tha[6]; // target hardware address
	__be32 tip;    // target IP
} __attribute__((packed));

// A 6-byte MAC in an 8-byte cell.
struct cozy_mac {
	__u8 addr[6];
	__u8 pad[2];
};

#define IPPROTO_ICMP   1
#define IPPROTO_TCP    6
#define IPPROTO_UDP    17
#define IPPROTO_ICMPV6 58

// Netfilter is entirely absent from the datapath: the fabric<->VPC bridge NAT
// (north-south) is done here in eBPF with a small connection table, not
// iptables. Packet offsets for an IPv4 frame with no IP options (ihl == 5).
#define ETH_HLEN     14
#define IP_HDR_OFF   ETH_HLEN
#define IP_CSUM_OFF  (IP_HDR_OFF + 10)
#define IP_SADDR_OFF (IP_HDR_OFF + 12)
#define IP_DADDR_OFF (IP_HDR_OFF + 16)
#define L4_OFF       (IP_HDR_OFF + 20)
#define L4_SPORT_OFF (L4_OFF + 0)
#define L4_DPORT_OFF (L4_OFF + 2)
#define TCP_CSUM_OFF (L4_OFF + 16)
#define UDP_CSUM_OFF (L4_OFF + 6)
#define ICMP_CSUM_OFF (L4_OFF + 2)
#define ICMP_ID_OFF   (L4_OFF + 4)
#define ICMP_ECHO_REPLY   0
#define ICMP_ECHO_REQUEST 8
#define ICMP_DEST_UNREACH  3
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAM_PROB    12

// An ICMPv4 error embeds the original packet: its IPv4 header + at least the
// first 8 L4 bytes, right after the 8-byte ICMP header. Offsets assume an
// options-free embedded header (checked: version/ihl must read 0x45).
#define EMB_IP_OFF       (L4_OFF + 8)
#define EMB_IP_PROTO_OFF (EMB_IP_OFF + 9)
#define EMB_IP_CSUM_OFF  (EMB_IP_OFF + 10)
#define EMB_SADDR_OFF    (EMB_IP_OFF + 12)
#define EMB_DADDR_OFF    (EMB_IP_OFF + 16)
#define EMB_L4_OFF       (EMB_IP_OFF + 20)
#define EMB_SPORT_OFF    (EMB_L4_OFF)
#define EMB_DPORT_OFF    (EMB_L4_OFF + 2)
#define EMB_UDP_CSUM_OFF (EMB_L4_OFF + 6)

// IPv6 fabric-bridge offsets: a fixed 40-byte header (no extension headers on
// the inner VPC traffic the bridge handles). No L3 checksum exists in IPv6, so a
// v6 address rewrite touches only the L4 (pseudo-header) checksum — but over all
// 16 bytes, and for ICMPv6 too (unlike ICMPv4, whose csum ignores the IP header).
#define IP6_HDR_OFF   ETH_HLEN
#define IP6_SADDR_OFF (IP6_HDR_OFF + 8)
#define IP6_DADDR_OFF (IP6_HDR_OFF + 24)
#define L4_OFF6       (IP6_HDR_OFF + 40)
#define L4_SPORT_OFF6 (L4_OFF6 + 0)
#define L4_DPORT_OFF6 (L4_OFF6 + 2)
#define TCP_CSUM_OFF6  (L4_OFF6 + 16)
#define UDP_CSUM_OFF6  (L4_OFF6 + 6)
#define ICMP6_CSUM_OFF (L4_OFF6 + 2)
#define ICMP6_ID_OFF   (L4_OFF6 + 4)
#define ICMP6_ECHO_REQUEST 128
#define ICMP6_ECHO_REPLY   129

#define ICMP6_NEIGH_SOLICIT 135
#define ICMP6_NEIGH_ADVERT  136
// Neighbor Solicitation layout (fixed IPv6 header assumed): 4-byte
// flags/reserved word, 16-byte target, then options (source link-layer
// address, type 1, 8 bytes, when present).
#define NDP_FLAGS_OFF  (L4_OFF6 + 4)
#define NDP_TARGET_OFF (L4_OFF6 + 8)
#define NDP_OPT_OFF    (L4_OFF6 + 24)
#define NDP_OPT_MAC_OFF (NDP_OPT_OFF + 2)

// An ICMPv6 error (type < 128, RFC 4443) embeds the original packet after the
// 8-byte ICMPv6 header: a fixed 40-byte IPv6 header (extension headers are not
// handled — nexthdr must read TCP/UDP directly) + at least 8 L4 bytes.
#define EMB6_IP_OFF       (L4_OFF6 + 8)
#define EMB6_NEXTHDR_OFF  (EMB6_IP_OFF + 6)
#define EMB6_SADDR_OFF    (EMB6_IP_OFF + 8)
#define EMB6_DADDR_OFF    (EMB6_IP_OFF + 24)
#define EMB6_L4_OFF       (EMB6_IP_OFF + 40)
#define EMB6_SPORT_OFF    (EMB6_L4_OFF)
#define EMB6_DPORT_OFF    (EMB6_L4_OFF + 2)
#define EMB6_UDP_CSUM_OFF (EMB6_L4_OFF + 6)

// ports-map value layout: bit 31 flags a VPC egress-gateway leg; the low bits
// are the network id (VNIs stay far below 2^23, see TUN_F_GATEWAY).
#define PORT_F_GATEWAY (1u << 31)
#define PORT_NET(v) ((v) & ~PORT_F_GATEWAY)

// Gateway-forwarded traffic may carry an off-VPC source (the internet) into a
// tenant pod, which the ingress anti-spoof check would otherwise drop. It is
// blessed in-kernel only: same-node via skb->mark, cross-node via a flag bit
// inside the 24-bit Geneve VNI (so the receiving node can re-mark after decap).
// Tenants cannot forge either.
#define GW_MARK        0x100000  // bit 20: clear of kube-proxy (0x4000/0x8000) and Cilium magic
#define SG_OK          0x200000  // bit 21: from_overlay already enforced security groups (TLV)
#define NS_MARK        0x400000  // bit 22: pod-originated north-south (subject to SG); host-
                                 // originated (kubelet) reaches the bridge unmarked and exempt
#define RT_HOP         0x800000  // bit 23: vpc_egress routed this packet to the Port it is delivered to
#define RT_FWD         0x1000000 // bit 24: forwarded by a Port a route names as target, from_router admitted
                                 // its source (docs/vpc-egress.md §3.4)
#define TUN_F_GATEWAY  (1 << 23) // top bit of the Geneve VNI; real VNIs are < 2^23

// Security-group identity TLV (docs/security-groups.md). The source node stamps
// a grouped source pod's net, taken from its veth, into a Geneve option on
// cross-node encap. The destination reads the source's groups from its own
// sg_members under that net. Read in from_overlay, the only place tunnel
// metadata is visible.
#define SG_OPT_CLASS  0xC0FE // cozyplane private Geneve option class
#define SG_OPT_TYPE_V1 1     // {src_net, u64 group bitmap}: still accepted, bitmap ignored
#define SG_OPT_TYPE    3
struct sg_geneve_opt {
	__be16 opt_class;
	__u8 type;
	__u8 length;   // in 4-byte units of opt_data: 4 bytes -> 1
	__u32 src_net; // host order (both ends are cozyplane)
} __attribute__((packed));

// sg_geneve_opt_v1 is the option a node from before SG_OPT_TYPE sends; it is
// also the read buffer, since reading fails on options larger than the buffer.
struct sg_geneve_opt_v1 {
	__be16 opt_class;
	__u8 type;
	__u8 length;
	__u32 src_net;
	__u64 srcmap;
} __attribute__((packed));


// Shared Geneve MAC: the encap path rewrites the inner Ethernet destination to
// it so a decapped default-network frame is PACKET_HOST on arrival and the
// kernel forwards it to the local pod. VPC frames are redirected by
// from_overlay before the kernel routes them, so the MAC is immaterial there.
#define OVERLAY_DMAC { 0x02, 0xcf, 0xcf, 0xcf, 0xcf, 0xcf }
// A VPC frame does carry two marks there, for packets of a route to a Port
// (docs/vpc-egress.md §5.2). They cost no bytes, unlike a Geneve option, so a
// full-size packet still fits the underlay. Only this datapath writes them: every
// encapsulation overwrites the MAC the pod sent.
//   02:cf:ce:<route table id>  deliver to the Port that table routes the packet to
//   02:cf:cd:00:00:00          forwarded by such a Port, its source is admitted
#define RT_DMAC_HOP 0xce
#define RT_DMAC_FWD 0xcd
// GATEWAY_MAC is the MAC of every host veth; it must match GatewayMAC in api/sdn/v1alpha1.
#define GATEWAY_MAC { 0x02, 0x43, 0x5a, 0x50, 0x4c, 0x4e }
// Source MAC of host-routed overlay frames: geneve_rx drops a frame sourced from its own (shared) MAC.
#define OVERLAY_HOST_MACS { 0x02, 0xcf, 0xcf, 0xcf, 0xcf, 0xcf, 0x02, 0xcf, 0xcf, 0xcf, 0xcf, 0xce }

char __license[] SEC("license") = "GPL";

// A 128-bit address in network byte order. IPv4 is stored in its RFC 6052
// (NAT64) form 64:ff9b::a.b.c.d — a routable v6 address, so a future cross-family
// translator's 64:ff9b::v4 matches these map entries. (Well-known prefix for now;
// a network-specific prefix is a later config knob behind NAT64_PREFIX.) All map
// addresses are this type; the hooks map each packet's v4 or v6 addresses into it.
struct addr128 {
	__u8 b[16];
};

// The NAT64 well-known prefix 64:ff9b::/96, as the leading 12 bytes.
#define NAT64_PREFIX { 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 }

// v4_to_128 writes a v4 address (network order, as in the packet) into its
// NAT64-mapped 128-bit form.
static __always_inline void v4_to_128(struct addr128 *a, __u32 v4)
{
	__u8 pfx[12] = NAT64_PREFIX;
	__builtin_memcpy(a->b, pfx, 12);
	__builtin_memcpy(&a->b[12], &v4, 4);
}

// v4_of_128 reads the v4 address out of a NAT64-mapped 128-bit address (network
// order). Used only where the family is known to be v4.
static __always_inline __u32 v4_of_128(const struct addr128 *a)
{
	__u32 v4;
	__builtin_memcpy(&v4, &a->b[12], 4);
	return v4;
}

// v6_link_scoped reports whether a v6 address is link-local (fe80::/10) or
// multicast (ff00::/8). Such traffic — neighbour discovery (NS/NA) to the pod's
// on-link gateway, router solicitations, etc. — never leaves the pod<->host-veth
// link, so it bypasses VPC overlay delivery and the isolation check: the kernel
// and the host veth (which owns the gateway address) handle it. Without this,
// a pod's NS to its gateway's solicited-node multicast looks like off-net VPC
// egress and the isolation check drops it.
static __always_inline int v6_link_scoped(const struct addr128 *a)
{
	if (a->b[0] == 0xff) // ff00::/8 multicast
		return 1;
	if (a->b[0] == 0xfe && (a->b[1] & 0xc0) == 0x80) // fe80::/10 link-local
		return 1;
	return 0;
}

// Scoped LPM key: {network id, address}. Entries always fully specify the
// network id (prefixlen >= 32), so a lookup only ever matches within its own
// scope — the same address in two networks resolves independently. The address
// is 128-bit, so a fully-specified v4 entry has prefixlen 32 + 128 = 160.
struct lpm_key {
	__u32 prefixlen;
	__u32 scope_net;
	struct addr128 addr;
};

// A local pod, keyed by (network id, IP): overlapping VPCs may host the same IP.
struct local_key {
	__u32 net;
	struct addr128 ip;
};

// A local pod endpoint: its host-side veth ifindex and pod-interface MAC.
struct endpoint {
	__u32 ifindex;
	__u8 mac[6];
	__u8 pad[2];
};

// remotes: (scope net, dst IP / node pod CIDR) -> remote node IP (host order).
// Node pod CIDRs live at scope 0 (default network); VPC pod /32s at scope=VNI.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, __u32);
	// Sized for PODS, not nodes: with a flat pool the default network keys
	// remotes per pod (docs/api-groups.md), so 4096 would have been a cluster-
	// wide pod cap, not a node cap.
	__uint(max_entries, 131072);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} remotes SEC(".maps");

// node_remotes: a node address (any NIC) -> that node's Geneve underlay IP (host
// order, same encoding as `remotes`). A default-network pod's reply to — or
// dial of — a node address is encapsulated to that node over the overlay, so the
// underlay only ever carries node source IPs. Without it the reply falls to the
// kernel and hits the wire with a *pod* source, which a spoof-guarding fabric
// (e.g. OCI) drops — silently black-holing every cross-node node<->pod flow
// (hostNetwork apiserver -> webhook pod is the one that bites first). Exact /128
// keys (node addresses are underlay handles, not tenant-scoped CIDRs). Populated
// by the agent from each node's InternalIP plus its advertised default-route
// source address.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, __u32);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} node_remotes SEC(".maps");

// networks: (scope net, CIDR) -> destination net id. A VPC's own CIDR is stored
// at its own scope; a peering adds each side's CIDR under the other's scope.
// Absent => 0 (the default network).
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, __u32);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} networks SEC(".maps");

// ports: host-side veth ifindex -> network id of the attached pod.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} ports SEC(".maps");

// locals: (network id, pod IP) -> endpoint, for pods on this node.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct local_key);
	__type(value, struct endpoint);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} locals SEC(".maps");

// A directed (source net, destination net) pair of peered networks.
struct peer_key {
	__u32 src_net;
	__u32 dst_net;
};

// peers: presence permits traffic from src_net to dst_net when the two differ.
// The agent writes both directions of a peering, so lookups never normalize.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct peer_key);
	__type(value, __u8);
	__uint(max_entries, 4096);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} peers SEC(".maps");

// nets_allowed: same network, or two networks connected by a VPC peering.
static __always_inline int nets_allowed(__u32 src, __u32 dst)
{
	if (src == dst)
		return 1;
	struct peer_key key = { .src_net = src, .dst_net = dst };
	return bpf_map_lookup_elem(&peers, &key) != NULL;
}

// A VPC's egress gateway, from the agent's own point of view.
struct gw_entry {
	struct addr128 gw_ip; // the gateway's VPC-leg address (network byte order)
	__u32 node_ip;        // 0 if the gateway is on this node, else its node (host order)
	__u32 pad;
};

// gateways: network id -> egress gateway. Off-VPC traffic from a pod in the
// network is delivered to the gateway instead of being dropped.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct gw_entry);
	__uint(max_entries, 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} gateways SEC(".maps");

// bridges: fabric IP (unique, from the node pod CIDR — network byte order) ->
// the pod's (network id, VPC IP). A plain /32 route sends the fabric IP to the
// pod's veth; to_pod NATs it fabric->vpc and masquerades the client to the
// gateway. Replaces the per-pod iptables DNAT + fwmark policy routing.
struct bridge_ep {
	__u32 net;
	__u32 pad;
	struct addr128 vpc_ip; // network byte order
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, struct bridge_ep);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bridges SEC(".maps");

// floating: externally-routable IP (network order) -> the bound pod's {net, VPC
// IP} (reusing struct bridge_ep). The bridges map turned outward: instead of a
// fabric IP from the node pod CIDR, the key is a public address. EVERY node
// programs it, not just the pod's host: the node that attracts the traffic and
// the node that hosts the pod are decided separately (docs/floating-ha.md), so
// from_uplink must be able to resolve a floating address on a node that has no
// local pod for it and forward it over the overlay. from_uplink redirects (or
// encapsulates) an inbound packet into the pod's veth; to_pod DNATs public->VPC
// (keeping the client's source), and from_pod SNATs the pod's egress the other
// way — straight out the host's own uplink, so the reply never returns via the
// announcer. A true public IP: the same address inbound and outbound, no
// masquerade, no gateway, no conntrack.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, struct bridge_ep);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} floating SEC(".maps");

// floating_egress is the reverse of `floating`: (net, VPC IP) -> publicIP. A
// floating pod's off-net egress is SNATed from its public IP through this map,
// so a reply to an inbound connection and a connection the pod originates are
// the same stateless rewrite (no float_ct). Keyed like `locals`.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct local_key);
	__type(value, struct addr128); // publicIP, network order
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} floating_egress SEC(".maps");

// ---------------------------------------------------------------------------
// The VPC NAT gateway (docs/north-south.md § increment 2): a VPC's many-to-one
// egress, SNATed in eBPF to an address the TENANT owns, drawn from its pool.
//
// It replaces the per-VPC gateway POD, and the reason that pod existed is the
// reason this is not simply masq_snat with another address: masq_snat identifies
// a default-network pod by its ADDRESS (is_masq_src), at the uplink. That is
// impossible for a VPC — tenant CIDRs overlap by design, so a source address at
// the uplink names no one. The tenant is knowable only at the pod's veth, where
// ports[ifindex] gives the net. So the SNAT happens there, which means the
// connection state lives on the POD's node while the reply comes back to whichever
// node attracts the NAT address.
//
// Hence the sharding: one address per VPC, and each node draws its masquerade
// ports from its OWN range. A reply is demuxed by port -> owning node and, if that
// is not us, forwarded over the overlay to the node holding the ct entry. Egress
// stays distributed (no hairpin, no per-VPC single point of failure — tenet 1: the
// gateway is a boundary, not a hop), and the VPC still leaves the cluster wearing
// exactly one address of its own (tenet 8).
//
// Ports need no carve-out around the host's ranges the way MASQ_PORT_* does: the
// source address is the VPC's, never the node's, so a VPC flow can never collide
// with one of the node's own connections.
#define NAT_PORT_BASE  1024
#define NAT_SHARD_SPAN 4032  // concurrent flows per node, per VPC
#define NAT_SHARDS     16    // ... across up to this many nodes (1024 + 16*4032 = 65536)

struct vpc_nat {
	struct addr128 ip;  // the VPC's v4 egress identity (NAT64 form, network order)
	struct addr128 ip6; // the VPC's v6 egress identity (network order); zero = none
	__u32 port_base;    // THIS node's shard, shared across families (the ct tables
	__u32 port_span;    // are addr128-keyed, so a v4 and v6 flow can share a port)
};

// vpc_nat: net -> this node's shard of the VPC's NAT address. Written by the agent.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32); // net (VNI)
	__type(value, struct vpc_nat);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} vpc_nat SEC(".maps");

// nat_of: a VPC NAT address -> its net. How an inbound reply learns whose it is.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, __u32); // net
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_of SEC(".maps");

struct nat_shard_key {
	struct addr128 ip;
	__u16 shard;
	__u16 pad;
};

// nat_owner: {NAT address, port shard} -> the Geneve endpoint of the node whose
// snat_rev holds those flows. The demux that keeps egress distributed.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct nat_shard_key);
	__type(value, __u32); // node IP, host order (as remotes stores it)
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_owner SEC(".maps");

// ---------------------------------------------------------------------------
// VPC egress: route tables and NAT gateways (docs/vpc-egress.md).
//
// vpc_nat, nat_of and nat_owner above are no longer read or written: the
// definitions stay because dropping or reshaping a pinned map strands or rejects
// the pin on every upgraded node (§5.1).

// RT_DONE marks a packet vpc_egress has routed and handed back to from_pod
// (local, peer, no table, or no match) so from_pod does not tail-call it again.
// from_pod clears it on entry; a pod cannot forge it, because the kernel clears
// a packet's mark when it leaves the pod's network namespace (§5.2).
#define RT_DONE 0x040000 // bit 18

// vpc_routes entry kinds (§5.1).
#define RT_LOCAL      1
#define RT_PEER       2
#define RT_NAT        3
#define RT_INTERNET   4
#define RT_BLACKHOLE  5
#define RT_UNRESOLVED 6
#define RT_PORT       7

struct rt_val {
	__u8 kind;
	__u8 pad;
	__u16 natgw; // NAT gateway id, for RT_NAT
};

// port_rt: a local VPC Port {net, VPC IP} -> its route table id. Absent means the
// Port has no table: only its local and peer routes apply.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct local_key);
	__type(value, __u32);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} port_rt SEC(".maps");

// vpc_routes: {table id, prefix} -> route. The agent copies each VPC's local and
// peer CIDRs into every table of the VPC, so one longest-prefix lookup decides
// between local, peer and explicit routes (§3.1).
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, struct rt_val);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} vpc_routes SEC(".maps");

// rt_port: {table id, prefix} -> the VPC address of the Port the route points at,
// for the RT_PORT entries of vpc_routes. A map of its own because vpc_routes is
// pinned and its value has no room for an address.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, struct addr128);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} rt_port SEC(".maps");

// fwd_src: {net, prefix} -> the Ports that may send packets from an address in
// the prefix, i.e. the targets of the VPC's routes that cover it (§3.4). A zero
// address ends a short list.
#define FWD_PORTS 8
struct fwd_ports {
	struct addr128 ip[FWD_PORTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, struct fwd_ports);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fwd_src SEC(".maps");

#define NAT_BASE_PORT  1024 // ports 1024..65535 are cut into blocks (§4.3)
#define NATGW_BLOCKS   8    // active blocks a node may hold per NAT gateway
#define NAT_ATTEMPTS   16   // allocation attempts
#define NAT_DEEP       8    // an allocation needing more attempts is "deep"

// nat_gw: NAT gateway id -> its addresses and THIS node's active blocks. Written
// on every node; nblocks 0 means this node may not NAT through it yet.
struct nat_gw {
	struct addr128 ip;  // v4 address (NAT64 form); zero = none
	struct addr128 ip6; // v6 address; zero = none
	__u32 net;          // the VPC
	__u16 block_size;
	__u8 nblocks;
	__u8 pad;
	__u16 blocks[NATGW_BLOCKS];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct nat_gw);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_gw SEC(".maps");

// nat_addrs: a NAT gateway address -> whose it is, on every node: a reply may
// arrive at any node.
struct nat_addr_val {
	__u32 natgw;
	__u32 net;
	__u16 block_size;
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, struct nat_addr_val);
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_addrs SEC(".maps");

struct nat_blk_key {
	__u32 natgw;
	__u16 block;
	__u16 pad;
};

// nat_blk_owner: {NAT gateway, block} -> the Geneve endpoint (host order, as
// `remotes` stores it) of the node that holds the block's flows.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct nat_blk_key);
	__type(value, __u32);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_blk_owner SEC(".maps");

// NAT connection state (§4.2): nat_rev is the flow, nat_fwd its egress index.
// Plain hash maps: a full map refuses the new flow; nothing is evicted. Only
// the agent's sweep deletes, and it deletes both halves together.
struct nat_fwd_key {
	__u8 proto;
	__u8 pad[3];
	__u32 net;
	struct addr128 pod_ip;
	struct addr128 remote_ip;
	__u16 pod_port;    // network order; the echo id for ICMP
	__u16 remote_port; // network order; 0 for ICMP
};

struct nat_fwd_val {
	__u32 natgw;
	__u16 port; // network order
	__u16 pad;
};

struct nat_rev_key {
	__u8 proto;
	__u8 pad;
	__u16 port; // network order: the NAT gateway's port
	__u32 natgw;
	struct addr128 remote_ip;
	__u16 remote_port; // network order; 0 for ICMP
	__u16 pad2;
};

#define NAT_F_REPLY 1 // the reply direction has been seen
#define NAT_F_FIN   2 // a TCP FIN or RST has been seen

struct nat_rev_val {
	__u64 last_seen; // bpf_ktime_get_ns
	__u32 net;
	struct addr128 pod_ip;
	__u16 pod_port; // network order
	__u8 flags;
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct nat_fwd_key);
	__type(value, struct nat_fwd_val);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_fwd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct nat_rev_key);
	__type(value, struct nat_rev_val);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_rev SEC(".maps");

// nat_flows: a VPC's live NAT flows on this node, for the quota. The datapath
// increments; the agent's sweep recomputes it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_flows SEC(".maps");

// nat_stats counters (§4.6).
#define NATS_NO_BLOCK    0
#define NATS_EXHAUSTED   1
#define NATS_QUOTA       2
#define NATS_TABLE_FULL  3
#define NATS_NO_ADDRESS  4
#define NATS_DEEP        5
#define NATS_UNSUPPORTED 6

struct nat_stat_key {
	__u32 natgw;
	__u32 counter;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct nat_stat_key);
	__type(value, __u64);
	__uint(max_entries, 32768);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} nat_stats SEC(".maps");

// route_drops reasons (§4.6).
#define RTD_BLACKHOLE      0
#define RTD_UNRESOLVED     1
#define RTD_NO_FLOATING_IP 2
#define RTD_NO_ROUTE       3
#define RTD_NO_PORT        4

struct route_drop_key {
	__u32 net;
	__u32 reason;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct route_drop_key);
	__type(value, __u64);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} route_drops SEC(".maps");

// vpc_ingress: net (VNI) -> 1, present only for a VPC whose gateway admits
// LoadBalancer ingress (docs/north-south.md, tenet 7 — "nothing crosses by
// default"). Absent means a Service type=LoadBalancer must NOT be able to open a
// door into that tenant's VPC, however it was created and by whom.
//
// This is the one place the boundary is fail-closed rather than merely observed:
// before it, a Service in ANY namespace naming a VPC pod as its backend got a
// free ride — the platform attracted it, the platform's uplink hook delivered it,
// and the tenant's own networking was never consulted. Now the VPC's gateway has
// to say yes. (It admits the traffic to the boundary; the destination's
// SecurityGroups still decide which pods and ports answer.)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32); // net (VNI)
	__type(value, __u8);
	__uint(max_entries, 4096);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} vpc_ingress SEC(".maps");

// internal holds the cluster-internal CIDRs (pod/service/node networks) at scope
// 0. A floating pod egresses straight out the uplink, bypassing the VPC gateway
// that would otherwise enforce the tenant->system boundary — so from_pod drops
// its traffic to any of these. Programmed by the agent.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, __u8);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} internal SEC(".maps");

// masq_srcs holds the source CIDRs (the cluster pod supernet) whose
// off-cluster egress the datapath masquerades to the node address at the
// uplink (#10 — the eBPF replacement for the iptables MASQUERADE rule).
// Empty unless the agent runs --masquerade=bpf.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, __u8);
	__uint(max_entries, 16);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} masq_srcs SEC(".maps");

// The bridge's own L4 connection table (no kernel conntrack). A north-south
// connection is masqueraded to 169.254.1.1:gw_port; the pod's reply is reversed
// by looking the gw_port back up. ct_fwd dedups retransmits to one gw_port.
struct ct_fwd_key {
	__u8 proto;
	__u8 pad[3];
	__u32 net;
	struct addr128 client_ip; // network order
	struct addr128 fabric_ip; // network order
	__u16 client_port; // network order
	__u16 pod_port;    // network order
};

struct ct_rev_key {
	__u8 proto;
	__u8 pad;
	__u16 gw_port;  // network order (the masqueraded source port)
	__u32 net;
	struct addr128 vpc_ip; // network order
	__u16 pod_port; // network order
	__u16 pad2;
};

struct ct_rev_val {
	struct addr128 fabric_ip; // network order
	struct addr128 client_ip; // network order
	__u16 client_port; // network order
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ct_fwd_key);
	__type(value, __u16);
	__uint(max_entries, 262144);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} ct_fwd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ct_rev_key);
	__type(value, struct ct_rev_val);
	__uint(max_entries, 262144);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} ct_rev SEC(".maps");

// snat_rev holds the flows whose source this node rewrites, and owns their ports;
// snat_fwd is its index for the direction that is rewritten. Keys are those of
// ct_rev and ct_fwd. Plain hash maps, as nat_fwd/nat_rev: nothing is evicted, and
// the agent's sweep frees the ports of finished flows (docs/internals.md).
//
// These are the flows of the cluster-egress masquerade: net 0 with the roles
// inverted, vpc_ip in snat_rev and fabric_ip in snat_fwd are the remote, the rest
// is the pod. The north-south bridge has tables of its own, bridge_rev and
// bridge_fwd, so that neither can fill the other's.
#define SNAT_F_REPLY     1  // the reply direction has been seen
#define SNAT_F_FIN       2  // the client has sent a TCP FIN
#define SNAT_F_STREAM    4  // the client sent again after a reply
#define SNAT_F_FIN_REPLY 8  // the server has sent a TCP FIN
#define SNAT_F_RST       16 // either has sent a TCP RST

struct snat_rev_val {
	struct ct_rev_val to; // first: flow_owner returns it
	__u32 flags;
	__u64 last_seen; // bpf_ktime_get_ns
};

#define SNAT_FLOWS        524288
#define BRIDGE_FLOWS      262144
#define SNAT_SOURCE_FLOWS 65536 // of one client address, in either pair of tables

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct ct_fwd_key);
	__type(value, __u16);
	__uint(max_entries, SNAT_FLOWS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} snat_fwd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct ct_rev_key);
	__type(value, struct snat_rev_val);
	__uint(max_entries, SNAT_FLOWS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} snat_rev SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct ct_fwd_key);
	__type(value, __u16);
	__uint(max_entries, BRIDGE_FLOWS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bridge_fwd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct ct_rev_key);
	__type(value, struct snat_rev_val);
	__uint(max_entries, BRIDGE_FLOWS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bridge_rev SEC(".maps");

// snat_use counts flows by client address, and all of a table under address 0.
// The datapath adds up the ones it made, the agent writes how many are over: with
// one writer each, neither loses the other's update. The difference is in use.
struct snat_use_key {
	struct addr128 ip;
	__u32 bridge;
	__u32 over;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct snat_use_key);
	__type(value, __u32);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} snat_use SEC(".maps");

// snat_stats counters.
#define SNATS_EXHAUSTED    0 // no free port towards the destination: dropped
#define SNATS_TABLE_FULL   1 // no room for another flow: dropped
#define SNATS_SOURCE_LIMIT 2 // the client has too many flows: dropped
#define SNATS_MAX          3

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, SNATS_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} snat_stats SEC(".maps");

// snat_scratch keeps flow_port off its callers' stack (see np_scratch_val).
struct snat_scratch_val {
	struct ct_rev_key rk;
	struct snat_rev_val nv;
	struct snat_use_key uk;
	__u64 failed; // when this CPU last found no port with all its attempts
	__u16 port;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct snat_scratch_val);
	__uint(max_entries, 1);
} snat_scratch SEC(".maps");

#define CFG_GENEVE_IFINDEX 0
#define CFG_VNI            1
#define CFG_UPLINK_IFINDEX 2
#define CFG_NODE_IP        3 // v4, network order in the low 32 bits
#define CFG_RESOLVER_PORT  4 // host order; 0 disables VPC DNS steering
#define CFG_MASQ_IP        5 // v4 cluster-egress SNAT source (network order).
                             // The default-route link's own address, so the
                             // masqueraded packet is valid for the interface it
                             // leaves by — which need not be the node's InternalIP
                             // (Geneve/DNS handle, CFG_NODE_IP) on a multi-NIC
                             // node. A spoof-guarding underlay (OCI) drops a
                             // packet whose source is not its egress VNIC's IP.
#define CFG_FLOAT_IFINDEX  6 // the floating uplink: the link carrying the
                             // floating-IP range when it differs from the
                             // default-route uplink (an OCI L2 VLAN). 0 = same
                             // link as CFG_UPLINK_IFINDEX (single-NIC default).
                             // Read only by the v6 egress sites and lb_return's
                             // v6/DSR fallback now; v4 selects per address
                             // through ext_links.
#define CFG_FLOAT_NH       7 // VESTIGIAL: no program reads it; ext_egress.nh carries
                             // the per-link next-hop now. Still written, like
                             // uplink_mac, because dropping a pinned cell's
                             // writer is its own change
                             // out the floating uplink — the L2 fabric's virtual
                             // router. Needed because the kernel FIB routes
                             // off-subnet destinations via the *default* uplink,
                             // whose neighbour would be wrong for this link.
                             // 0 = resolve via the FIB (single-NIC default).
#define CFG_GENEVE_PORT    8 // host order; the overlay's UDP port, so the host
                             // firewall can never sever the datapath's own
                             // transport (docs/host-firewall.md).
#define CFG_HF_ENABLED     9 // 1 while a HostFirewall selects this node: arms
                             // the hf_ingress tail calls and the hf_ct pin
                             // writes. Set after the rule sync, cleared first.
#define CFG_NAT_VPC_QUOTA 11 // live NAT flows one VPC may hold on this node
                             // (docs/vpc-egress.md §4.2); 0 = no limit
#define CFG_HF_EG_ENABLED 10 // 1 while a selecting HostFirewall declares
                             // policyTypes: Egress — the node's OWN new flows
                             // are default-deny (node->node and node->local-pod
                             // stay exempt; docs/host-firewall.md).
#define CFG_NET0_DIRECT   12 // 1: from_overlay redirects net-0 traffic to local pods

// bpf-masquerade port range for cluster-egress SNAT (#10): disjoint from the
// host ephemeral range (32768+) so a reverse lookup can never capture the
// node's own connections, and below the default NodePort range (30000+) so an
// allocated port never collides with a kube-proxy NodePort.
#define MASQ_PORT_BASE 16384
#define MASQ_PORT_SPAN 13616

// The north-south bridge's gateway ports. Its source is the link-local gateway,
// so they need no carve-out.
#define BRIDGE_PORT_BASE 1024
#define BRIDGE_PORT_SPAN 64000

// floating_reverse returns this when the packet is not a floating-IP reply, so
// the caller falls through to the normal egress path.
#define FLOAT_MISS -1

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 16);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} params SEC(".maps");

// uplink_mac holds the node uplink's MAC (index 0). Vestigial: no program reads
// it; written only so the pinned map keeps its shape
// (docs/lb-ingress.md § "Node-owned external addresses").
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct cozy_mac);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} uplink_mac SEC(".maps");

// ext_links: which of this node's links can source a given external address —
// a floating IP, a VPC NAT identity, an LB frontend on a reply. Keyed by the
// address, so an LPM lookup on the one being stamped names the link to leave by:
// a host key per external address, plus each link's subnet behind it. An address
// routed to the node sits OUTSIDE its link's subnet, which is why the host key
// exists and why the entry count follows addresses, not links.
//
// This replaces CFG_FLOAT_IFINDEX for v4 egress selection. That cell held one
// answer for the node, and a node can carry external addresses on two links at
// once (an L2 VLAN with an announced pool, plus cloud-NAT'd node addresses) —
// whichever link won the cell, the other link's traffic left the wrong segment
// with a source the fabric drops. The v6 paths still fall back to the cell,
// because nothing writes v6 entries yet. See docs/lb-ingress.md § "The egress
// link is a property of the address".
//
// A miss means no link claims the address: a routed pool, delivered to us from
// elsewhere. The default uplink with a plain FIB lookup is the answer then, as
// it always was.
struct ext_egress {
	__u32 ifindex;
	__be32 nh;   // the link's router, for destinations off its subnet; 0 = ask the FIB
	__be32 base; // the link's subnet, to tell those destinations apart
	__be32 mask;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, struct ext_egress);
	// Two keys per external address, so this follows the address budget rather
	// than the link count; `floating` holds 65536 of the same population.
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} ext_links SEC(".maps");

// float_uplink_mac: the *floating* uplink's MAC, when floating traffic rides a
// different link than the default route (CFG_FLOAT_IFINDEX set) — e.g. an OCI
// L2 VLAN carrying the floating range, while the default route (and the
// cluster-egress masquerade) stays on the native, spoof-guarded NIC. Vestigial,
// like uplink_mac above. A separate one-cell map (not
// uplink_mac[1]) so the pinned uplink_mac keeps its shape across upgrades.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct cozy_mac);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} float_uplink_mac SEC(".maps");

// float_net: the floating uplink's v4 subnet (base and mask, network order).
// VESTIGIAL: no program reads it. ext_egress.base/mask carry the same on- vs
// off-subnet test, per link instead of per node. Still written, like uplink_mac,
// because dropping a PIN_BY_NAME map strands a pin on every upgraded node.
struct float_net {
	__be32 base;
	__be32 mask;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct float_net);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} float_net SEC(".maps");

// node_ip6 holds the node's v6 address for the v6 bpf masquerade (one entry;
// params is a u32 array and cannot carry it). Zero disables v6 masquerade.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct addr128);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} node_ip6 SEC(".maps");

// migrate_fwd forwards a migrated VM's traffic from its OLD node to its new
// one during the cutover propagation window (live migration, stage 2). When a
// VM moves, remote nodes keep delivering to the stale source location until
// their `remotes` entry re-points (a few hundred ms of watch latency); the
// source, which no longer hosts the VM, re-encapsulates those packets to the
// target instead of dropping them — the cozyplane analog of OVN's
// requested-chassis=src,target. Keyed like `locals`; value is the target node
// IP (host order). Installed by the (old) source agent at cutover, removed
// after a short grace once every node's `remotes` has caught up.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct local_key);
	__type(value, __u32);
	__uint(max_entries, 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} migrate_fwd SEC(".maps");

// vpc_counters meters traffic per VPC (net), the metering/billing foundation
// (#2). PERCPU so the hooks never contend — the agent sums across CPUs when it
// reads. tx/rx count EAST-WEST (from_pod egress / to_pod ingress); ns_* count
// every crossing of the VPC's NORTH-SOUTH boundary, split by the door it went
// through (docs/north-south.md).
//
// The north-south half exists because the boundary was, until now, unaccounted:
// a tenant could pull terabytes out through a floating address or a LoadBalancer
// Service and cozyplane could not say that it happened. In a real cloud that
// traffic crosses your IGW or NAT gateway and lands on your bill. Counting it is
// not a reporting feature — it is the test of whether the boundary is real
// (north-south.md, tenet 6: if a path cannot be counted, it is not a sanctioned
// path). The default network (net 0) is never metered: it is the platform's, not
// a tenant's.
#define NS_GW  0 // the VPC's egress gateway
#define NS_EIP 1 // a floating address: 1:1, and the only egress today that
                 // carries an identity the TENANT owns rather than the node's
#define NS_LB  2 // LoadBalancer/NodePort ingress landing on a VPC backend —
                 // the door that rides the platform's stack all the way in
#define NS_EP  3 // a VPCEndpoint: the VPC reaching an offered platform Service
#define NS_MECH_MAX 4

struct vpc_counter {
	__u64 tx_packets;
	__u64 tx_bytes;
	__u64 rx_packets;
	__u64 rx_bytes;
	__u64 ns_packets[NS_MECH_MAX][2]; // [door][in]
	__u64 ns_bytes[NS_MECH_MAX][2];
	// Packets REFUSED at the boundary, per door. Kept apart from the crossing
	// counters on purpose: a refused packet did not cross, so folding it into the
	// byte meter would corrupt the one number the boundary exists to produce. It
	// still has to be visible — "the tenant's LoadBalancer does not work" is
	// answered by this counter being non-zero.
	__u64 ns_denied[NS_MECH_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__type(key, __u32); // net (VNI)
	__type(value, struct vpc_counter);
	__uint(max_entries, 4096);
	// NO_PREALLOC, and it matters more here than anywhere: this is a PERCPU map,
	// so every preallocated entry costs sizeof(vpc_counter) * nr_cpus — and the
	// value grew when north-south metering landed. The agent creates one entry per
	// VPC and the datapath only ever increments an existing one, so nothing is
	// lost by allocating on demand.
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} vpc_counters SEC(".maps");

// count_dir bumps one direction's counters for a net (no-op for net 0). The
// PERCPU value is this CPU's private copy, so the ++ needs no atomics.
//
// Deliberately NOT inlined and stack-free. Two verifier constraints shaped it:
// inlining at the top of the large from_pod program pushed path exploration
// past the 1M-instruction complexity budget (rejected on a 6.12 kernel, though
// the CI's 6.8 verifier accepted it — so it only showed on the dev cluster); and as a
// BPF-to-BPF subprogram, any stack local of its own overflowed the 512-byte
// combined-call-stack limit (from_pod's frame is already near it). So the
// entry is NEVER created here — the agent pre-creates a zeroed vpc_counters
// entry per VPC net — and count_dir only looks up and increments, using no
// stack. A tenant's first packets before the agent creates the entry are
// simply not counted (negligible for a byte meter).
static __attribute__((noinline)) void count_dir(__u32 net, __u32 len, int rx)
{
	if (!net)
		return;
	struct vpc_counter *c = bpf_map_lookup_elem(&vpc_counters, &net);
	if (!c)
		return;
	if (rx) {
		c->rx_packets++;
		c->rx_bytes += len;
	} else {
		c->tx_packets++;
		c->tx_bytes += len;
	}
}

// count_ns meters one crossing of a VPC's north-south boundary, attributed to the
// door it went through. Unlike count_dir this is __always_inline, and it has to
// be: every door's EGRESS leaves through from_pod, which hosts no BPF-to-BPF
// callee at all (its frame is already ~496 of the 512-byte combined-stack limit —
// the very reason count_dir lives in to_pod and east-west is metered there). That
// constraint is why north-south went unmetered for so long; the way past it is to
// inline, on the narrow terminal paths only, so the verifier's path exploration
// stays cheap.
//
// mech/in are compile-time constants at every call site, so the indexing folds
// away; the bounds check costs nothing and keeps the verifier happy if it ever
// doesn't. Like count_dir, the entry is never created here — the agent pre-seeds
// one per VPC net.
static __always_inline void count_ns(__u32 net, __u32 len, int mech, int in)
{
	if (!net || mech < 0 || mech >= NS_MECH_MAX || in < 0 || in > 1)
		return;
	struct vpc_counter *c = bpf_map_lookup_elem(&vpc_counters, &net);
	if (!c)
		return;
	c->ns_packets[mech][in]++;
	c->ns_bytes[mech][in] += len;
}

// count_ns_denied records a packet the boundary REFUSED, per door.
static __always_inline void count_ns_denied(__u32 net, int mech)
{
	if (!net || mech < 0 || mech >= NS_MECH_MAX)
		return;
	struct vpc_counter *c = bpf_map_lookup_elem(&vpc_counters, &net);
	if (!c)
		return;
	c->ns_denied[mech]++;
}

// Security groups (docs/security-groups.md). A port is a member of up to
// SG_MAX_PER_PORT groups, each a u16 id allocated per net; a port in no group is
// not filtered. Enforcement is destination-side for traffic between VPC pods
// and at the north-south DNAT and SNAT points for traffic across the boundary.
#define SG_MAX_PER_PORT 16

// sg_ids is a port's groups: ascending ids, zero-terminated when short.
struct sg_ids {
	__u16 id[SG_MAX_PER_PORT];
};

// sg_members: (net, VPC IP) -> the port's groups. Absent means no groups.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct local_key);
	__type(value, struct sg_ids);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sg_members SEC(".maps");

// sg_rules: presence admits src_group (an id in src_net) to group on
// (proto, port). src_net == net for a same-VPC rule and is the peer's VNI for a
// peered-group rule. port 0 is the any-port rule.
struct sg_rule_key {
	__u32 net;       // destination net
	__u32 src_net;   // source net
	__u16 group;     // destination group id
	__u16 src_group; // source group id
	__u16 port;      // destination port, network order; 0 = any port
	__u8 proto;      // IPPROTO_TCP / IPPROTO_UDP
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct sg_rule_key);
	__type(value, __u8);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sg_rules SEC(".maps");

// sg_egress is sg_rules from the source side: presence lets group (an id in
// src_net) send to dst_group (an id in dst_net) on (proto, port).
struct sg_egress_key {
	__u32 src_net;
	__u32 dst_net;
	__u16 group;     // source group id
	__u16 dst_group; // destination group id
	__u16 port;      // destination port, network order; 0 = any port
	__u8 proto;      // IPPROTO_TCP / IPPROTO_UDP
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct sg_egress_key);
	__type(value, __u8);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sg_egress SEC(".maps");

// sg_drops meters policy drops per VPC (net), PERCPU and agent-seeded like
// vpc_counters.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__type(key, __u32); // net (VNI)
	__type(value, __u64);
	__uint(max_entries, 4096);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sg_drops SEC(".maps");

// sg_cidr: presence admits a source address to group on (proto, port). LPM on
// the address behind 96 fixed bits; a v4 range is in NAT64 form. The address is
// the peer's own: a VPC address for a pod of the VPC or a peer, the client's
// for traffic across the boundary.
#define SG_CIDR_FIXED 96
struct sg_cidr_key {
	__u32 prefixlen; // SG_CIDR_FIXED + address prefix bits
	__u32 net;       // the group's net
	__u16 group;     // the group the rule belongs to
	__u16 port;      // destination port, network order; 0 = any port
	__u16 proto;     // low byte = IPPROTO_TCP / IPPROTO_UDP
	__u16 pad;
	struct addr128 addr;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct sg_cidr_key);
	__type(value, __u8);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sg_cidr SEC(".maps");

// sg_egress_cidr is sg_cidr for egress: presence lets group send to a
// destination address on (proto, port).
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct sg_cidr_key);
	__type(value, __u8);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sg_egress_cidr SEC(".maps");

// count_sg_drop bumps a net's policy-drop counter. Stack-free and noinline for
// the same verifier reasons as count_dir; the agent pre-seeds the entry.
static __attribute__((noinline)) void count_sg_drop(__u32 net)
{
	if (!net)
		return;
	__u64 *d = bpf_map_lookup_elem(&sg_drops, &net);
	if (d)
		(*d)++;
}

// --- NetworkPolicy at net 0 (docs/network-policy.md) ---
//
// The default network's own policy maps: the SecurityGroups enforcement shape
// (destination-side in to_pod, TCP SYN-gate), but NOT the SG maps — NP needs
// per-direction isolation, label-follows membership, and identities that are
// not allocated per group. Identities are u64 label-set hashes computed by the
// agent; they never cross the wire (the destination node resolves the source's
// identity from its own np_ident), so no TLV and no allocation coordination.

#define NP_ING_ISOLATED 1
#define NP_EG_ISOLATED 2 /* increment 2 (egress) — fed, not yet enforced */

#define NP_DIR_IN 0
#define NP_DIR_EG 1 /* increment 2 */

// Reserved source identities (real hashes are remapped off 0-7 by the agent):
// NP_SRC_ANY admits any source, external included (an empty `from:` rule);
// NP_SRC_ANY_POD admits any source that resolves in np_ident (a
// `namespaceSelector: {}` peer) — so the common allow-broadly policies cost
// O(subjects) entries instead of O(subjects x peers).
//
// The ENTITY peers (docs/policy-layers.md § entities) are the vocabulary
// upstream NetworkPolicy lacks, compiled from a reserved namespaceSelector
// label:
//   NP_SRC_NODES      any cluster node address (an np_nodes hit). Needed
//                     because the node exemption below narrowed to the LOCAL
//                     node: remote-node sources (apiserver -> webhook) are
//                     gated like anything else once a pod is isolated.
//   NP_SRC_LOCAL_PODS a net-0 pod co-scheduled on the subject's node (a
//                     `locals` hit at net 0). Author-declared placement
//                     dependence — tenet 6 forbids ENFORCEMENT from silently
//                     depending on co-location, not the author from naming it.
//   NP_SRC_LOCAL_NODE the subject's own node. Compiled but NOT probed: the
//                     structural local-node exemption in np_ingress already
//                     admits it. The rows are the forward path to a strict
//                     mode that drops the exemption.
#define NP_SRC_ANY 0
#define NP_SRC_ANY_POD 1
#define NP_SRC_NODES 2
#define NP_SRC_LOCAL_PODS 3
#define NP_SRC_LOCAL_NODE 4

// np_nodes value bits.
#define NP_NODE_LOCAL 1 /* this node's own address */

// np_ident: fabric IP -> {identity, isolation flags}. Every net-0 pod the
// agent knows lands here; absence (an external client, a node) means "no pod
// identity". Isolation is a *flag*, not implied by presence: np_allow overflow
// can therefore only over-drop, never over-admit (fail-closed by construction).
struct np_ident_val {
	__u64 id;
	__u32 flags;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, struct np_ident_val);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} np_ident SEC(".maps");

// np_allow: {direction, proto, dst identity, src identity} + a big-endian
// PORT SUFFIX, as an LPM -> present = allowed. An exact port is a /16
// suffix, the any-port rule is /0, and an endPort range decomposes into
// maximal aligned prefixes (increment 3) — so a range costs O(log) entries
// and the datapath pays ONE probe per peer id (LPM finds the longest of
// exact/range/any). Sized generously and NO_PREALLOC; the agent screams
// (metric + log) if a policy's entries don't fit — never a silent cap, and
// a full map only over-drops (see np_ident).
struct np_allow_key {
	__u32 prefixlen; // 160 (dir+proto+pad+ids) + port prefix bits (0..16)
	__u8 dir;
	__u8 proto;
	__u16 pad;
	__u64 dst_id;
	__u64 src_id;
	__u16 port; // network order (big-endian, so prefixes nest)
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct np_allow_key);
	__type(value, __u8);
	__uint(max_entries, 524288);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} np_allow SEC(".maps");

// np_ct: the UDP reply-pin. Upstream NetworkPolicy is stateful in practice —
// an isolated pod's DNS reply must come home — and UDP has no SYN to gate on,
// so an isolated pod's *outbound* UDP (from_pod, on the pod's own node: the
// reply is checked there too) pins {pod, peer, ports} and the reply direction
// admits on the pin. TCP needs none of this (SYN-gate). LRU: eviction of an
// idle pseudo-flow just means the next query re-pins.
struct np_ct_key {
	struct addr128 pod; // the isolated pod
	struct addr128 peer;
	__u16 pport; // the pod's port, network order
	__u16 rport; // the peer's port
	__u8 proto;
	__u8 pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct np_ct_key);
	__type(value, __u8);
	__uint(max_entries, 131072);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} np_ct SEC(".maps");

// float_ct: the UDP reply-pin of a floating IP (docs/security-groups.md). A
// grouped pod's own UDP query leaves from its public address, and the answer
// comes to a port no ingress rule names; TCP needs no pin, being SYN-gated.
// Keyed by the VPC address, not the public one: a public address can move to
// another pod, and a pin must not move with it. The value is when the pod last
// sent (ktime ns); a pin older than FLOAT_UDP_TIMEOUT_NS admits nothing.
#define FLOAT_UDP_TIMEOUT_NS (180ULL * 1000000000ULL)

struct float_ct_key {
	struct addr128 pod;
	struct addr128 peer;
	__u32 net;
	__u16 pport; // the pod's port, network order
	__u16 rport; // the peer's port
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct float_ct_key);
	__type(value, __u64);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} float_ct SEC(".maps");

// The key is built here, not on the stack: to_pod and from_pod are close to the
// 512-byte limit.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct float_ct_key);
	__uint(max_entries, 1);
} float_ct_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct sg_cidr_key);
	__uint(max_entries, 1);
} float_sg_scratch SEC(".maps");

// np_cidr: ipBlock rules, both directions (increment 2). LPM on the queried
// address (the SOURCE for an ingress rule, the DESTINATION for egress) with
// {dir, proto, port, identity} fully specified ahead of it — the composite-LPM
// shape of sg_cidr. The value distinguishes allow (1) from deny (0): an
// ipBlock `except` is a longer deny prefix, and longest-prefix-match makes it
// win over the enclosing allow. Port 0 = any-port, probed second.
struct np_cidr_key {
	__u32 prefixlen; // 96 (dir+proto+port+id) + address prefix bits
	__u8 dir;        // NP_DIR_*
	__u8 proto;
	__u16 port; // network order; 0 = any
	__u64 id;   // the isolated pod's identity (dst for IN, src for EG)
	struct addr128 addr;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct np_cidr_key);
	__type(value, __u8);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} np_cidr SEC(".maps");

// np_nodes: node addresses (all nodes, both families, agent-fed from Node
// objects); the value carries NP_NODE_LOCAL for THIS node's own addresses.
// Local-node origin — kubelet probes, same-node hostNetwork pods — bypasses
// ingress policy unconditionally (invariant #7: the K8s contract is plumbing,
// not revocable policy). Remote-node origin is GATED, admitted by the
// NP_SRC_NODES entity (docs/policy-layers.md § trust model: this narrowing
// shrinks the address-minting attack surface from "any node address in the
// cluster" to "this node's own"). Presence alone still answers "is this a
// node?" for from_pod's egress exemption and the host firewall.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, __u8);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} np_nodes SEC(".maps");

// np_drops: policy-drop counters by direction (PERCPU_ARRAY: pre-allocated,
// nothing to seed). Exposed as cozyplane_np_drops_total.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32); // NP_DIR_*
	__type(value, __u64);
	__uint(max_entries, 2);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} np_drops SEC(".maps");

static __attribute__((noinline)) void count_np_drop(__u32 dir)
{
	__u64 *d = bpf_map_lookup_elem(&np_drops, &dir);
	if (d)
		(*d)++;
}

// np_scratch holds the query and both lookup keys per CPU: to_pod sits at
// 432 bytes of its own frame and from_pod at 496 — neither can afford ~100
// bytes of key-building on the stack (the combined-call-stack fights,
// docs/lb-ingress.md). Fields are written with explicit stores and a compiler
// barrier before every map call: clang provably elides "dead" stores to
// per-CPU map values (same doc).
struct np_query {
	struct addr128 src;
	struct addr128 dst;
	__u16 dport; // network order
	__u16 sport; // network order; only read for UDP
	__u8 proto;
	__u8 pad[3];
};

struct np_scratch_val {
	struct np_query q;
	struct np_allow_key ak;
	struct np_ct_key ck;
	struct np_cidr_key cd;
	struct local_key lk; // the local-pods entity probe (never on the stack:
	                     // to_pod(432) + np_ingress must stay under the 512
	                     // combined-stack limit — the 544 lesson)
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct np_scratch_val);
	__uint(max_entries, 1);
} np_scratch SEC(".maps");

// --- Host firewall (docs/host-firewall.md) ---
//
// Ingress policy for the node ITSELF — the delivery target NetworkPolicy and
// SecurityGroups deliberately leave alone. Enforcement lives in the
// tail-called cozyplane_hf_ingress (lb_prog slot 2), reached from every
// fall-through that hands a packet to the host stack; these maps are its
// state. Armed by CFG_HF_ENABLED (set only while a HostFirewall selects this
// node), so the disabled cost is one params lookup per fall-through packet.

// hf_self: this node's own addresses (the same set the agent feeds np_nodes
// for itself) — "is this packet host-destined". Broadcast/multicast/transit
// destinations miss and stay ungated.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct addr128);
	__type(value, __u8);
	__uint(max_entries, 64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} hf_self SEC(".maps");

// hf_allow: {proto, port} + source-CIDR LPM. Unlike np_allow the port cannot
// be an LPM suffix (the address is the variable tail here), so it sits exact
// in the fixed bits: 0 = the any-port row, and endPort ranges expand to
// per-port entries (capped in the compiler — node services don't span wide
// ranges). A v4 source is NAT64-form: prefixlen 32+96+n; v6 is 32+n. Value:
// 1 = allow, 0 = deny (an `except` — a longer prefix masking its rule's
// allow). Fail-closed by construction: isolation is the CFG_HF_ENABLED flag,
// this map holds only admissions.
struct hf_allow_key {
	__u32 prefixlen;
	__u8 proto;
	__u8 pad;
	__u16 port; // network order; 0 = any-port row
	struct addr128 src;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct hf_allow_key);
	__type(value, __u8);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} hf_allow SEC(".maps");

// hf_eallow: the egress twin of hf_allow — {proto, port} + DESTINATION-CIDR
// LPM, armed by CFG_HF_EG_ENABLED. Same value semantics (allow 1 / except 0).
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct hf_allow_key); // .src holds the DESTINATION here
	__type(value, __u8);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} hf_eallow SEC(".maps");

// hf_ct: replies to node-ORIGINATED UDP (host DNS/NTP; hostNetwork pods
// resolving cluster DNS) — the np_ct shape with pod := the node's own
// address. Written wherever the outbound query crosses the datapath: the
// hf_ingress tail call itself (uplink egress, off-cluster peers), from_pod's
// remotes-hit encap (remote-pod peers), and to_pod (local-pod peers).
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct np_ct_key);
	__type(value, __u8);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} hf_ct SEC(".maps");

// hf_drops: exposed as cozyplane_hf_drops_total, by direction (NP_DIR_IN /
// NP_DIR_EG — the same encoding np_drops uses).
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 2);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} hf_drops SEC(".maps");

// hf_gate probes one direction's rule map: exact port, then the any-port row.
// A deny hit (an `except`) masks only its own port level, so cross-policy
// unions stay monotone. Always-inline: both callers are already tail-called
// programs with their own fresh stacks.
static __always_inline int hf_gate(void *rules, __u8 proto, __u16 port, struct addr128 *addr)
{
	struct hf_allow_key ak = {
		.prefixlen = 32 + 128,
		.proto = proto,
		.port = port,
		.src = *addr,
	};
	__u8 *v = bpf_map_lookup_elem(rules, &ak);
	if (v && *v)
		return 1;
	if (v && !*v)
		return 0; // an except at the longest match: denied
	ak.port = 0;
	v = bpf_map_lookup_elem(rules, &ak);
	return v && *v;
}

static __always_inline void hf_count_drop(__u32 dir)
{
	__u64 *d = bpf_map_lookup_elem(&hf_drops, &dir);
	if (d)
		(*d)++;
}

// np_cidr_check probes the ipBlock LPM for one direction (the queried address
// pre-copied into s->cd.addr): exact port then any-port. Returns 1 on an
// allow match; a deny match (an `except`) or no match returns 0 — the deny
// only needs to mask the allow, and longest-prefix-match already did that.
static __always_inline int np_cidr_check(struct np_scratch_val *s, __u8 dir, __u64 self)
{
	s->cd.prefixlen = 96 + 128;
	s->cd.dir = dir;
	s->cd.proto = s->q.proto;
	s->cd.id = self;
	s->cd.port = s->q.dport;
	asm volatile("" ::: "memory");
	__u8 *v = bpf_map_lookup_elem(&np_cidr, &s->cd);
	if (v)
		return *v;
	s->cd.port = 0;
	asm volatile("" ::: "memory");
	v = bpf_map_lookup_elem(&np_cidr, &s->cd);
	return v ? *v : 0;
}

// np_pin_check probes the UDP reply-pin: the destination asked first, so the
// reply is sanctioned past BOTH directions — the pin lives on the
// initiator's node, which is exactly where the reply is policy-checked.
static __always_inline int np_pin_check(struct np_scratch_val *s)
{
	if (s->q.proto != IPPROTO_UDP)
		return 0;
	s->ck.pod = s->q.dst;
	s->ck.peer = s->q.src;
	s->ck.pport = s->q.dport;
	s->ck.rport = s->q.sport;
	s->ck.proto = IPPROTO_UDP;
	s->ck.pad[0] = 0;
	s->ck.pad[1] = 0;
	s->ck.pad[2] = 0;
	asm volatile("" ::: "memory");
	return bpf_map_lookup_elem(&np_ct, &s->ck) != NULL;
}

// np_ingress / np_egress decide one direction each of a gated net-0 delivery
// (query pre-filled in scratch); a flow is delivered only if both admit —
// the sg_admit/sg_egress_admit composition on the NP maps. TWO lean sibling
// callees instead of one fat one: to_pod sits at 432 bytes of frame, and the
// combined-call-stack limit is per CHAIN — sibling frames don't stack, but a
// single callee holding both directions' spilled state blew 512 on the 6.8
// verifier (544) while a newer kernel accepted it. Straight-line unrolled
// probes, every key in scratch, single map-value pointer arg (the sg_admit
// shape). Each returns 1 to admit.
static __attribute__((noinline)) int np_ingress(struct np_scratch_val *s)
{
	struct np_ident_val *di = bpf_map_lookup_elem(&np_ident, &s->q.dst);
	if (!di)
		return 1; // not a pod the agent knows: not isolated
	if (!(di->flags & NP_ING_ISOLATED))
		return 1;

	// The node exemption, narrowed (docs/policy-layers.md): only the LOCAL
	// node is unconditionally exempt — kubelet probes are plumbing and must
	// never be revocable. A REMOTE node (apiserver -> webhook) falls through
	// and is gated, admissible via the NP_SRC_NODES entity below.
	__u8 *nn = bpf_map_lookup_elem(&np_nodes, &s->q.src);
	if (nn && (*nn & NP_NODE_LOCAL))
		return 1; // invariant #7

	struct np_ident_val *si = bpf_map_lookup_elem(&np_ident, &s->q.src);

	// One LPM probe per peer id: the entry's own prefixlen distinguishes
	// exact port, range prefix, and any-port — the lookup key is always
	// fully specified (/176).
	s->ak.prefixlen = 160 + 16;
	s->ak.dst_id = di->id;
	s->ak.dir = NP_DIR_IN;
	s->ak.proto = s->q.proto;
	s->ak.pad = 0;
	s->ak.port = s->q.dport;
	if (si) {
		s->ak.src_id = si->id;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&np_allow, &s->ak))
			return 1;
		s->ak.src_id = NP_SRC_ANY_POD;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&np_allow, &s->ak))
			return 1;
		// The local-pods entity: source is a net-0 pod on THIS node (the
		// subject is local by construction — to_pod is its delivery hook).
		// Key via scratch; this frame has no room (see np_scratch_val).
		s->lk.net = 0;
		s->lk.ip = s->q.src;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&locals, &s->lk)) {
			s->ak.src_id = NP_SRC_LOCAL_PODS;
			asm volatile("" ::: "memory");
			if (bpf_map_lookup_elem(&np_allow, &s->ak))
				return 1;
		}
	}
	// The nodes entity: any cluster node address. Only a REMOTE node reaches
	// here (the local node returned above), which is exactly the traffic the
	// narrowed exemption newly gates.
	if (nn) {
		s->ak.src_id = NP_SRC_NODES;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&np_allow, &s->ak))
			return 1;
	}
	s->ak.src_id = NP_SRC_ANY;
	asm volatile("" ::: "memory");
	if (bpf_map_lookup_elem(&np_allow, &s->ak))
		return 1;

	s->cd.addr = s->q.src;
	if (np_cidr_check(s, NP_DIR_IN, di->id))
		return 1;
	return np_pin_check(s);
}

static __attribute__((noinline)) int np_egress(struct np_scratch_val *s)
{
	struct np_ident_val *si = bpf_map_lookup_elem(&np_ident, &s->q.src);
	if (!si)
		return 1;
	if (!(si->flags & NP_EG_ISOLATED))
		return 1;

	struct np_ident_val *di = bpf_map_lookup_elem(&np_ident, &s->q.dst);

	s->ak.prefixlen = 160 + 16;
	s->ak.src_id = si->id;
	s->ak.dir = NP_DIR_EG;
	s->ak.proto = s->q.proto;
	s->ak.pad = 0;
	s->ak.port = s->q.dport;
	if (di) {
		s->ak.dst_id = di->id;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&np_allow, &s->ak))
			return 1;
		s->ak.dst_id = NP_SRC_ANY_POD;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&np_allow, &s->ak))
			return 1;
		// local-pods as an egress `to` peer: the destination is a net-0 pod
		// on this node. (nodes/local-node are refused in egress by the
		// compiler — node-destined egress is HostFirewall's contract.)
		s->lk.net = 0;
		s->lk.ip = s->q.dst;
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&locals, &s->lk)) {
			s->ak.dst_id = NP_SRC_LOCAL_PODS;
			asm volatile("" ::: "memory");
			if (bpf_map_lookup_elem(&np_allow, &s->ak))
				return 1;
		}
	}
	s->ak.dst_id = NP_SRC_ANY;
	asm volatile("" ::: "memory");
	if (bpf_map_lookup_elem(&np_allow, &s->ak))
		return 1;

	s->cd.addr = s->q.dst;
	if (np_cidr_check(s, NP_DIR_EG, si->id))
		return 1;
	return np_pin_check(s);
}

// hf_pin_local: the host firewall's UDP reply-pin for node→LOCAL-pod flows
// (docs/host-firewall.md) — their only datapath crossing is the destination's
// to_pod, so the pin is written here (a sibling callee: frames don't stack;
// the np_ingress/np_egress precedent). Scratch is pre-filled by to_pod's NP
// block; self-sourced only.
static __attribute__((noinline)) void hf_pin_local(struct np_scratch_val *s)
{
	if (!bpf_map_lookup_elem(&hf_self, &s->q.src))
		return;
	s->ck.pod = s->q.src;
	s->ck.peer = s->q.dst;
	s->ck.pport = s->q.sport;
	s->ck.rport = s->q.dport;
	s->ck.proto = IPPROTO_UDP;
	s->ck.pad[0] = 0;
	s->ck.pad[1] = 0;
	s->ck.pad[2] = 0;
	__u8 one = 1;
	asm volatile("" ::: "memory");
	bpf_map_update_elem(&hf_ct, &s->ck, &one, BPF_ANY);
}

// sg_query is the argument of sg_admit and sg_egress_admit, one pointer because
// several scalar arguments to a BPF-to-BPF call tripped the 6.12 verifier.
struct sg_query {
	struct local_key dst; // destination net and VPC IP
	struct local_key src; // source net and address
	__u16 dport;          // destination port, network order
	__u8 proto;           // IPPROTO_TCP / IPPROTO_UDP
	__u8 outside;         // the source is outside the VPC and its peers: it has no groups
};

// sg_cidr_hit reports whether map admits addr for (net, group, proto, port) or
// for any port.
static __always_inline int sg_cidr_hit(void *map, __u32 net, __u16 group, __u8 proto, __u16 port, struct addr128 *addr)
{
	struct sg_cidr_key ck = { .prefixlen = SG_CIDR_FIXED + 128, .net = net, .group = group, .port = port, .proto = proto };
	ck.addr = *addr;
	if (bpf_map_lookup_elem(map, &ck))
		return 1;
	ck.port = 0;
	return bpf_map_lookup_elem(map, &ck) != NULL;
}

// sg_admit is the ingress verdict: 1 when the destination is in no group, or a
// rule of one of its groups admits the source by group or by address.
static __attribute__((noinline)) int sg_admit(struct sg_query *q)
{
	struct sg_ids *dm = bpf_map_lookup_elem(&sg_members, &q->dst);
	if (!dm || !dm->id[0])
		return 1;
	struct sg_ids *sm = NULL;
	if (!q->outside)
		sm = bpf_map_lookup_elem(&sg_members, &q->src);
	for (int i = 0; i < SG_MAX_PER_PORT; i++) {
		__u16 g = dm->id[i];
		if (!g)
			break;
		if (sg_cidr_hit(&sg_cidr, q->dst.net, g, q->proto, q->dport, &q->src.ip))
			return 1;
		if (!sm)
			continue;
		struct sg_rule_key rk = { .net = q->dst.net, .src_net = q->src.net, .group = g, .proto = q->proto };
		for (int j = 0; j < SG_MAX_PER_PORT; j++) {
			rk.src_group = sm->id[j];
			if (!rk.src_group)
				break;
			rk.port = q->dport;
			if (bpf_map_lookup_elem(&sg_rules, &rk))
				return 1;
			rk.port = 0;
			if (bpf_map_lookup_elem(&sg_rules, &rk))
				return 1;
		}
	}
	return 0;
}

// sg_egress_admit is the egress verdict between VPC pods: 1 when the source is
// in no group, or a rule of one of its groups admits the destination by group
// or by address.
static __attribute__((noinline)) int sg_egress_admit(struct sg_query *q)
{
	struct sg_ids *sm = bpf_map_lookup_elem(&sg_members, &q->src);
	if (!sm || !sm->id[0])
		return 1;
	struct sg_ids *dm = bpf_map_lookup_elem(&sg_members, &q->dst);
	for (int i = 0; i < SG_MAX_PER_PORT; i++) {
		__u16 g = sm->id[i];
		if (!g)
			break;
		if (sg_cidr_hit(&sg_egress_cidr, q->src.net, g, q->proto, q->dport, &q->dst.ip))
			return 1;
		if (!dm)
			continue;
		struct sg_egress_key rk = { .src_net = q->src.net, .dst_net = q->dst.net, .group = g, .proto = q->proto };
		for (int j = 0; j < SG_MAX_PER_PORT; j++) {
			rk.dst_group = dm->id[j];
			if (!rk.dst_group)
				break;
			rk.port = q->dport;
			if (bpf_map_lookup_elem(&sg_egress, &rk))
				return 1;
			rk.port = 0;
			if (bpf_map_lookup_elem(&sg_egress, &rk))
				return 1;
		}
	}
	return 0;
}

// sg_l4 reads the destination port and decides whether a packet should be gated
// by security-group rules. TCP is gated only on a *new* connection (SYN set,
// ACK clear): the reply direction of an admitted flow carries ACK and passes
// without a connection table, giving AWS-stateful-shaped semantics for TCP with
// no conntrack. UDP is always gated (stateless — intra-VPC UDP between grouped
// pods needs symmetric rules); a floating IP adds a reply-pin (float_ct). Other protocols are never gated in v1. l4off is
// the L4 header offset (34 for v4, 54 for v6, no IP options — as l4_ports).
// Returns 1 to gate (with *dport, network order, set), 0 to skip.
static __always_inline int sg_l4(struct __sk_buff *skb, __u8 proto, __u32 l4off, __u16 *dport)
{
	// Load the port straight into *dport — a __u16 temp gets kept in a
	// caller-saved register across the flags load-call, which clobbers it
	// (verifier: R2 !read_ok on a 6.12 kernel).
	if (proto == IPPROTO_TCP) {
		__u8 flags;
		if (bpf_skb_load_bytes(skb, l4off + 2, dport, 2) < 0)
			return 0;
		if (bpf_skb_load_bytes(skb, l4off + 13, &flags, 1) < 0)
			return 0;
		return (flags & 0x02) && !(flags & 0x10); // SYN && !ACK
	}
	if (proto == IPPROTO_UDP) {
		if (bpf_skb_load_bytes(skb, l4off + 2, dport, 2) < 0)
			return 0;
		return 1;
	}
	return 0;
}

// ns_sg_admit is the ingress verdict for a TCP/UDP packet that crosses the VPC
// boundary to a VPC pod: only a cidr rule covering the client admits it. The
// caller gates on NS_MARK, so node-originated plumbing (kubelet probes) never
// reaches this. dport is network order.
static __always_inline int ns_sg_admit(__u32 net, struct addr128 vpc_ip, struct addr128 client, __u8 proto, __u16 dport)
{
	struct sg_query q = {
		.dst = { .net = net, .ip = vpc_ip },
		.src = { .net = net, .ip = client },
		.dport = dport,
		.proto = proto,
		.outside = 1,
	};
	return sg_admit(&q);
}

// ns_egress_ok is the egress verdict for a packet a VPC pod sends off-VPC: 1
// for a pod in no group, a reply or a non-TCP/UDP packet, and for a destination
// a cidr rule of one of the pod's groups covers. Inlined because from_pod
// cannot host a BPF-to-BPF call.
static __always_inline int ns_egress_ok(struct __sk_buff *skb, __u32 srcnet, int is_v6, __u8 proto, struct addr128 src, struct addr128 dst)
{
	struct local_key sk = { .net = srcnet, .ip = src };
	struct sg_ids *sm = bpf_map_lookup_elem(&sg_members, &sk);
	if (!sm || !sm->id[0])
		return 1;
	__u16 dport;
	__u32 l4off = is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
	if (!sg_l4(skb, proto, l4off, &dport))
		return 1;
	struct sg_cidr_key ck = { .prefixlen = SG_CIDR_FIXED + 128, .net = srcnet, .proto = proto, .addr = dst };
	for (int i = 0; i < SG_MAX_PER_PORT; i++) {
		ck.group = sm->id[i];
		if (!ck.group)
			break;
		ck.port = dport;
		if (bpf_map_lookup_elem(&sg_egress_cidr, &ck))
			return 1;
		ck.port = 0;
		if (bpf_map_lookup_elem(&sg_egress_cidr, &ck))
			return 1;
	}
	return 0;
}

// dns_ips holds the cluster DNS ClusterIP per family ([0] = v4 in NAT64 form,
// [1] = v6). A VPC pod's query to this address is steered to the node-local
// split-horizon resolver (dns_steer/dns_return). A zero entry disables
// interception for that family.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct addr128);
	__uint(max_entries, 2);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} dns_ips SEC(".maps");

// fabric_of: (net, VPC IP) -> the pod's fabric IP, the inverse of `bridges`,
// programmed only when the two addresses are the same family (the fabric
// family can differ under the fabric-family fallback, in which case a
// same-family handle does not exist and the entry is absent). The DNS steer
// uses it as the pod's unique, node-routable source on the default network —
// the per-Port handle the resolver keys the tenant view on.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct local_key);
	__type(value, struct addr128);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fabric_of SEC(".maps");

// dns_ct records a steered query's original wire destination, keyed by the
// rewritten flow's unambiguous half ({proto, pod sport, fabric IP}), so
// dns_return can restore it as the reply's source. Needed because a socket-LB
// kube-proxy replacement (Cilium KPR forces socket LB on) translates the
// cluster DNS ClusterIP to a backend pod address *at connect() time* — the
// wire packet carries the backend, the pod's connected socket expects the
// reply to come from that exact backend, and the cgroup recvmsg hook
// translates it back to the ClusterIP for the application. Under a plain
// kube-proxy the recorded destination is simply the ClusterIP itself.
struct dns_ct_key {
	__u8 proto;
	__u8 pad;
	__u16 sport; // the pod's source port, network order
	struct addr128 fabric;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct dns_ct_key);
	__type(value, struct addr128);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} dns_ct SEC(".maps");

// ---- ServiceVIP maps (docs/services-in-vpc.md increment 2) ----------------
// A ServiceVIP is the ClusterIP-equivalent inside a VPC: an address from the
// VPC's own space that from_pod DNATs to a backend VPC IP. Keys are net-scoped
// like everything else, so overlapping CIDRs never collide, and a peered
// client resolves the vip under the service's net (its scope maps the peer's
// CIDR to that net).

#define SVC_MAX_BACKENDS 16

struct svc_key {
	__u32 net; // the service's net (the VPC that owns the VIP)
	struct addr128 vip;
	__u8 proto;
	__u8 pad;
	__u16 port; // service port, network order
};

struct svc_backend {
	struct addr128 ip; // backend VPC IP
	__u16 port;        // target port, network order
	__u16 pad;
};

// SVC_F_AFFINITY: Service.spec.sessionAffinity=ClientIP. The backend is chosen
// from the client IP alone (the source port is excluded from the hash), so
// every connection from one client lands on the same backend as long as the
// backend set is stable. Statelessly consistent — unlike kube-proxy there is
// no per-client timeout table, so a backend-set change may rebalance ~1/n of
// clients (which is also true of any consistent-hash LB).
// The LB DSR option (docs/lb-ingress.md, etp: Cluster): the ingress node
// DNAT'd an LB/NodePort flow to a REMOTE backend and encapsulated it; this
// option carries the frontend identity {lbIP, port} so the backend's node can
// pin svc_rev (lb=1) and the reply leaves THAT node already answering as the
// LB IP — DSR, the client source preserved end to end.
#define LB_OPT_TYPE 2
struct lb_geneve_opt {
	__be16 opt_class; // SG_OPT_CLASS: one private class, types discriminate
	__u8 type;
	__u8 length; // 4-byte units of opt_data: 20 bytes -> 5
	struct addr128 vip;
	__be16 vport;
	__u16 flags; // LB_OPT_F_*
} __attribute__((packed));

// LB_OPT_F_VIA: the reply returns through the sending node, not by this node's uplink.
#define LB_OPT_F_VIA 1

#define SVC_F_AFFINITY 1
// SVC_F_SRC_RANGES: the Service declares loadBalancerSourceRanges — admit the
// client only on an lb_src LPM hit (checked at the DNAT point in lb_ingress,
// before any flow state exists). LB rows only.
#define SVC_F_SRC_RANGES 2
// SVC_F_LB_VIA: a remote backend's reply returns through this node (etp: Cluster without DSR).
#define SVC_F_LB_VIA 16
#define SVC_F_ENDPOINT 4 // a VPCEndpoint: backends are default-network addresses

struct svc_val {
	__u32 n;
	__u32 flags;
	struct svc_backend be[SVC_MAX_BACKENDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct svc_key);
	__type(value, struct svc_val);
	__uint(max_entries, 16384);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} svc_vips SEC(".maps");

// svc_fwd pins an established flow to its backend (a rebalance must not move
// mid-flow TCP), keyed by the client's view of the connection. Scoped to the
// CLIENT's net: the entry is written and read only on the client's node.
// lb_src admits LoadBalancer clients by loadBalancerSourceRanges: LPM on the
// client address with the frontend (LB IP) fully specified ahead of it — the
// composite-LPM shape of sg_cidr. Addresses are the 16-byte NAT64 form, so a
// v4 /24 range is prefixlen 128 + 96 + 24. kpr feeds it beside the LB rows.
struct lb_src_key {
	__u32 prefixlen; // 128 (LB IP) + client prefix bits
	struct addr128 vip;
	struct addr128 client;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lb_src_key);
	__type(value, __u8);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} lb_src SEC(".maps");

struct svc_fwd_key {
	__u32 net; // the client's net
	__u8 proto;
	__u8 pad;
	__u16 cport; // client source port, network order
	struct addr128 client;
	struct addr128 vip;
	__u16 vport; // service port, network order
	__u16 pad2;
};

struct svc_fwd_val {
	struct addr128 backend;
	__u16 tport;   // target port, network order
	__u16 hairpin; // 1 when backend == client (loopback-SNAT applied)
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct svc_fwd_key);
	__type(value, struct svc_fwd_val);
	__uint(max_entries, 262144);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} svc_fwd SEC(".maps");

// svc_rev reverses the reply: backend:tport -> client becomes vip:vport ->
// client at the client's to_pod (or, hairpin, at the client's own from_pod).
struct svc_rev_key {
	__u32 net; // the client's net
	__u8 proto;
	__u8 pad;
	__u16 cport;
	struct addr128 backend;
	struct addr128 client;
	__u16 tport;
	__u16 pad2;
};

struct svc_rev_val {
	struct addr128 vip;
	__u16 vport;
	__u16 lb; // 1: DNAT'd at from_uplink (LB ingress) — the client is external
	          // and the reply exits by the uplink at the backend's from_pod
	          // 2: as 1, but the reply returns through the node in lb_via
	          // 3: on the receiving node, keyed by the frontend as `backend`:
	          //    the arrival link of a flow forwarded to another node
	// The link the request arrived on, so the reply leaves by the same one.
	// CFG_FLOAT_IFINDEX cannot answer this: it holds ONE link for the node, and
	// a node can carry external addresses on two (an L2 VLAN with a MetalLB
	// pool on one, cloud-NAT'd node addresses on the other) — the reply then
	// left the wrong segment with a source the fabric drops. 0 when the arrival
	// link is not a usable answer (the DSR path arrives over the overlay).
	__u32 ifindex;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct svc_rev_key);
	__type(value, struct svc_rev_val);
	__uint(max_entries, 262144);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} svc_rev SEC(".maps");

// lb_via: for a svc_rev entry with lb == 2, the node the request came through.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct svc_rev_key);
	__type(value, struct addr128);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} lb_via SEC(".maps");

// HF_ARMED: the host firewall is live in either direction. The tail calls at
// every host-stack fall-through cost one params lookup when it is not.
#define HF_ARMED() (cfg(CFG_HF_ENABLED) || cfg(CFG_HF_EG_ENABLED))

static __always_inline __u32 cfg(__u32 idx)
{
	__u32 *v = bpf_map_lookup_elem(&params, &idx);
	return v ? *v : 0;
}


// A fully-specified scoped LPM lookup: 32 scope bits + 128 address bits.
#define LPM_FULL 160

// ext_link_of returns the entry for an external source address, or NULL when no
// link claims it. The value points into the map, so callers copy what they need
// before any packet store: a store invalidates it.
static __always_inline struct ext_egress *ext_link_of(const struct addr128 *src)
{
	struct lpm_key k = { .prefixlen = LPM_FULL, .scope_net = 0, .addr = *src };
	return bpf_map_lookup_elem(&ext_links, &k);
}

// ext_redirect sends a packet out an external link. ON that link's subnet the
// destination is its own neighbour and the FIB resolves it; OFF it the link's
// router must be named, because a plain lookup would return the DEFAULT link's
// gateway — the wrong neighbour for this one. nh 0 means no router is known
// (a routed pool on the default uplink), so the FIB answers.
static __always_inline int ext_redirect(struct __sk_buff *skb, __u32 uplink,
					__be32 nh, __be32 base, __be32 mask)
{
	if (!nh)
		return bpf_redirect_neigh(uplink, NULL, 0, 0);
	__be32 dip = 0;
	bpf_skb_load_bytes(skb, IP_DADDR_OFF, &dip, 4);
	if (mask && (dip & mask) == base)
		return bpf_redirect_neigh(uplink, NULL, 0, 0);
	struct bpf_redir_neigh rn = { .nh_family = AF_INET };
	rn.ipv4_nh = nh;
	return bpf_redirect_neigh(uplink, &rn, sizeof(rn), 0);
}

// net_of resolves an address to a network id *as seen from* a scope network:
// the destination's net from the source's scope (from_pod), or the source's
// net from the destination's scope (to_pod). Absent => 0 (default/off-net).
static __always_inline __u32 net_of(void *map, __u32 scope, struct addr128 addr)
{
	struct lpm_key key = { .prefixlen = LPM_FULL, .scope_net = scope, .addr = addr };
	__u32 *id = bpf_map_lookup_elem(map, &key);
	return id ? *id : 0;
}

static __always_inline __u32 *remote_of(__u32 scope, struct addr128 addr)
{
	struct lpm_key key = { .prefixlen = LPM_FULL, .scope_net = scope, .addr = addr };
	return bpf_map_lookup_elem(&remotes, &key);
}

// node_remote_of returns the Geneve underlay IP of the node that owns `addr`
// (any of its interface addresses), or NULL if `addr` is not a known node.
static __always_inline __u32 *node_remote_of(struct addr128 addr)
{
	return bpf_map_lookup_elem(&node_remotes, &addr);
}

static __always_inline struct endpoint *local_of(__u32 net, struct addr128 ip)
{
	struct local_key key = { .net = net, .ip = ip };
	return bpf_map_lookup_elem(&locals, &key);
}

static __always_inline int is_internal(struct addr128 addr)
{
	struct lpm_key key = { .prefixlen = LPM_FULL, .scope_net = 0, .addr = addr };
	return bpf_map_lookup_elem(&internal, &key) != NULL;
}

static __always_inline int is_masq_src(struct addr128 addr)
{
	struct lpm_key key = { .prefixlen = LPM_FULL, .scope_net = 0, .addr = addr };
	return bpf_map_lookup_elem(&masq_srcs, &key) != NULL;
}

static __always_inline struct bridge_ep *bridge_of(struct addr128 fabric)
{
	return bpf_map_lookup_elem(&bridges, &fabric);
}

static __always_inline struct bridge_ep *float_of(struct addr128 pub)
{
	return bpf_map_lookup_elem(&floating, &pub);
}


static __always_inline struct addr128 *floating_egress_of(__u32 net, struct addr128 vpc_ip)
{
	struct local_key key = { .net = net, .ip = vpc_ip };
	return bpf_map_lookup_elem(&floating_egress, &key);
}

static __always_inline int parse_ipv4(struct __sk_buff *skb, struct iphdr **ip)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return -1;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return -1;
	*ip = (void *)(eth + 1);
	if ((void *)(*ip + 1) > data_end)
		return -1;
	return 0;
}

// A parsed IP packet, reduced to what the family-agnostic delivery path needs:
// both addresses as 128-bit map keys (v4 in NAT64 form, v6 native) and the
// family, so a caller can gate the v4-only NAT branches. The L4 protocol is the
// v4 protocol byte or the v6 next-header (extension headers are not walked — a
// v6 VPC's inner packets are plain TCP/UDP/ICMPv6, and only the overlay path,
// which never reads L4, runs for v6 today).
struct pkt {
	__u8 is_v6;
	__u8 proto;
	struct addr128 src;
	struct addr128 dst;
};

// parse_ip fills a struct pkt from either an IPv4 or IPv6 frame. The addresses
// are copied out (stack values), so they survive any later in-place packet
// rewrite that would invalidate a header pointer. Returns -1 for anything that
// is neither v4 nor v6 (e.g. ARP), which the caller passes to the kernel.
static __always_inline int parse_ip(struct __sk_buff *skb, struct pkt *p)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return -1;
	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);
		if ((void *)(ip + 1) > data_end)
			return -1;
		p->is_v6 = 0;
		p->proto = ip->protocol;
		v4_to_128(&p->src, ip->saddr);
		v4_to_128(&p->dst, ip->daddr);
		return 0;
	}
	if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		if ((void *)(ip6 + 1) > data_end)
			return -1;
		p->is_v6 = 1;
		p->proto = ip6->nexthdr;
		__builtin_memcpy(p->src.b, &ip6->saddr, 16);
		__builtin_memcpy(p->dst.b, &ip6->daddr, 16);
		return 0;
	}
	return -1;
}

// deliver_local redirects the frame into a local pod's veth (through to_pod).
static __always_inline int deliver_local(struct __sk_buff *skb, struct endpoint *ep)
{
	if (bpf_skb_store_bytes(skb, 0, ep->mac, sizeof(ep->mac), 0) < 0)
		return TC_ACT_SHOT;
	return bpf_redirect(ep->ifindex, 0);
}

// deliver_resolved redirects into a local default-network endpoint, the MACs from the veth's neighbour entry for ip.
static __always_inline int deliver_resolved(struct __sk_buff *skb, struct endpoint *ep, const struct addr128 *ip)
{
	struct bpf_redir_neigh nh = {};
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		nh.nh_family = AF_INET6;
		__builtin_memcpy(nh.ipv6_nh, ip->b, 16);
	} else {
		nh.nh_family = AF_INET;
		nh.ipv4_nh = v4_of_128(ip);
	}
	return bpf_redirect_neigh(ep->ifindex, &nh, sizeof(nh), 0);
}

// arp_answer answers two ARP requests, and leaves the rest alone:
//   - a pod asking for its gateway, 169.254.1.1, with GATEWAY_MAC;
//   - at the uplink's egress, this node asking for an external address the platform
//     serves, with the uplink's own MAC (docs/floating-ha.md §4.5). Nobody else
//     answers the node that attracts it. The kernel keeps the answer as an
//     ordinary neighbour that expires, so none outlives this program. Other hosts
//     are never answered, and an announcer's gratuitous request goes out.
static __always_inline int arp_answer(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct arp_eth *a = (void *)(eth + 1);
	if ((void *)(a + 1) > data_end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_ARP) || a->op != bpf_htons(ARPOP_REQUEST) ||
	    a->htype != bpf_htons(1) || a->ptype != bpf_htons(ETH_P_IP) ||
	    a->hlen != 6 || a->plen != 4)
		return TC_ACT_OK;
	__be32 sip = a->sip, tip = a->tip;
	if (!sip || sip == tip)
		return TC_ACT_OK; // a duplicate-address probe, or gratuitous
	// The frame's source is GATEWAY_MAC in both answers: with equal MACs
	// uplink_hairpin, run from the host firewall at ingress, would drop it.
	__u8 gw[6] = GATEWAY_MAC, mac[6] = GATEWAY_MAC;
	__u64 flags = 0;
	if (skb->ifindex == cfg(CFG_UPLINK_IFINDEX)) {
		if (skb->ingress_ifindex)
			return TC_ACT_OK; // another host's request, bridged through
		struct addr128 d;
		v4_to_128(&d, tip);
		if (!float_of(d) && !bpf_map_lookup_elem(&nat_addrs, &d))
			return TC_ACT_OK;
		__builtin_memcpy(mac, a->sha, 6);
		flags = BPF_F_INGRESS;
	} else if (tip != bpf_htonl(LINK_LOCAL_GW)) {
		return TC_ACT_OK;
	}
	__builtin_memcpy(eth->h_dest, a->sha, 6);
	__builtin_memcpy(eth->h_source, gw, 6);
	__builtin_memcpy(a->tha, a->sha, 6);
	__builtin_memcpy(a->sha, mac, 6);
	a->op = bpf_htons(ARPOP_REPLY);
	a->tip = sip;
	a->sip = tip;
	return bpf_redirect(skb->ifindex, flags);
}

// encap sets the Geneve tunnel key and redirects to the Geneve device. tunnel_id
// is the destination network so the receiver can demux by VNI; the gateway flag
// rides the top VNI bit for the receiver's anti-spoof re-mark.
static __always_inline int encap_sg(struct __sk_buff *skb, __u32 dstnet, __u32 node_ip, __u32 gw, __u32 srcnet, int grouped)
{
	__u32 geneve = cfg(CFG_GENEVE_IFINDEX);
	if (!geneve)
		return TC_ACT_OK;
	__u8 dmac[6] = OVERLAY_DMAC;
	if (bpf_skb_store_bytes(skb, 0, dmac, sizeof(dmac), 0) < 0)
		return TC_ACT_SHOT;
	struct bpf_tunnel_key tkey = {};
	tkey.tunnel_id = dstnet ? dstnet : cfg(CFG_VNI);
	if (gw)
		tkey.tunnel_id |= TUN_F_GATEWAY;
	tkey.remote_ipv4 = node_ip;
	if (bpf_skb_set_tunnel_key(skb, &tkey, sizeof(tkey), BPF_F_ZERO_CSUM_TX) < 0)
		return TC_ACT_SHOT;
	// Stamp the source pod's net, but only for a grouped source: the common
	// ungrouped case pays nothing.
	if (grouped) {
		struct sg_geneve_opt opt = {
			.opt_class = bpf_htons(SG_OPT_CLASS),
			.type = SG_OPT_TYPE,
			.length = 1,
			.src_net = srcnet,
		};
		bpf_skb_set_tunnel_opt(skb, (void *)&opt, sizeof(opt));
	}
	return bpf_redirect(geneve, 0);
}

// encap without a security-group TLV (gateway, default-network, migration
// re-encap — no tenant source identity to vouch for).
static __always_inline int encap(struct __sk_buff *skb, __u32 dstnet, __u32 node_ip, __u32 gw)
{
	return encap_sg(skb, dstnet, node_ip, gw, 0, 0);
}

// ---- eBPF bridge NAT (north-south, no netfilter) -------------------------

// l4_ports reads the source/destination ports of a TCP/UDP packet with no IP
// options. For ICMP there are no ports, so the bridge only handles TCP/UDP.
static __always_inline int l4_ports(struct __sk_buff *skb, __u16 *sport, __u16 *dport)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	if (data + L4_OFF + 4 > data_end)
		return -1;
	__u16 *p = data + L4_OFF;
	*sport = p[0];
	*dport = p[1];
	return 0;
}

static __always_inline __u32 l4_csum_off(__u8 proto)
{
	return proto == IPPROTO_TCP ? TCP_CSUM_OFF : UDP_CSUM_OFF;
}

// nat_addr rewrites an IPv4 address in the header (at addr_off) and fixes the
// IP checksum and the L4 pseudo-header checksum. UDP with a zero checksum is
// left "no checksum" via BPF_F_MARK_MANGLED_0. ICMP is special: its checksum
// does not cover the IP header, so an address change touches only the IP csum.
static __always_inline void nat_addr(struct __sk_buff *skb, __u8 proto, __u32 addr_off, __u32 old, __u32 new)
{
	if (proto != IPPROTO_ICMP) {
		__u64 flags = BPF_F_PSEUDO_HDR | 4;
		if (proto == IPPROTO_UDP)
			flags |= BPF_F_MARK_MANGLED_0;
		bpf_l4_csum_replace(skb, l4_csum_off(proto), old, new, flags);
	}
	bpf_l3_csum_replace(skb, IP_CSUM_OFF, old, new, 4);
	bpf_skb_store_bytes(skb, addr_off, &new, sizeof(new), 0);
}

// nat_port rewrites an L4 port (at port_off) and fixes the L4 checksum.
static __always_inline void nat_port(struct __sk_buff *skb, __u8 proto, __u32 port_off, __u16 old, __u16 new)
{
	__u64 flags = 2;
	if (proto == IPPROTO_UDP)
		flags |= BPF_F_MARK_MANGLED_0;
	bpf_l4_csum_replace(skb, l4_csum_off(proto), old, new, flags);
	bpf_skb_store_bytes(skb, port_off, &new, sizeof(new), 0);
}

// icmp_echo reads an ICMP echo message's type and identifier (IPv4, no options).
// The identifier is what the bridge/floating conntrack keys on in place of an L4
// port. Returns -1 if the packet is too short to hold the 8-byte ICMP header.
static __always_inline int icmp_echo(struct __sk_buff *skb, __u8 *type, __u16 *id)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	if (data + L4_OFF + 8 > data_end)
		return -1;
	__u8 *t = data + L4_OFF;
	__u16 *idp = data + ICMP_ID_OFF;
	*type = *t;
	*id = *idp;
	return 0;
}

// nat_icmp_id rewrites the ICMP echo identifier and fixes the ICMP checksum
// (which has no pseudo-header — a plain 2-byte incremental update).
static __always_inline void nat_icmp_id(struct __sk_buff *skb, __u16 old, __u16 new)
{
	bpf_l4_csum_replace(skb, ICMP_CSUM_OFF, old, new, 2);
	bpf_skb_store_bytes(skb, ICMP_ID_OFF, &new, sizeof(new), 0);
}

// ---- IPv6 fabric-bridge NAT primitives -----------------------------------
// The v6 fabric bridge reuses the bridges/bridge_fwd/bridge_rev maps (all addr128-keyed)
// and mirrors the v4 bridge; only the header rewrites differ, because IPv6 has no
// L3 checksum and folds the address into every L4 pseudo-header (ICMPv6 included).

// The v6 masquerade gateway: fe80::1, the address the host veth owns. A bridged
// pod's client is masqueraded to it, so the pod's reply comes back to from_pod.
#define LINK_LOCAL_GW6 { { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }

// Two u64 compares folded into one branch, not a byte loop: an early-return
// loop leaves the verifier a separate fall-through state per byte, and each one
// re-explores everything after the call. memcpy because addr128 is byte-aligned.
static __always_inline int addr128_eq(const struct addr128 *a, const struct addr128 *b)
{
	__u64 a0, a1, b0, b1;
	__builtin_memcpy(&a0, a->b, 8);
	__builtin_memcpy(&a1, a->b + 8, 8);
	__builtin_memcpy(&b0, b->b, 8);
	__builtin_memcpy(&b1, b->b + 8, 8);
	return ((a0 ^ b0) | (a1 ^ b1)) == 0;
}

// l4_ports6 reads the TCP/UDP ports of an IPv6 frame (fixed 40-byte header).
static __always_inline int l4_ports6(struct __sk_buff *skb, __u16 *sport, __u16 *dport)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	if (data + L4_OFF6 + 4 > data_end)
		return -1;
	__u16 *p = data + L4_OFF6;
	*sport = p[0];
	*dport = p[1];
	return 0;
}

// icmp6_echo reads an ICMPv6 echo message's type and identifier (fixed header).
static __always_inline int icmp6_echo(struct __sk_buff *skb, __u8 *type, __u16 *id)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	if (data + L4_OFF6 + 8 > data_end)
		return -1;
	__u8 *t = data + L4_OFF6;
	__u16 *idp = data + ICMP6_ID_OFF;
	*type = *t;
	*id = *idp;
	return 0;
}

static __always_inline __u32 l4_csum_off6(__u8 proto)
{
	if (proto == IPPROTO_TCP)
		return TCP_CSUM_OFF6;
	if (proto == IPPROTO_UDP)
		return UDP_CSUM_OFF6;
	return ICMP6_CSUM_OFF; // ICMPv6
}

// nat_addr6 rewrites a 16-byte IPv6 address (at addr_off) and fixes the L4
// checksum over the full address change. There is no IPv6 header checksum; TCP,
// UDP, and ICMPv6 all carry the address in their pseudo-header sum, so the fix
// applies to every L4 proto the bridge handles. UDP with a zero checksum keeps
// its "no checksum" marker via BPF_F_MARK_MANGLED_0.
static __always_inline void nat_addr6(struct __sk_buff *skb, __u8 proto, __u32 addr_off,
				      const struct addr128 *old, const struct addr128 *new)
{
	__s64 diff = bpf_csum_diff((__be32 *)old->b, 16, (__be32 *)new->b, 16, 0);
	__u64 flags = BPF_F_PSEUDO_HDR;
	if (proto == IPPROTO_UDP)
		flags |= BPF_F_MARK_MANGLED_0;
	bpf_l4_csum_replace(skb, l4_csum_off6(proto), 0, diff, flags);
	bpf_skb_store_bytes(skb, addr_off, new->b, 16, 0);
}

// nat_port6 rewrites an L4 port (at port_off) of an IPv6 frame and fixes the L4
// checksum. The port is not in the pseudo-header, so a plain 2-byte update.
static __always_inline void nat_port6(struct __sk_buff *skb, __u8 proto, __u32 port_off, __u16 old, __u16 new)
{
	__u64 flags = 2;
	if (proto == IPPROTO_UDP)
		flags |= BPF_F_MARK_MANGLED_0;
	bpf_l4_csum_replace(skb, l4_csum_off6(proto), old, new, flags);
	bpf_skb_store_bytes(skb, port_off, &new, sizeof(new), 0);
}

// nat_icmp6_id rewrites the ICMPv6 echo identifier and fixes the ICMPv6 checksum
// (a plain 2-byte incremental update, like ICMPv4).
static __always_inline void nat_icmp6_id(struct __sk_buff *skb, __u16 old, __u16 new)
{
	bpf_l4_csum_replace(skb, ICMP6_CSUM_OFF, old, new, 2);
	bpf_skb_store_bytes(skb, ICMP6_ID_OFF, &new, sizeof(new), 0);
}

// icmp_v4_err reports whether an ICMPv4 type is an error that embeds the
// packet it is about (dest-unreachable incl. frag-needed, time-exceeded,
// parameter-problem).
static __always_inline int icmp_v4_err(__u8 type)
{
	return type == ICMP_DEST_UNREACH || type == ICMP_TIME_EXCEEDED || type == ICMP_PARAM_PROB;
}

// csum_upd16/32: RFC 1624 incremental checksum update (HC' = ~(~HC + ~m + m')),
// in plain C so embedded checksum fields can be recomputed and then written
// like any other payload bytes (each write folded into the outer ICMP
// checksum exactly once by emb_store16).
static __always_inline __u16 csum_upd16(__u16 c, __u16 old, __u16 new)
{
	__u32 sum = (__u16)~c;
	sum += (__u16)~old;
	sum += new;
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

static __always_inline __u16 csum_upd32(__u16 c, __u32 old, __u32 new)
{
	c = csum_upd16(c, old & 0xffff, new & 0xffff);
	return csum_upd16(c, old >> 16, new >> 16);
}

// emb — the fields the bridge rewrites inside an ICMPv4 error's embedded
// packet. Loaded/stored with skb_{load,store}_bytes at constant offsets.
struct emb {
	__u8  proto;
	__u32 saddr, daddr; // network order
	__u16 sport, dport; // network order
	__u16 ip_csum;      // embedded IP header checksum
	__u16 udp_csum;     // embedded UDP checksum (0 = none)
};

static __always_inline int emb_load(struct __sk_buff *skb, struct emb *e)
{
	__u8 vihl;
	if (bpf_skb_load_bytes(skb, EMB_IP_OFF, &vihl, 1) < 0 || vihl != 0x45)
		return -1;
	if (bpf_skb_load_bytes(skb, EMB_IP_PROTO_OFF, &e->proto, 1) < 0 ||
	    bpf_skb_load_bytes(skb, EMB_IP_CSUM_OFF, &e->ip_csum, 2) < 0 ||
	    bpf_skb_load_bytes(skb, EMB_SADDR_OFF, &e->saddr, 4) < 0 ||
	    bpf_skb_load_bytes(skb, EMB_DADDR_OFF, &e->daddr, 4) < 0 ||
	    bpf_skb_load_bytes(skb, EMB_SPORT_OFF, &e->sport, 2) < 0 ||
	    bpf_skb_load_bytes(skb, EMB_DPORT_OFF, &e->dport, 2) < 0)
		return -1;
	e->udp_csum = 0;
	if (e->proto == IPPROTO_UDP &&
	    bpf_skb_load_bytes(skb, EMB_UDP_CSUM_OFF, &e->udp_csum, 2) < 0)
		return -1;
	return 0;
}

// emb_store16/32 write an embedded field and fold the change into the OUTER
// ICMP checksum (which sums the whole payload). Every embedded byte the
// bridge touches — data and checksum fields alike — goes through these, so
// the outer checksum stays exact; a receiver verifies it, making any rewrite
// bug self-detect as a drop rather than silent corruption.
static __always_inline void emb_store16(struct __sk_buff *skb, __u32 off, __u16 old, __u16 new)
{
	bpf_l4_csum_replace(skb, ICMP_CSUM_OFF, old, new, 2);
	bpf_skb_store_bytes(skb, off, &new, sizeof(new), 0);
}

static __always_inline void emb_store32(struct __sk_buff *skb, __u32 off, __u32 old, __u32 new)
{
	bpf_l4_csum_replace(skb, ICMP_CSUM_OFF, old, new, 4);
	bpf_skb_store_bytes(skb, off, &new, sizeof(new), 0);
}

// emb_rewrite applies one address+port translation to the embedded packet:
// saddr->nsaddr, daddr->ndaddr, and (when nport != 0) the port at port_off ->
// nport. The embedded IP checksum is recomputed for the address changes; the
// embedded UDP checksum (when present) for both — its pseudo-header sums the
// addresses. An absent UDP checksum that would become 0 stays 0 (no checksum).
static __always_inline void emb_rewrite(struct __sk_buff *skb, struct emb *e,
					__u32 nsaddr, __u32 ndaddr,
					__u32 port_off, __u16 oport, __u16 nport)
{
	__u16 ip_csum = e->ip_csum;
	ip_csum = csum_upd32(ip_csum, e->saddr, nsaddr);
	ip_csum = csum_upd32(ip_csum, e->daddr, ndaddr);

	if (e->saddr != nsaddr)
		emb_store32(skb, EMB_SADDR_OFF, e->saddr, nsaddr);
	if (e->daddr != ndaddr)
		emb_store32(skb, EMB_DADDR_OFF, e->daddr, ndaddr);
	if (ip_csum != e->ip_csum)
		emb_store16(skb, EMB_IP_CSUM_OFF, e->ip_csum, ip_csum);
	if (nport && nport != oport)
		emb_store16(skb, port_off, oport, nport);

	if (e->proto == IPPROTO_UDP && e->udp_csum) {
		__u16 udp = e->udp_csum;
		udp = csum_upd32(udp, e->saddr, nsaddr); // pseudo-header
		udp = csum_upd32(udp, e->daddr, ndaddr);
		if (nport)
			udp = csum_upd16(udp, oport, nport);
		if (!udp)
			udp = 0xffff; // 0 means "no checksum" on the wire
		if (udp != e->udp_csum)
			emb_store16(skb, EMB_UDP_CSUM_OFF, e->udp_csum, udp);
	}
}

// icmp6_err reports whether an ICMPv6 type is an error (RFC 4443: errors are
// types 0-127 — dest-unreachable, packet-too-big, time-exceeded, param-problem).
static __always_inline int icmp6_err(__u8 type)
{
	return type < 128;
}

// csum_upd128 folds a 16-byte address change into a checksum (the ICMPv6 /
// UDPv6 pseudo-header sums the full addresses).
static __always_inline __u16 csum_upd128(__u16 c, const struct addr128 *o, const struct addr128 *n)
{
	__u32 ow[4], nw[4];
	__builtin_memcpy(ow, o->b, 16);
	__builtin_memcpy(nw, n->b, 16);
#pragma unroll
	for (int i = 0; i < 4; i++)
		c = csum_upd32(c, ow[i], nw[i]);
	return c;
}

// emb6 — the fields the v6 bridge rewrites inside an ICMPv6 error's embedded
// packet. The embedded IPv6 header has no checksum of its own (unlike v4);
// only the outer ICMPv6 checksum and the embedded UDP checksum matter.
struct emb6 {
	__u8  proto;
	struct addr128 saddr, daddr;
	__u16 sport, dport; // network order
	__u16 udp_csum;
};

static __always_inline int emb6_load(struct __sk_buff *skb, struct emb6 *e)
{
	__u8 ver;
	if (bpf_skb_load_bytes(skb, EMB6_IP_OFF, &ver, 1) < 0 || (ver >> 4) != 6)
		return -1;
	if (bpf_skb_load_bytes(skb, EMB6_NEXTHDR_OFF, &e->proto, 1) < 0 ||
	    bpf_skb_load_bytes(skb, EMB6_SADDR_OFF, &e->saddr, 16) < 0 ||
	    bpf_skb_load_bytes(skb, EMB6_DADDR_OFF, &e->daddr, 16) < 0 ||
	    bpf_skb_load_bytes(skb, EMB6_SPORT_OFF, &e->sport, 2) < 0 ||
	    bpf_skb_load_bytes(skb, EMB6_DPORT_OFF, &e->dport, 2) < 0)
		return -1;
	e->udp_csum = 0;
	if (e->proto == IPPROTO_UDP &&
	    bpf_skb_load_bytes(skb, EMB6_UDP_CSUM_OFF, &e->udp_csum, 2) < 0)
		return -1;
	return 0;
}

// emb6_store16 / emb6_store_addr write embedded fields and fold every changed
// byte into the OUTER ICMPv6 checksum exactly once (same discipline as v4:
// receivers verify it, so a rewrite bug self-detects as a drop).
static __always_inline void emb6_store16(struct __sk_buff *skb, __u32 off, __u16 old, __u16 new)
{
	bpf_l4_csum_replace(skb, ICMP6_CSUM_OFF, old, new, 2);
	bpf_skb_store_bytes(skb, off, &new, sizeof(new), 0);
}

static __always_inline void emb6_store_addr(struct __sk_buff *skb, __u32 off,
					    const struct addr128 *o, const struct addr128 *n)
{
	__u32 ow[4], nw[4];
	__builtin_memcpy(ow, o->b, 16);
	__builtin_memcpy(nw, n->b, 16);
#pragma unroll
	for (int i = 0; i < 4; i++)
		if (ow[i] != nw[i])
			bpf_l4_csum_replace(skb, ICMP6_CSUM_OFF, ow[i], nw[i], 4);
	bpf_skb_store_bytes(skb, off, n->b, 16, 0);
}

// emb6_rewrite applies one address+port translation to the embedded v6 packet.
// The embedded UDP checksum (mandatory in v6) is recomputed for the
// pseudo-header address changes and the port.
static __always_inline void emb6_rewrite(struct __sk_buff *skb, struct emb6 *e,
					 const struct addr128 *nsaddr, const struct addr128 *ndaddr,
					 __u32 port_off, __u16 oport, __u16 nport)
{
	emb6_store_addr(skb, EMB6_SADDR_OFF, &e->saddr, nsaddr);
	emb6_store_addr(skb, EMB6_DADDR_OFF, &e->daddr, ndaddr);
	if (nport && nport != oport)
		emb6_store16(skb, port_off, oport, nport);
	if (e->proto == IPPROTO_UDP && e->udp_csum) {
		__u16 udp = e->udp_csum;
		udp = csum_upd128(udp, &e->saddr, nsaddr);
		udp = csum_upd128(udp, &e->daddr, ndaddr);
		if (nport)
			udp = csum_upd16(udp, oport, nport);
		if (!udp)
			udp = 0xffff;
		if (udp != e->udp_csum)
			emb6_store16(skb, EMB6_UDP_CSUM_OFF, e->udp_csum, udp);
	}
}

// Ports are drawn at random. That many draws find a free one until almost all are
// taken; a CPU that has just failed tries less, so that a flood of packets towards
// an exhausted destination stays cheap.
#define SNAT_ATTEMPTS       256
#define SNAT_ATTEMPTS_AGAIN 32
#define SNAT_FAILED_NS      1000000

// The top of the bridge's port range is for the node's own connections, kubelet
// probes first of all: pods can not take it. The node uses the rest once that is
// taken. Likewise pods can not fill the last eighth of the bridge's table.
#define BRIDGE_NODE_PORTS 4096
#define BRIDGE_POD_FLOWS  (BRIDGE_FLOWS / 8 * 7)
#define SNAT_NODE         0x100 // with the TCP flags: the node itself is the client

#define TCP_F_FIN 0x01
#define TCP_F_SYN 0x02
#define TCP_F_RST 0x04
#define TCP_F_ACK 0x10

// tcp_flags reads a TCP segment's flags; 0 for any other protocol.
static __always_inline __u8 tcp_flags(struct __sk_buff *skb, __u8 proto, __u32 l4off)
{
	__u8 f = 0;
	if (proto != IPPROTO_TCP || bpf_skb_load_bytes(skb, l4off + 13, &f, 1) < 0)
		return 0;
	return f;
}

static __always_inline int tcp_opens(__u8 tcp)
{
	return (tcp & (TCP_F_SYN | TCP_F_ACK)) == TCP_F_SYN;
}

static __always_inline void snat_stat(__u32 counter)
{
	__u64 *v = bpf_map_lookup_elem(&snat_stats, &counter);
	if (v)
		__sync_fetch_and_add(v, 1);
}

// flow_touch records a packet of the flow. The agent's sweep picks the idle
// timeout by these flags.
static __always_inline void flow_touch(struct snat_rev_val *rv, __u8 tcp, int reply)
{
	__u32 f = rv->flags;
	rv->last_seen = bpf_ktime_get_ns();
	if (tcp & TCP_F_RST)
		f |= SNAT_F_RST;
	else if (tcp & TCP_F_FIN)
		f |= reply ? SNAT_F_FIN_REPLY : SNAT_F_FIN;
	else if (!reply && tcp_opens(tcp))
		f = 0; // a new connection on the same ports
	if (reply)
		f |= SNAT_F_REPLY;
	else if (f & SNAT_F_REPLY)
		f |= SNAT_F_STREAM;
	if (f != rv->flags)
		rv->flags = f;
}

static __always_inline int snat_in_use(struct snat_scratch_val *s)
{
	s->uk.over = 0;
	__u32 *made = bpf_map_lookup_elem(&snat_use, &s->uk);
	__u32 n = made ? *made : 0;
	s->uk.over = 1;
	__u32 *over = bpf_map_lookup_elem(&snat_use, &s->uk);
	return (int)(n - (over ? *over : 0));
}

static __always_inline void snat_made(struct snat_scratch_val *s)
{
	s->uk.over = 0;
	__u32 *made = bpf_map_lookup_elem(&snat_use, &s->uk);
	if (!made) {
		__u32 none = 0;
		bpf_map_update_elem(&snat_use, &s->uk, &none, BPF_NOEXIST);
		made = bpf_map_lookup_elem(&snat_use, &s->uk);
	}
	if (made)
		__sync_fetch_and_add(made, 1);
}

// flow_made counts a flow that has just been recorded.
static __always_inline void flow_made(struct snat_scratch_val *s, struct ct_fwd_key *fk, __u32 bridge)
{
	s->uk.ip = fk->client_ip;
	s->uk.bridge = bridge;
	snat_made(s);
	if (bridge) {
		__builtin_memset(&s->uk.ip, 0, sizeof(s->uk.ip));
		snat_made(s);
	}
}

static __always_inline int flow_is(struct ct_rev_val *to, struct ct_fwd_key *fk, const struct addr128 *src)
{
	return to->client_port == fk->client_port && addr128_eq(&to->client_ip, &fk->client_ip) &&
	       addr128_eq(&to->fabric_ip, src);
}

// flow_find looks a flow up by its forward direction and leaves its port in s->rk.
// The index counts only while the port still belongs to this flow.
static __always_inline struct snat_rev_val *flow_find(void *fwd, void *rev, struct snat_scratch_val *s,
						      struct ct_fwd_key *fk, const struct addr128 *src)
{
	__u16 *have = bpf_map_lookup_elem(fwd, fk);
	if (!have)
		return NULL;
	s->rk.gw_port = *have;
	asm volatile("" ::: "memory");
	struct snat_rev_val *rv = bpf_map_lookup_elem(rev, &s->rk);
	return rv && flow_is(&rv->to, fk, src) ? rv : NULL;
}

// flow_adopt moves a flow an older agent recorded in ct_rev and ct_fwd, port and
// all, and returns the port; 0 when there is none. Several CPUs may be at it: the
// new index is in place before the old one goes, and whoever comes late finds the
// flow already moved.
static __always_inline __u16 flow_adopt(void *fwd, void *rev, struct snat_scratch_val *s, struct ct_fwd_key *fk,
					const struct addr128 *src, __u8 tcp, __u32 bridge)
{
	__u16 *have = bpf_map_lookup_elem(&ct_fwd, fk);
	if (!have)
		return 0;
	s->rk.gw_port = *have;
	s->port = *have;
	asm volatile("" ::: "memory");
	struct ct_rev_val *old = bpf_map_lookup_elem(&ct_rev, &s->rk);
	int made = 0;
	if (old && flow_is(old, fk, src)) {
		__u32 flags = s->nv.flags;
		if (!tcp_opens(tcp))
			s->nv.flags |= SNAT_F_REPLY; // unknown, so assume it is established
		long err = bpf_map_update_elem(rev, &s->rk, &s->nv, BPF_NOEXIST);
		s->nv.flags = flags;
		if (err && err != -17) // EEXIST
			return s->port; // no room: it stays where it is
		made = !err;
	}
	if (!made) {
		struct snat_rev_val *rv = bpf_map_lookup_elem(rev, &s->rk);
		if (!rv || !flow_is(&rv->to, fk, src)) {
			bpf_map_delete_elem(&ct_fwd, fk); // the port is someone else's
			return 0;
		}
		flow_touch(rv, tcp, 0);
	}
	if (bpf_map_update_elem(fwd, fk, &s->port, BPF_ANY) != 0) {
		if (made)
			bpf_map_delete_elem(rev, &s->rk);
		return s->port;
	}
	if (made)
		flow_made(s, fk, bridge);
	bpf_map_delete_elem(&ct_rev, &s->rk);
	bpf_map_delete_elem(&ct_fwd, fk);
	return s->port;
}

// flow_port returns the port a flow's source is rewritten to (network order),
// allocating one for a new flow, or 0 after counting why it could not. fk is the
// flow as it arrives, dst the address the rewritten packet goes to, src what a
// reply is turned back into. The insert into rev that wins owns the port, and the
// insert into fwd that wins decides which port two CPUs with the first packets of
// one flow both use.
static __always_inline int flow_port(void *fwd, void *rev, struct ct_fwd_key *fk, const struct addr128 *dst,
				     const struct addr128 *src, __u32 tcp, __u32 bridge)
{
	__u32 zero = 0;
	struct snat_scratch_val *s = bpf_map_lookup_elem(&snat_scratch, &zero);
	if (!s || !fk || !dst || !src)
		return 0;
	s->rk.proto = fk->proto;
	s->rk.pad = 0;
	s->rk.net = fk->net;
	s->rk.vpc_ip = *dst;
	s->rk.pod_port = fk->pod_port;
	s->rk.pad2 = 0;

	struct snat_rev_val *rv = flow_find(fwd, rev, s, fk, src);
	if (rv) {
		flow_touch(rv, tcp, 0);
		return s->rk.gw_port;
	}

	__u64 now = bpf_ktime_get_ns();
	s->nv.to.fabric_ip = *src;
	s->nv.to.client_ip = fk->client_ip;
	s->nv.to.client_port = fk->client_port;
	s->nv.to.pad = 0;
	s->nv.flags = (tcp & TCP_F_RST) ? SNAT_F_RST : (tcp & TCP_F_FIN) ? SNAT_F_FIN : 0;
	s->nv.last_seen = now;

	__u16 port = flow_adopt(fwd, rev, s, fk, src, tcp, bridge);
	if (port)
		return port;
	// Another CPU may have moved or made it since the first look.
	rv = flow_find(fwd, rev, s, fk, src);
	if (rv) {
		flow_touch(rv, tcp, 0);
		return s->rk.gw_port;
	}

	int node = bridge && (tcp & SNAT_NODE);
	s->uk.bridge = bridge;
	if (!node) {
		s->uk.ip = fk->client_ip;
		if (snat_in_use(s) >= SNAT_SOURCE_FLOWS) {
			snat_stat(SNATS_SOURCE_LIMIT);
			return 0;
		}
		if (bridge) {
			__builtin_memset(&s->uk.ip, 0, sizeof(s->uk.ip));
			if (snat_in_use(s) >= BRIDGE_POD_FLOWS) {
				snat_stat(SNATS_TABLE_FULL);
				return 0;
			}
		}
	}

	__u32 base = bridge ? BRIDGE_PORT_BASE : MASQ_PORT_BASE;
	__u32 span = bridge ? BRIDGE_PORT_SPAN - BRIDGE_NODE_PORTS : MASQ_PORT_SPAN;
	int attempts = now - s->failed < SNAT_FAILED_NS ? SNAT_ATTEMPTS_AGAIN : SNAT_ATTEMPTS;
	int full = 0;
	s->port = 0;
	for (int i = 0; i < SNAT_ATTEMPTS; i++) {
		if (i >= attempts)
			break;
		__u32 r = bpf_get_prandom_u32();
		if (node && i < attempts / 2)
			r = BRIDGE_PORT_BASE + BRIDGE_PORT_SPAN - BRIDGE_NODE_PORTS + r % BRIDGE_NODE_PORTS;
		else
			r = base + r % span;
		s->rk.gw_port = bpf_htons(r);
		asm volatile("" ::: "memory");
		if (bpf_map_lookup_elem(&ct_rev, &s->rk))
			continue; // an older flow may still be using it
		long err = bpf_map_update_elem(rev, &s->rk, &s->nv, BPF_NOEXIST);
		if (!err) {
			s->port = s->rk.gw_port;
			break;
		}
		if (err != -17) { // EEXIST
			full = 1;
			break;
		}
	}
	if (!s->port) {
		if (attempts == SNAT_ATTEMPTS)
			s->failed = now;
		snat_stat(full ? SNATS_TABLE_FULL : SNATS_EXHAUSTED);
		return 0;
	}
	asm volatile("" ::: "memory");
	long err = bpf_map_update_elem(fwd, fk, &s->port, BPF_NOEXIST);
	if (err == -17) {
		rv = flow_find(fwd, rev, s, fk, src);
		if (rv) {
			port = s->rk.gw_port;
			flow_touch(rv, tcp, 0);
			s->rk.gw_port = s->port;
			asm volatile("" ::: "memory");
			bpf_map_delete_elem(rev, &s->rk);
			return port;
		}
		s->rk.gw_port = s->port;
		asm volatile("" ::: "memory");
		err = bpf_map_update_elem(fwd, fk, &s->port, BPF_ANY); // it was left over
	}
	if (err) {
		bpf_map_delete_elem(rev, &s->rk);
		snat_stat(SNATS_TABLE_FULL);
		return 0;
	}
	flow_made(s, fk, bridge);
	return s->port;
}

static __attribute__((noinline)) int masq_flow_port(struct ct_fwd_key *fk, const struct addr128 *dst,
						    const struct addr128 *src, __u32 tcp)
{
	return flow_port(&snat_fwd, &snat_rev, fk, dst, src, tcp, 0);
}

static __attribute__((noinline)) int bridge_flow_port(struct ct_fwd_key *fk, const struct addr128 *dst,
						      const struct addr128 *src, __u32 tcp)
{
	return flow_port(&bridge_fwd, &bridge_rev, fk, dst, src, tcp, 1);
}

// from_node marks a bridged packet the node itself has sent.
static __always_inline __u32 from_node(struct __sk_buff *skb)
{
	return skb->ingress_ifindex ? 0 : SNAT_NODE;
}

// bridge_flow_port_of returns the port a bridged flow already has, for an ICMP
// error about it.
static __always_inline __u16 *bridge_flow_port_of(struct ct_fwd_key *fk)
{
	__u16 *port = bpf_map_lookup_elem(&bridge_fwd, fk);
	return port ? port : bpf_map_lookup_elem(&ct_fwd, fk);
}

// flow_owner finds whose flow a rewritten port is. tcp carries the segment's
// flags; an ICMP error passes touch 0, it is not a packet of the flow.
static __always_inline struct ct_rev_val *flow_owner(void *rev, struct ct_rev_key *rk, __u8 tcp, int touch)
{
	struct snat_rev_val *rv = bpf_map_lookup_elem(rev, rk);
	if (rv) {
		if (touch)
			flow_touch(rv, tcp, 1);
		return &rv->to;
	}
	// A flow an older agent recorded, until its client sends again.
	return bpf_map_lookup_elem(&ct_rev, rk);
}

// bridge_forward_icmp_err translates a network-emitted ICMP error (typically
// frag-needed — the PMTU signal) toward the pod. The error is addressed to the
// fabric IP because the pod's un-NAT'd reply carried it as source; its embedded
// packet is that reply, fabric:pod_port -> client:client_port. Look the flow up
// in bridge_fwd (the same key its forward direction uses), then translate outer and
// embedded through the same NAT: the pod must see the embedded packet exactly
// as it sent it (vpc:pod_port -> gw:gw_port) or its stack won't match a socket.
// Errors about ICMP-echo flows are not translated (no PMTU value for pings).
static __always_inline int bridge_forward_icmp_err(struct __sk_buff *skb, struct iphdr *ip, __u32 net, struct addr128 vpc_ip)
{
	struct emb e;
	if (emb_load(skb, &e) < 0)
		return TC_ACT_SHOT;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	__u32 osrc = ip->saddr, odst = ip->daddr; // copied: stores below invalidate ip
	if (e.saddr != odst)
		return TC_ACT_SHOT; // embedded source must be the fabric IP the error targets

	struct addr128 client128, fabric128;
	v4_to_128(&client128, e.daddr);
	v4_to_128(&fabric128, e.saddr);
	struct ct_fwd_key fk = {
		.proto = e.proto,
		.net = net,
		.client_ip = client128,
		.fabric_ip = fabric128,
		.client_port = e.dport,
		.pod_port = e.sport,
	};
	__u16 *gw_port = bridge_flow_port_of(&fk);
	if (!gw_port)
		return TC_ACT_SHOT; // no such bridged flow

	__u32 vpc = v4_of_128(&vpc_ip), gw = bpf_htonl(LINK_LOCAL_GW);
	nat_addr(skb, IPPROTO_ICMP, IP_DADDR_OFF, odst, vpc);
	nat_addr(skb, IPPROTO_ICMP, IP_SADDR_OFF, osrc, gw); // reporter hidden, like any client
	emb_rewrite(skb, &e, vpc, gw, EMB_DPORT_OFF, e.dport, *gw_port);
	return TC_ACT_OK; // delivered to the pod; its stack applies the PMTU/error
}

// bridge_forward_icmp is the ICMP-echo forward half: the echo identifier stands
// in for the L4 port. A request is DNATed fabric->VPC, its client masqueraded to
// the gateway, and its id rewritten to a unique gw_id so replies demux (the
// client is hidden, so id is the only distinguishing field). Echo requests and
// ICMP errors cross (bridge_forward_icmp_err); the rest is dropped.
static __always_inline int bridge_forward_icmp(struct __sk_buff *skb, struct iphdr *ip, __u32 net, struct addr128 vpc_ip)
{
	__u8 type;
	__u16 id;
	if (icmp_echo(skb, &type, &id) < 0)
		return TC_ACT_SHOT;
	if (icmp_v4_err(type))
		return bridge_forward_icmp_err(skb, ip, net, vpc_ip);
	if (type != ICMP_ECHO_REQUEST)
		return TC_ACT_SHOT;
	__u32 client = ip->saddr, fabric = ip->daddr;
	struct addr128 client128, fabric128;
	v4_to_128(&client128, client);
	v4_to_128(&fabric128, fabric);

	struct ct_fwd_key fk = {
		.proto = IPPROTO_ICMP,
		.net = net,
		.client_ip = client128,
		.fabric_ip = fabric128,
		.client_port = id,
	};
	__u16 gw_id = bridge_flow_port(&fk, &vpc_ip, &fabric128, from_node(skb));
	if (!gw_id)
		return TC_ACT_SHOT;

	nat_addr(skb, IPPROTO_ICMP, IP_DADDR_OFF, fabric, v4_of_128(&vpc_ip));
	nat_addr(skb, IPPROTO_ICMP, IP_SADDR_OFF, client, bpf_htonl(LINK_LOCAL_GW));
	nat_icmp_id(skb, id, gw_id);
	return TC_ACT_OK;
}

// bridge_forward is the north-south DNAT+SNAT, done in to_pod when a packet's
// destination is a fabric IP: fabric->VPC on the destination, client->gateway
// (169.254.1.1:gw_port) on the source. The pod sees only the gateway.
static __always_inline int bridge_forward(struct __sk_buff *skb, struct iphdr *ip, __u32 net, struct addr128 vpc_ip)
{
	if (ip->ihl != 5)
		return TC_ACT_SHOT;
	__u8 proto = ip->protocol;
	if (proto == IPPROTO_ICMP)
		return bridge_forward_icmp(skb, ip, net, vpc_ip);
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return TC_ACT_SHOT; // bridge handles TCP/UDP/ICMP-echo; other ICMP is dropped
	__u16 cport, pport;
	if (l4_ports(skb, &cport, &pport) < 0)
		return TC_ACT_SHOT;
	__u32 client = ip->saddr, fabric = ip->daddr;
	struct addr128 client128, fabric128;
	v4_to_128(&client128, client);
	v4_to_128(&fabric128, fabric);

	// North-south security groups (v2): a grouped pod is default-deny to
	// pod/external north-south, reopened by a from.cidr rule. Only NS_MARK'd
	// (eBPF-redirected, pod-originated) traffic is gated; host-originated
	// kubelet probes reach here via the kernel /32 route unmarked and stay
	// exempt (invariant #7). Checked before the port allocation so a denied
	// packet leaves no connection state.
	if ((skb->mark & NS_MARK) && !ns_sg_admit(net, vpc_ip, client128, proto, pport)) {
		count_sg_drop(net);
		return TC_ACT_SHOT;
	}

	struct ct_fwd_key fk = {
		.proto = proto,
		.net = net,
		.client_ip = client128,
		.fabric_ip = fabric128,
		.client_port = cport,
		.pod_port = pport,
	};
	__u16 gw_port = bridge_flow_port(&fk, &vpc_ip, &fabric128, tcp_flags(skb, proto, L4_SPORT_OFF) | from_node(skb));
	if (!gw_port)
		return TC_ACT_SHOT;

	nat_addr(skb, proto, IP_DADDR_OFF, fabric, v4_of_128(&vpc_ip));
	nat_addr(skb, proto, IP_SADDR_OFF, client, bpf_htonl(LINK_LOCAL_GW));
	nat_port(skb, proto, L4_SPORT_OFF, cport, gw_port);
	return TC_ACT_OK; // delivered to the pod (src is now the gateway)
}

// deliver_net0 sends a (default-network) packet to `dst`: same-node redirect,
// cross-node encap, or hand off to the kernel (local node / off-cluster). Used
// for a bridge reply after it has been un-NATed to fabric->client.
static __always_inline int deliver_net0(struct __sk_buff *skb, struct addr128 dst)
{
	struct endpoint *l = local_of(0, dst);
	if (l)
		return deliver_resolved(skb, l, &dst);
	__u32 *node_ip = remote_of(0, dst);
	if (node_ip)
		return encap(skb, 0, *node_ip, 0);
	// A *remote node* client (hostNetwork — e.g. an apiserver probing a VPC
	// pod's fabric IP): encapsulate the reply to that node, for the same reason
	// as from_pod's node_remotes leg — the kernel path would emit it with the
	// pod's fabric source, which a spoof-guarding underlay (OCI) drops. The
	// node's own addresses are never in the map (watchNodes skips self), so
	// same-node replies still go up the local stack.
	__u32 *nnode = node_remote_of(dst);
	if (nnode)
		return encap(skb, 0, *nnode, 0);
	return TC_ACT_OK;
}

// bridge_reverse is the reply un-NAT, done in from_pod when a VPC pod replies to
// the gateway (169.254.1.1): look the masquerade port back up, restore
// vpc->fabric on the source and gateway->client on the destination, then
// deliver the reply on the default network.
// bridge_reverse_icmp is the ICMP-echo reverse half: an echo reply the pod sends
// to the gateway carries the gw_id in its identifier; look it up, restore
// vpc->fabric and gateway->client, and rewrite the id back to the client's
// original before delivering on the default network.
// bridge_reverse_icmp_err translates a pod-emitted ICMP error (port
// unreachable, time-exceeded — what makes UDP probes fail fast and traceroute
// terminate) out to the client. The pod addressed it to the gateway because
// the offending packet's masqueraded source was gw:gw_port; that packet is
// embedded, so bridge_rev keyed on the embedded (gw_port, vpc, pod_port) recovers
// the client, and outer + embedded are translated back: the client's stack
// must see its own original packet (client:client_port -> fabric:pod_port)
// inside the error to match it to a socket. Errors about echo flows pass for
// TCP/UDP only (no value in translating errors about pings).
static __always_inline int bridge_reverse_icmp_err(struct __sk_buff *skb, struct iphdr *ip, __u32 net)
{
	struct emb e;
	if (emb_load(skb, &e) < 0)
		return TC_ACT_OK;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		return TC_ACT_OK;
	__u32 osrc = ip->saddr; // copied: stores below invalidate ip
	if (e.saddr != bpf_htonl(LINK_LOCAL_GW) || e.daddr != osrc)
		return TC_ACT_OK; // embedded must be a bridged inbound: gw -> this pod

	struct addr128 vpc128;
	v4_to_128(&vpc128, e.daddr);
	struct ct_rev_key rk = {
		.proto = e.proto,
		.gw_port = e.sport,
		.net = net,
		.vpc_ip = vpc128,
		.pod_port = e.dport,
	};
	struct ct_rev_val *rv = flow_owner(&bridge_rev, &rk, 0, 0);
	if (!rv)
		return TC_ACT_OK;

	__u32 fabric = v4_of_128(&rv->fabric_ip), client = v4_of_128(&rv->client_ip);
	nat_addr(skb, IPPROTO_ICMP, IP_SADDR_OFF, osrc, fabric);
	nat_addr(skb, IPPROTO_ICMP, IP_DADDR_OFF, bpf_htonl(LINK_LOCAL_GW), client);
	emb_rewrite(skb, &e, client, fabric, EMB_SPORT_OFF, e.sport, rv->client_port);
	return deliver_net0(skb, rv->client_ip);
}

static __always_inline int bridge_reverse_icmp(struct __sk_buff *skb, struct iphdr *ip, __u32 net)
{
	__u8 type;
	__u16 gw_id;
	if (icmp_echo(skb, &type, &gw_id) < 0)
		return TC_ACT_OK;
	if (icmp_v4_err(type))
		return bridge_reverse_icmp_err(skb, ip, net);
	if (type != ICMP_ECHO_REPLY)
		return TC_ACT_OK;
	struct addr128 vpc128;
	v4_to_128(&vpc128, ip->saddr);

	struct ct_rev_key rk = {
		.proto = IPPROTO_ICMP,
		.gw_port = gw_id,
		.net = net,
		.vpc_ip = vpc128,
	};
	struct ct_rev_val *rv = flow_owner(&bridge_rev, &rk, 0, 1);
	if (!rv)
		return TC_ACT_OK;

	nat_addr(skb, IPPROTO_ICMP, IP_SADDR_OFF, ip->saddr, v4_of_128(&rv->fabric_ip));
	nat_addr(skb, IPPROTO_ICMP, IP_DADDR_OFF, bpf_htonl(LINK_LOCAL_GW), v4_of_128(&rv->client_ip));
	nat_icmp_id(skb, gw_id, rv->client_port);
	return deliver_net0(skb, rv->client_ip);
}

static __always_inline int bridge_reverse(struct __sk_buff *skb, struct iphdr *ip, __u32 net)
{
	if (ip->ihl != 5)
		return TC_ACT_OK;
	__u8 proto = ip->protocol;
	if (proto == IPPROTO_ICMP)
		return bridge_reverse_icmp(skb, ip, net);
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return TC_ACT_OK;
	__u16 pport, gw_port;
	if (l4_ports(skb, &pport, &gw_port) < 0)
		return TC_ACT_OK;
	struct addr128 vpc128;
	v4_to_128(&vpc128, ip->saddr);

	struct ct_rev_key rk = {
		.proto = proto,
		.gw_port = gw_port,
		.net = net,
		.vpc_ip = vpc128,
		.pod_port = pport,
	};
	struct ct_rev_val *rv = flow_owner(&bridge_rev, &rk, tcp_flags(skb, proto, L4_SPORT_OFF), 1);
	if (!rv)
		return TC_ACT_OK; // no state: the kernel has no route for the gateway, drops it

	nat_addr(skb, proto, IP_SADDR_OFF, ip->saddr, v4_of_128(&rv->fabric_ip));
	nat_addr(skb, proto, IP_DADDR_OFF, bpf_htonl(LINK_LOCAL_GW), v4_of_128(&rv->client_ip));
	nat_port(skb, proto, L4_DPORT_OFF, gw_port, rv->client_port);
	return deliver_net0(skb, rv->client_ip);
}

// bridge_forward6_icmp_err translates a network-emitted ICMPv6 error toward
// the pod — packet-too-big above all: v6 does not fragment in flight, so
// without this the pod never learns the path MTU for its bridged replies. The
// v6 twin of bridge_forward_icmp_err; the outer address rewrites ride
// nat_addr6 (the ICMPv6 checksum's pseudo-header covers them), the embedded
// rewrite folds into the same checksum via emb6_rewrite.
static __always_inline int bridge_forward6_icmp_err(struct __sk_buff *skb, struct pkt *p, __u32 net, struct addr128 vpc_ip)
{
	struct emb6 e;
	if (emb6_load(skb, &e) < 0)
		return TC_ACT_SHOT;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	if (!addr128_eq(&e.saddr, &p->dst))
		return TC_ACT_SHOT; // embedded source must be the fabric IP the error targets

	struct ct_fwd_key fk = {
		.proto = e.proto,
		.net = net,
		.client_ip = e.daddr,
		.fabric_ip = e.saddr,
		.client_port = e.dport,
		.pod_port = e.sport,
	};
	__u16 *gw_port = bridge_flow_port_of(&fk);
	if (!gw_port)
		return TC_ACT_SHOT;

	struct addr128 gw = LINK_LOCAL_GW6;
	nat_addr6(skb, IPPROTO_ICMPV6, IP6_DADDR_OFF, &p->dst, &vpc_ip);
	nat_addr6(skb, IPPROTO_ICMPV6, IP6_SADDR_OFF, &p->src, &gw);
	emb6_rewrite(skb, &e, &vpc_ip, &gw, EMB6_DPORT_OFF, e.dport, *gw_port);
	return TC_ACT_OK;
}

// bridge_reverse6_icmp_err translates a pod-emitted ICMPv6 error (port
// unreachable to a probe, time-exceeded) out to the client — the v6 twin of
// bridge_reverse_icmp_err.
static __always_inline int bridge_reverse6_icmp_err(struct __sk_buff *skb, struct pkt *p, __u32 net)
{
	struct addr128 gw = LINK_LOCAL_GW6;
	struct emb6 e;
	if (emb6_load(skb, &e) < 0)
		return TC_ACT_OK;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		return TC_ACT_OK;
	if (!addr128_eq(&e.saddr, &gw) || !addr128_eq(&e.daddr, &p->src))
		return TC_ACT_OK; // embedded must be a bridged inbound: gw -> this pod

	struct ct_rev_key rk = {
		.proto = e.proto,
		.gw_port = e.sport,
		.net = net,
		.vpc_ip = e.daddr,
		.pod_port = e.dport,
	};
	struct ct_rev_val *rv = flow_owner(&bridge_rev, &rk, 0, 0);
	if (!rv)
		return TC_ACT_OK;

	nat_addr6(skb, IPPROTO_ICMPV6, IP6_SADDR_OFF, &p->src, &rv->fabric_ip);
	nat_addr6(skb, IPPROTO_ICMPV6, IP6_DADDR_OFF, &gw, &rv->client_ip);
	emb6_rewrite(skb, &e, &rv->client_ip, &rv->fabric_ip, EMB6_SPORT_OFF, e.sport, rv->client_port);
	return deliver_net0(skb, rv->client_ip);
}

// bridge_forward6 is the v6 fabric bridge forward half, done in to_pod when a
// packet's destination is a v6 fabric IP: DNAT fabric->VPC and masquerade the
// client to fe80::1:gw_port, mirroring bridge_forward. The client/fabric/vpc
// addresses are already 128-bit in `p`, and bridge_fwd/bridge_rev are addr128-keyed, so
// the connection table is shared with v4. TCP/UDP/ICMPv6-echo; other ICMPv6 is
// dropped (NDP never reaches here — it is link-scoped and short-circuited).
static __always_inline int bridge_forward6(struct __sk_buff *skb, struct pkt *p, __u32 net, struct addr128 vpc_ip)
{
	__u8 proto = p->proto;
	struct addr128 gw = LINK_LOCAL_GW6;

	if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		__u16 id;
		if (icmp6_echo(skb, &type, &id) < 0)
			return TC_ACT_SHOT;
		if (icmp6_err(type))
			return bridge_forward6_icmp_err(skb, p, net, vpc_ip);
		if (type != ICMP6_ECHO_REQUEST)
			return TC_ACT_SHOT;
		struct ct_fwd_key fk = {
			.proto = proto,
			.net = net,
			.client_ip = p->src,
			.fabric_ip = p->dst,
			.client_port = id,
		};
		__u16 gw_id = bridge_flow_port(&fk, &vpc_ip, &p->dst, from_node(skb));
		if (!gw_id)
			return TC_ACT_SHOT;
		nat_addr6(skb, proto, IP6_DADDR_OFF, &p->dst, &vpc_ip);
		nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &gw);
		nat_icmp6_id(skb, id, gw_id);
		return TC_ACT_OK;
	}
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	__u16 cport, pport;
	if (l4_ports6(skb, &cport, &pport) < 0)
		return TC_ACT_SHOT;
	// North-south security groups (v2), the v6 twin of bridge_forward: only
	// NS_MARK'd pod-originated traffic is gated; kubelet stays exempt.
	if ((skb->mark & NS_MARK) && !ns_sg_admit(net, vpc_ip, p->src, proto, pport)) {
		count_sg_drop(net);
		return TC_ACT_SHOT;
	}
	struct ct_fwd_key fk = {
		.proto = proto,
		.net = net,
		.client_ip = p->src,
		.fabric_ip = p->dst,
		.client_port = cport,
		.pod_port = pport,
	};
	__u16 gw_port = bridge_flow_port(&fk, &vpc_ip, &p->dst, tcp_flags(skb, proto, L4_SPORT_OFF6) | from_node(skb));
	if (!gw_port)
		return TC_ACT_SHOT;
	nat_addr6(skb, proto, IP6_DADDR_OFF, &p->dst, &vpc_ip);
	nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &gw);
	nat_port6(skb, proto, L4_SPORT_OFF6, cport, gw_port);
	return TC_ACT_OK; // delivered to the pod (src is now the gateway)
}

// bridge_reverse6 is the v6 reply un-NAT, done in from_pod when a v6 VPC pod
// replies to fe80::1: recover the masquerade port, restore vpc->fabric on the
// source and gateway->client on the destination, and deliver on the default
// network. The parallel of bridge_reverse.
static __always_inline int bridge_reverse6(struct __sk_buff *skb, struct pkt *p, __u32 net)
{
	__u8 proto = p->proto;
	struct addr128 gw = LINK_LOCAL_GW6;

	if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		__u16 gw_id;
		if (icmp6_echo(skb, &type, &gw_id) < 0)
			return TC_ACT_OK;
		if (icmp6_err(type))
			return bridge_reverse6_icmp_err(skb, p, net);
		if (type != ICMP6_ECHO_REPLY)
			return TC_ACT_OK;
		struct ct_rev_key rk = {
			.proto = proto,
			.gw_port = gw_id,
			.net = net,
			.vpc_ip = p->src,
		};
		struct ct_rev_val *rv = flow_owner(&bridge_rev, &rk, 0, 1);
		if (!rv)
			return TC_ACT_OK;
		nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &rv->fabric_ip);
		nat_addr6(skb, proto, IP6_DADDR_OFF, &gw, &rv->client_ip);
		nat_icmp6_id(skb, gw_id, rv->client_port);
		return deliver_net0(skb, rv->client_ip);
	}
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return TC_ACT_OK;
	__u16 pport, gw_port;
	if (l4_ports6(skb, &pport, &gw_port) < 0)
		return TC_ACT_OK;
	struct ct_rev_key rk = {
		.proto = proto,
		.gw_port = gw_port,
		.net = net,
		.vpc_ip = p->src,
		.pod_port = pport,
	};
	struct ct_rev_val *rv = flow_owner(&bridge_rev, &rk, tcp_flags(skb, proto, L4_SPORT_OFF6), 1);
	if (!rv)
		return TC_ACT_OK;
	nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &rv->fabric_ip);
	nat_addr6(skb, proto, IP6_DADDR_OFF, &gw, &rv->client_ip);
	nat_port6(skb, proto, L4_DPORT_OFF6, gw_port, rv->client_port);
	return deliver_net0(skb, rv->client_ip);
}

// float_pin records a UDP datagram a grouped pod sends from its floating IP, so
// that float_pinned admits the answer. l4off is the L4 header offset; the caller
// keeps out a fragment without that header. A peer an ingress rule admits gets no
// pin: it needs none, and a pin would outlive the rule and let the clients of an
// open service fill the map. The rules are walked here because a call to
// sg_admit does not fit the stack.
static __always_inline void float_pin(struct __sk_buff *skb, __u32 net, struct addr128 *pod, struct addr128 *peer, __u32 l4off)
{
	struct local_key mk = { .net = net, .ip = *pod };
	struct sg_ids *m = bpf_map_lookup_elem(&sg_members, &mk);
	if (!m || !m->id[0])
		return; // no group: nothing gates the answer
	__u32 zero = 0;
	struct float_ct_key *k = bpf_map_lookup_elem(&float_ct_scratch, &zero);
	if (!k)
		return;
	k->pod = *pod;
	k->peer = *peer;
	k->net = net;
	if (bpf_skb_load_bytes(skb, l4off, &k->pport, 2) < 0 ||
	    bpf_skb_load_bytes(skb, l4off + 2, &k->rport, 2) < 0)
		return;
	struct sg_cidr_key *ck = bpf_map_lookup_elem(&float_sg_scratch, &zero);
	if (!ck)
		return;
	ck->prefixlen = SG_CIDR_FIXED + 128;
	ck->net = net;
	ck->proto = IPPROTO_UDP;
	ck->addr = *peer;
	for (int i = 0; i < SG_MAX_PER_PORT; i++) {
		ck->group = m->id[i];
		if (!ck->group)
			break;
		ck->port = k->pport;
		if (bpf_map_lookup_elem(&sg_cidr, ck))
			return;
		ck->port = 0;
		if (bpf_map_lookup_elem(&sg_cidr, ck))
			return;
	}
	__u64 now = bpf_ktime_get_ns();
	asm volatile("" ::: "memory");
	bpf_map_update_elem(&float_ct, k, &now, BPF_ANY);
}

// float_pinned tells whether a UDP datagram to a floating IP answers one the
// pod sent to that peer and port within FLOAT_UDP_TIMEOUT_NS.
static __always_inline int float_pinned(struct __sk_buff *skb, __u32 net, struct addr128 *pod, struct addr128 *peer, __u32 l4off)
{
	__u32 zero = 0;
	struct float_ct_key *k = bpf_map_lookup_elem(&float_ct_scratch, &zero);
	if (!k)
		return 0;
	k->pod = *pod;
	k->peer = *peer;
	k->net = net;
	if (bpf_skb_load_bytes(skb, l4off, &k->rport, 2) < 0 ||
	    bpf_skb_load_bytes(skb, l4off + 2, &k->pport, 2) < 0)
		return 0;
	asm volatile("" ::: "memory");
	__u64 *sent = bpf_map_lookup_elem(&float_ct, k);
	return sent && bpf_ktime_get_ns() - *sent < FLOAT_UDP_TIMEOUT_NS;
}

// floating_forward is the inbound half of a floating IP, done in to_pod when a
// packet's destination is a floating address: a stateless DNAT public->VPC that
// keeps the external client as the source (no masquerade). Sanctioned
// north-south, like bridge_forward — the isolation check below does not run.
// TCP, UDP, ICMP echo (request or reply — a reply is the return half of the
// pod's own outbound ping), and ICMP errors (frag-needed = the pod's inbound
// PMTU signal). Floating is stateless and source-preserving, so an error needs
// only the public->VPC swap in the outer destination and the embedded source
// (the pod's dropped packet left with the public address as its source).
static __always_inline int floating_forward(struct __sk_buff *skb, struct iphdr *ip, __u32 net, struct addr128 vpc_ip)
{
	if (ip->ihl != 5)
		return TC_ACT_SHOT;
	__u8 proto = ip->protocol;
	__u32 vpc = v4_of_128(&vpc_ip);
	if (proto == IPPROTO_ICMP) {
		__u8 type;
		__u16 id;
		if (icmp_echo(skb, &type, &id) < 0)
			return TC_ACT_SHOT;
		if (icmp_v4_err(type)) {
			struct emb e;
			__u32 odst = ip->daddr; // copied: stores below invalidate ip
			if (emb_load(skb, &e) < 0)
				return TC_ACT_SHOT;
			if (e.saddr != odst)
				return TC_ACT_SHOT; // embedded source must be the public IP
			nat_addr(skb, proto, IP_DADDR_OFF, odst, vpc);
			emb_rewrite(skb, &e, vpc, e.daddr, 0, 0, 0);
			return TC_ACT_OK;
		}
		if (type != ICMP_ECHO_REQUEST && type != ICMP_ECHO_REPLY)
			return TC_ACT_SHOT;
	} else if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
		return TC_ACT_SHOT;
	}
	// North-south security groups (v2): a floating IP is a deliberate external
	// surface, so it is gated unconditionally (external clients are never
	// kubelet/node-originated — the fabric IP carries those). Default-deny for a
	// grouped pod, reopened by a from.cidr rule. TCP is SYN-gated (sg_l4) for
	// the replies to the pod's own connections, and a UDP one needs a pin
	// (float_pinned); see docs/security-groups.md.
	if (ip->frag_off & bpf_htons(0x3fff)) {
		// sg_l4 cannot classify a fragment (MF set or a non-zero offset), so a
		// grouped pod gets none.
		struct local_key dk = { .net = net, .ip = vpc_ip };
		struct sg_ids *dm = bpf_map_lookup_elem(&sg_members, &dk);
		if (dm && dm->id[0]) {
			count_sg_drop(net);
			return TC_ACT_SHOT;
		}
	}
	__u16 dp;
	if (sg_l4(skb, proto, ETH_HLEN + 20, &dp)) {
		struct addr128 client128;
		v4_to_128(&client128, ip->saddr);
		if (!ns_sg_admit(net, vpc_ip, client128, proto, dp) &&
		    !(proto == IPPROTO_UDP && float_pinned(skb, net, &vpc_ip, &client128, ETH_HLEN + 20))) {
			count_sg_drop(net);
			return TC_ACT_SHOT;
		}
	}
	nat_addr(skb, proto, IP_DADDR_OFF, ip->daddr, vpc);
	// The EIP door, inbound (docs/north-south.md).
	count_ns(net, skb->len, NS_EIP, 1);
	return TC_ACT_OK; // delivered to the pod, the real client still its source
}

// floating_egress_snat is the outbound half, done in from_pod for a floating
// pod's *internet*-bound traffic: SNAT source VPC->public and redirect it out
// the uplink (kernel neighbour resolution for the destination — which also
// sidesteps rp_filter and the FORWARD chain). It serves both a reply to an
// inbound connection and a connection the pod originates: a true public IP, the
// same address in both directions, stateless.
//
// Cluster-internal destinations are left to the normal path (FLOAT_MISS): they
// fall through to the VPC gateway, which proxies cluster DNS and denies the rest
// exactly as it does for a non-floating pod — so a floating pod keeps the same
// internal reachability, and simply *also* egresses the internet from its public
// IP. FLOAT_MISS likewise when the pod has no floating IP. ICMP needs no id
// rewrite (the identifier is the pod's own).
static __always_inline int floating_egress_snat(struct __sk_buff *skb, struct iphdr *ip, __u32 net)
{
	if (ip->ihl != 5)
		return FLOAT_MISS;
	// Payload stands where the ports would be.
	int later_frag = ip->frag_off & bpf_htons(0x1fff);
	__u8 proto = ip->protocol;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP && proto != IPPROTO_ICMP)
		return FLOAT_MISS;
	struct addr128 src128, dst128;
	v4_to_128(&src128, ip->saddr);
	v4_to_128(&dst128, ip->daddr);
	struct addr128 *public_ip = floating_egress_of(net, src128);
	if (!public_ip)
		return FLOAT_MISS;
	if (is_internal(dst128))
		return FLOAT_MISS; // internal: let the gateway proxy DNS / deny the rest
	// SecurityGroup egress applies to a floating pod's off-VPC traffic too
	// (docs/security-groups.md § floating egress): a grouped floating pod is
	// gated by its to:{cidr} rules, exactly like a gateway'd pod — closing the
	// gap where floating egress returned before the isolation block's gate.
	// Ungrouped pods, replies (SYN-gated) and ICMP pass inside ns_egress_ok.
	if (!ns_egress_ok(skb, net, 0, proto, src128, dst128))
		return TC_ACT_SHOT;
	if (proto == IPPROTO_UDP && !later_frag)
		float_pin(skb, net, &src128, &dst128, ETH_HLEN + 20);
	// Floating egress leaves by the link that carries the public address — only
	// there is that source valid for the wire.
	__u32 uplink;
	__be32 xnh = 0, xbase = 0, xmask = 0;
	struct ext_egress *xl = ext_link_of(public_ip);
	if (xl) {
		uplink = xl->ifindex;
		xnh = xl->nh;
		xbase = xl->base;
		xmask = xl->mask; // copied: a packet store invalidates the map value
	} else {
		uplink = cfg(CFG_UPLINK_IFINDEX); // no link claims it: a routed pool
	}
	if (!uplink)
		return FLOAT_MISS;
	__u32 pub = v4_of_128(public_ip), osrc = ip->saddr; // copied: stores invalidate ip
	if (proto == IPPROTO_ICMP) {
		// A pod-emitted ICMP error (port unreachable to a probe, frag-needed)
		// embeds the client's inbound packet, whose destination was the
		// public address before the floating DNAT: swap it back so the
		// client's stack can match the error to its socket. Stateless, like
		// the rest of the floating path.
		__u8 type;
		__u16 id;
		if (icmp_echo(skb, &type, &id) == 0 && icmp_v4_err(type)) {
			struct emb e;
			if (emb_load(skb, &e) == 0 && e.daddr == osrc)
				emb_rewrite(skb, &e, e.saddr, pub, 0, 0, 0);
		}
	}
	nat_addr(skb, proto, IP_SADDR_OFF, osrc, pub);
	// The EIP door, outbound: the packet is now leaving the VPC as the tenant's
	// own public address (docs/north-south.md).
	count_ns(net, skb->len, NS_EIP, 0);
	// Pick the neighbour for the redirect. ON the floating subnet the
	// destination is its own neighbour (the FIB's on-link route resolves it);
	// OFF it the agent-supplied virtual router is — the FIB would route via
	// the *default* link's gateway, the wrong neighbour for this uplink, and
	// the virtual router won't hairpin intra-subnet traffic back in.
	return ext_redirect(skb, uplink, xnh, xbase, xmask);
}

// encap_lb: encapsulate an LB/NodePort flow to a remote backend's node at
// net 0, stamping the DSR option (the frontend identity the reply assumes).
// Mirrors encap/encap_sg; vip/vport point into the caller's scratch.
static __always_inline int encap_lb(struct __sk_buff *skb, __u32 node_ip,
				    const struct addr128 *vip, __u16 vport, __u16 flags)
{
	__u32 geneve = cfg(CFG_GENEVE_IFINDEX);
	if (!geneve)
		return TC_ACT_SHOT;
	__u8 dmac[6] = OVERLAY_DMAC;
	if (bpf_skb_store_bytes(skb, 0, dmac, sizeof(dmac), 0) < 0)
		return TC_ACT_SHOT;
	struct bpf_tunnel_key tkey = {};
	tkey.tunnel_id = cfg(CFG_VNI);
	tkey.remote_ipv4 = node_ip;
	if (bpf_skb_set_tunnel_key(skb, &tkey, sizeof(tkey), BPF_F_ZERO_CSUM_TX) < 0)
		return TC_ACT_SHOT;
	struct lb_geneve_opt opt = {
		.opt_class = bpf_htons(SG_OPT_CLASS),
		.type = LB_OPT_TYPE,
		.length = 5,
		.vip = *vip,
		.vport = vport,
		.flags = flags,
	};
	if (bpf_skb_set_tunnel_opt(skb, (void *)&opt, sizeof(opt)) < 0)
		return TC_ACT_SHOT;
	return bpf_redirect(geneve, 0);
}


#define MASQ_MISS -1

// masq_snat is the cluster-egress bpf masquerade (#10): a packet whose source is
// a (default-network) pod address and whose destination is off-cluster gets its
// source rewritten to the node IP and its port/id to an allocated masquerade
// port. Ports come from MASQ_PORT_BASE..+SPAN: disjoint from the host ephemeral
// range so reverse lookups can't capture the node's own connections, and below
// the NodePort range so an allocation never collides with one. TCP/UDP/ICMP-echo
// — the same practical envelope as the kernel MASQUERADE rule it replaces. With
// no port to give, the packet is dropped: a pod address must not leave the node.
static __always_inline int masq_snat(struct __sk_buff *skb, struct pkt *p)
{
	__u32 node_ip = cfg(CFG_MASQ_IP);
	__u32 osrc = v4_of_128(&p->src);
	__u8 proto = p->proto;
	__u16 sport, dport = 0;
	if (proto == IPPROTO_ICMP) {
		__u8 type;
		if (icmp_echo(skb, &type, &sport) < 0)
			return TC_ACT_SHOT;
	} else if (l4_ports(skb, &sport, &dport) < 0) {
		return TC_ACT_SHOT;
	}
	struct ct_fwd_key fk = {
		.proto = proto,
		.client_ip = p->src, .fabric_ip = p->dst,
		.client_port = sport, .pod_port = dport,
	};
	__u16 gw_port = masq_flow_port(&fk, &p->dst, &p->src, tcp_flags(skb, proto, L4_SPORT_OFF));
	if (!gw_port)
		return TC_ACT_SHOT;
	nat_addr(skb, proto, IP_SADDR_OFF, osrc, node_ip);
	if (proto == IPPROTO_ICMP)
		nat_icmp_id(skb, sport, gw_port);
	else
		nat_port(skb, proto, L4_SPORT_OFF, sport, gw_port);
	return TC_ACT_OK;
}

// masq_reverse un-SNATs a reply to a bpf-masqueraded connection, run in
// from_uplink at the uplink ingress — BEFORE netfilter, so the kernel's
// conntrack (which watched the original pod-sourced flow leave through
// FORWARD) sees a reply that matches ESTABLISHED; no INVALID drop can fire.
// Only packets to the node IP whose port/id sits in the masquerade range and
// has an owner are touched, so the node's own traffic (host ephemeral ports
// and NodePorts are outside the range) passes untouched. Inbound ICMP errors
// about masqueraded flows (frag-needed: the pod's PMTU signal) are translated
// with the same embedded-header rewrite as the bridge.
static __always_inline int masq_reverse(struct __sk_buff *skb, struct pkt *p)
{
	__u32 node_ip = cfg(CFG_MASQ_IP);
	if (!node_ip || v4_of_128(&p->dst) != node_ip)
		return MASQ_MISS;

	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > end || ip->ihl != 5)
		return MASQ_MISS;
	__u8 proto = ip->protocol;
	__u32 odst = ip->daddr;

	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		__u16 sport, dport;
		if (l4_ports(skb, &sport, &dport) < 0)
			return MASQ_MISS;
		__u16 h = bpf_ntohs(dport);
		if (h < MASQ_PORT_BASE || h >= MASQ_PORT_BASE + MASQ_PORT_SPAN)
			return MASQ_MISS;
		struct ct_rev_key rk = {
			.proto = proto, .gw_port = dport, .net = 0,
			.vpc_ip = p->src, .pod_port = sport,
		};
		struct ct_rev_val *rv = flow_owner(&snat_rev, &rk, tcp_flags(skb, proto, L4_SPORT_OFF), 1);
		if (!rv)
			return MASQ_MISS;
		nat_addr(skb, proto, IP_DADDR_OFF, odst, v4_of_128(&rv->fabric_ip));
		nat_port(skb, proto, L4_DPORT_OFF, dport, rv->client_port);
		return TC_ACT_OK; // the kernel routes to the pod (host /32 route)
	}
	if (proto != IPPROTO_ICMP)
		return MASQ_MISS;
	__u8 type;
	__u16 id;
	if (icmp_echo(skb, &type, &id) < 0)
		return MASQ_MISS;
	if (type == ICMP_ECHO_REPLY) {
		__u16 h = bpf_ntohs(id);
		if (h < MASQ_PORT_BASE || h >= MASQ_PORT_BASE + MASQ_PORT_SPAN)
			return MASQ_MISS;
		struct ct_rev_key rk = {
			.proto = proto, .gw_port = id, .net = 0,
			.vpc_ip = p->src,
		};
		struct ct_rev_val *rv = flow_owner(&snat_rev, &rk, 0, 1);
		if (!rv)
			return MASQ_MISS;
		nat_addr(skb, proto, IP_DADDR_OFF, odst, v4_of_128(&rv->fabric_ip));
		nat_icmp_id(skb, id, rv->client_port);
		return TC_ACT_OK;
	}
	if (!icmp_v4_err(type))
		return MASQ_MISS;
	struct emb e;
	if (emb_load(skb, &e) < 0)
		return MASQ_MISS;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		return MASQ_MISS;
	if (e.saddr != odst)
		return MASQ_MISS; // embedded source must be the node (the SNAT'd packet)
	__u16 h = bpf_ntohs(e.sport);
	if (h < MASQ_PORT_BASE || h >= MASQ_PORT_BASE + MASQ_PORT_SPAN)
		return MASQ_MISS;
	struct addr128 remote128;
	v4_to_128(&remote128, e.daddr);
	struct ct_rev_key rk = {
		.proto = e.proto, .gw_port = e.sport, .net = 0,
		.vpc_ip = remote128, .pod_port = e.dport,
	};
	struct ct_rev_val *rv = flow_owner(&snat_rev, &rk, 0, 0);
	if (!rv)
		return MASQ_MISS;
	__u32 pod = v4_of_128(&rv->fabric_ip);
	nat_addr(skb, IPPROTO_ICMP, IP_DADDR_OFF, odst, pod);
	emb_rewrite(skb, &e, pod, e.daddr, EMB_SPORT_OFF, e.sport, rv->client_port);
	return TC_ACT_OK; // conntrack sees it RELATED to the pod's flow
}

// floating_forward6 is the v6 inbound half of a floating IP: a stateless DNAT
// public->VPC that keeps the external client as the source, mirroring
// floating_forward. TCP, UDP, ICMPv6 echo, and ICMPv6 errors (packet-too-big
// = the pod's inbound PMTU signal) with the embedded source swapped.
static __always_inline int floating_forward6(struct __sk_buff *skb, struct pkt *p, __u32 net, struct addr128 vpc_ip)
{
	__u8 proto = p->proto;
	if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		__u16 id;
		if (icmp6_echo(skb, &type, &id) < 0)
			return TC_ACT_SHOT;
		if (icmp6_err(type)) {
			struct emb6 e;
			if (emb6_load(skb, &e) < 0)
				return TC_ACT_SHOT;
			if (!addr128_eq(&e.saddr, &p->dst))
				return TC_ACT_SHOT; // embedded source must be the public IP
			nat_addr6(skb, proto, IP6_DADDR_OFF, &p->dst, &vpc_ip);
			emb6_rewrite(skb, &e, &vpc_ip, &e.daddr, 0, 0, 0);
			return TC_ACT_OK;
		}
		if (type != ICMP6_ECHO_REQUEST && type != ICMP6_ECHO_REPLY)
			return TC_ACT_SHOT;
	} else if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
		return TC_ACT_SHOT;
	}
	// North-south security groups (v2), the v6 twin of floating_forward: gated
	// unconditionally, SYN-gated for TCP. A fragment was already dropped above:
	// its next header is neither TCP nor UDP.
	__u16 dp;
	if (sg_l4(skb, proto, ETH_HLEN + 40, &dp) && !ns_sg_admit(net, vpc_ip, p->src, proto, dp) &&
	    !(proto == IPPROTO_UDP && float_pinned(skb, net, &vpc_ip, &p->src, ETH_HLEN + 40))) {
		count_sg_drop(net);
		return TC_ACT_SHOT;
	}
	nat_addr6(skb, proto, IP6_DADDR_OFF, &p->dst, &vpc_ip);
	// The EIP door, inbound — v6 twin (docs/north-south.md).
	count_ns(net, skb->len, NS_EIP, 1);
	return TC_ACT_OK;
}

// floating_egress_snat6 is the v6 outbound half: SNAT VPC->public and redirect
// out the uplink, mirroring floating_egress_snat. Pod-emitted ICMPv6 errors
// about inbound floating flows get the embedded destination swapped back so
// the external client's stack can match them (traceroute6, port unreachable).
static __always_inline int floating_egress_snat6(struct __sk_buff *skb, struct pkt *p, __u32 net)
{
	__u8 proto = p->proto;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP && proto != IPPROTO_ICMPV6)
		return FLOAT_MISS;
	struct addr128 *public_ip = floating_egress_of(net, p->src);
	if (!public_ip)
		return FLOAT_MISS;
	if (is_internal(p->dst))
		return FLOAT_MISS;
	// SG egress gates a floating pod's off-VPC traffic (the v4 twin's rationale).
	if (!ns_egress_ok(skb, net, 1, proto, p->src, p->dst))
		return TC_ACT_SHOT;
	if (proto == IPPROTO_UDP) // a fragment has another next header
		float_pin(skb, net, &p->src, &p->dst, ETH_HLEN + 40);
	// The link that can source this address. ext_links is v4-only today:
	// EnsureFloatingUplink returns early for a v6 address, so nothing writes a
	// v6 entry, which leaves the node-wide cell as the v6 answer until v6
	// floating-uplink selection exists. Dropping straight to the default uplink
	// here would move v6 egress off a secondary link that currently carries it.
	// No v6 next-hop cell either: the FIB resolves the neighbour on that link.
	struct ext_egress *xl = ext_link_of(public_ip);
	__u32 uplink = xl ? xl->ifindex : cfg(CFG_FLOAT_IFINDEX);
	if (!uplink)
		uplink = cfg(CFG_UPLINK_IFINDEX);
	if (!uplink)
		return FLOAT_MISS;
	struct addr128 pub = *public_ip; // copied: stores below invalidate map values too
	if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		__u16 id;
		if (icmp6_echo(skb, &type, &id) == 0 && icmp6_err(type)) {
			struct emb6 e;
			if (emb6_load(skb, &e) == 0 && addr128_eq(&e.daddr, &p->src))
				emb6_rewrite(skb, &e, &e.saddr, &pub, 0, 0, 0);
		}
	}
	nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &pub);
	// The EIP door, outbound — v6 twin (docs/north-south.md).
	count_ns(net, skb->len, NS_EIP, 0);
	return bpf_redirect_neigh(uplink, NULL, 0, 0);
}

static __always_inline struct addr128 *masq_node6(void)
{
	__u32 zero = 0;
	struct addr128 z = {};
	struct addr128 *n = bpf_map_lookup_elem(&node_ip6, &zero);
	if (!n || addr128_eq(n, &z))
		return NULL;
	return n;
}

// masq_wanted reports whether the packet is one the masquerade rewrites. from_pod
// asks at the uplink; what it turns down takes the rest of from_pod.
static __always_inline int masq_wanted(struct __sk_buff *skb, struct pkt *p)
{
	if (!is_masq_src(p->src) || is_internal(p->dst))
		return 0;
	__u8 type;
	__u16 a, b;
	if (p->is_v6) {
		if (v6_link_scoped(&p->dst)) // NDP and friends are the node's own business
			return 0;
		if (!masq_node6())
			return 0;
		if (p->proto == IPPROTO_ICMPV6)
			return icmp6_echo(skb, &type, &a) == 0 && type == ICMP6_ECHO_REQUEST;
		if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
			return 0;
		return l4_ports6(skb, &a, &b) == 0;
	}
	if (!cfg(CFG_MASQ_IP))
		return 0;
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > end || ip->ihl != 5)
		return 0;
	if (p->proto == IPPROTO_ICMP)
		return icmp_echo(skb, &type, &a) == 0 && type == ICMP_ECHO_REQUEST;
	if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
		return 0;
	return l4_ports(skb, &a, &b) == 0;
}

// masq_snat6 / masq_reverse6: the v6 cluster-egress masquerade, mirroring the
// v4 pair. Same tables (addr128-keyed, families coexist), same port range.
// This is what gives the gateway pod's forwarded tenant-v6 traffic (and any
// default-network pod's v6 egress) a routable return path — pod ULAs are not
// routable outside the cluster, exactly like the v4 pod CIDRs.
static __always_inline int masq_snat6(struct __sk_buff *skb, struct pkt *p)
{
	struct addr128 *node6 = masq_node6();
	if (!node6)
		return TC_ACT_SHOT;
	struct addr128 node = *node6;
	__u8 proto = p->proto;
	__u16 sport, dport = 0;
	if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		if (icmp6_echo(skb, &type, &sport) < 0)
			return TC_ACT_SHOT;
	} else if (l4_ports6(skb, &sport, &dport) < 0) {
		return TC_ACT_SHOT;
	}
	struct ct_fwd_key fk = {
		.proto = proto,
		.client_ip = p->src, .fabric_ip = p->dst,
		.client_port = sport, .pod_port = dport,
	};
	__u16 gw_port = masq_flow_port(&fk, &p->dst, &p->src, tcp_flags(skb, proto, L4_SPORT_OFF6));
	if (!gw_port)
		return TC_ACT_SHOT;
	nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &node);
	if (proto == IPPROTO_ICMPV6)
		nat_icmp6_id(skb, sport, gw_port);
	else
		nat_port6(skb, proto, L4_SPORT_OFF6, sport, gw_port);
	return TC_ACT_OK;
}

static __always_inline int masq_reverse6(struct __sk_buff *skb, struct pkt *p)
{
	struct addr128 *node6 = masq_node6();
	if (!node6 || !addr128_eq(&p->dst, node6))
		return MASQ_MISS;
	struct addr128 node = *node6;
	__u8 proto = p->proto;

	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		__u16 sport, dport;
		if (l4_ports6(skb, &sport, &dport) < 0)
			return MASQ_MISS;
		__u16 h = bpf_ntohs(dport);
		if (h < MASQ_PORT_BASE || h >= MASQ_PORT_BASE + MASQ_PORT_SPAN)
			return MASQ_MISS;
		struct ct_rev_key rk = {
			.proto = proto, .gw_port = dport, .net = 0,
			.vpc_ip = p->src, .pod_port = sport,
		};
		struct ct_rev_val *rv = flow_owner(&snat_rev, &rk, tcp_flags(skb, proto, L4_SPORT_OFF6), 1);
		if (!rv)
			return MASQ_MISS;
		nat_addr6(skb, proto, IP6_DADDR_OFF, &node, &rv->fabric_ip);
		nat_port6(skb, proto, L4_DPORT_OFF6, dport, rv->client_port);
		return TC_ACT_OK;
	}
	if (proto != IPPROTO_ICMPV6)
		return MASQ_MISS;
	__u8 type;
	__u16 id;
	if (icmp6_echo(skb, &type, &id) < 0)
		return MASQ_MISS;
	if (type == ICMP6_ECHO_REPLY) {
		__u16 h = bpf_ntohs(id);
		if (h < MASQ_PORT_BASE || h >= MASQ_PORT_BASE + MASQ_PORT_SPAN)
			return MASQ_MISS;
		struct ct_rev_key rk = {
			.proto = proto, .gw_port = id, .net = 0,
			.vpc_ip = p->src,
		};
		struct ct_rev_val *rv = flow_owner(&snat_rev, &rk, 0, 1);
		if (!rv)
			return MASQ_MISS;
		nat_addr6(skb, proto, IP6_DADDR_OFF, &node, &rv->fabric_ip);
		nat_icmp6_id(skb, id, rv->client_port);
		return TC_ACT_OK;
	}
	if (!icmp6_err(type))
		return MASQ_MISS;
	struct emb6 e;
	if (emb6_load(skb, &e) < 0)
		return MASQ_MISS;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		return MASQ_MISS;
	if (!addr128_eq(&e.saddr, &node))
		return MASQ_MISS;
	__u16 h = bpf_ntohs(e.sport);
	if (h < MASQ_PORT_BASE || h >= MASQ_PORT_BASE + MASQ_PORT_SPAN)
		return MASQ_MISS;
	struct ct_rev_key rk = {
		.proto = e.proto, .gw_port = e.sport, .net = 0,
		.vpc_ip = e.daddr, .pod_port = e.dport,
	};
	struct ct_rev_val *rv = flow_owner(&snat_rev, &rk, 0, 0);
	if (!rv)
		return MASQ_MISS;
	struct addr128 pod = rv->fabric_ip;
	nat_addr6(skb, IPPROTO_ICMPV6, IP6_DADDR_OFF, &node, &pod);
	emb6_rewrite(skb, &e, &pod, &e.daddr, EMB6_SPORT_OFF, e.sport, rv->client_port);
	return TC_ACT_OK;
}

// cozyplane_from_pod: source-side hook (pod egress). Enforces isolation, then
// delivers: same-node via redirect, cross-node via encap, off-VPC via gateway.
// ---- ServiceVIP load balancing (services-in-vpc.md increment 2) -----------
// A VPC pod's connection to a ServiceVIP is DNAT'd to a backend VPC IP at the
// client's from_pod (after admission — same net or peered) and rev-SNAT'd back
// to the VIP at the client's to_pod. Backend choice is pinned per flow
// (svc_fwd) so a backend-set change never moves an established connection;
// the reverse entry (svc_rev) lives on the client's node, where both
// directions of the flow are guaranteed to pass.

#define SVC_MISS -1
#define SVC_ENDPOINT -2 // the VIP is a VPCEndpoint: the caller tail-calls cozyplane_endpoint
// svc_rev_key.pad of a VPCEndpoint flow, whose client is a fabric IP.
#define SVC_REV_ENDPOINT 1

static __always_inline __u32 svc_hash(const struct pkt *p, __u16 sport, __u16 dport)
{
	__u32 a, b;
	__builtin_memcpy(&a, &p->src.b[12], 4);
	__builtin_memcpy(&b, &p->dst.b[12], 4);
	// The caller reduces this with `% n` for tiny n, and the raw 5-tuple has
	// almost no low-bit entropy across a client's successive flows: the
	// kernel steps ephemeral source ports by a fixed stride (commonly 2), so
	// any XOR-only mix keeps `% 2` CONSTANT per client (found live — every
	// flow stuck to one backend). Knuth's multiplicative hash + a fold
	// avalanches the stride into the low bits.
	__u32 h = a ^ (b << 1) ^ sport ^ ((__u32)dport << 16) ^ p->proto;
	h *= 2654435761u;
	return h ^ (h >> 16);
}

// svc_opens: a bare SYN. The flow tables below are LRU and nothing removes an
// entry when its connection closes, so a client that reuses a source port finds
// what the previous connection left: a backend the Service may no longer have, a
// reply identity since taken by another frontend, an arrival link that may be
// gone. A SYN therefore records the reply path again, and keeps the pinned backend
// only while it is in the row (pin_in_row). UDP has no such packet and keeps its
// entries. IPv4 options were refused on the way here.
static __always_inline int svc_opens(struct __sk_buff *skb, const struct pkt *p)
{
	__u32 l4 = p->is_v6 ? ETH_HLEN + 40 : ETH_HLEN + 20;
	return tcp_opens(tcp_flags(skb, p->proto, l4));
}

// pin_in_row: the pinned backend is one the row still offers. A SYN may come with
// the ports of an open connection, a retransmission is one, so it moves nothing whose
// backend can still serve. Under ClientIP affinity a new connection follows the
// client's current backend instead. All slots are compared without a branch, which
// keeps this to one path for the verifier; the unused ones are zero, never a pin.
static __always_inline int pin_in_row(const struct svc_val *sv, const struct svc_fwd_val *pin)
{
	const __u32 *want = (const __u32 *)&pin->backend;
	__u32 w0 = want[0], w1 = want[1], w2 = want[2], w3 = want[3], port = pin->tport;
	__u64 miss = 1;

	if (sv->flags & SVC_F_AFFINITY)
		return 0;
	for (int i = 0; i < SVC_MAX_BACKENDS; i++) {
		// 4-byte aligned: the rows start at 8 and each is 20 bytes.
		const __u32 *ip = (const __u32 *)&sv->be[i].ip;
		__u64 d = (ip[0] ^ w0) | (ip[1] ^ w1) | (ip[2] ^ w2) | (ip[3] ^ w3) | (sv->be[i].port ^ port);
		d = (d + 0xffffffffULL) >> 32; // 0 for an equal slot, 1 otherwise
		asm volatile("" : "+r"(d));
		miss &= d;
	}
	return !miss;
}

// svc_forward: DNAT an admitted vip:vport packet to backend:tport. On a hit
// p->dst is updated so the caller's delivery continues toward the backend;
// a hairpin (backend == client) additionally SNATs the source to the
// loopback. Returns SVC_MISS when the destination is not a VIP.
static __always_inline int svc_forward(struct __sk_buff *skb, struct pkt *p, __u32 srcnet, __u32 dstnet)
{
	if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
		return SVC_MISS;
	if (!p->is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return SVC_MISS;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return SVC_MISS;

	struct svc_key sk = { .net = dstnet, .vip = p->dst, .proto = p->proto, .port = dport };
	struct svc_val *sv = bpf_map_lookup_elem(&svc_vips, &sk);
	if (!sv)
		return SVC_MISS;
	if (sv->flags & SVC_F_ENDPOINT)
		return SVC_ENDPOINT;
	if (!sv->n)
		return SVC_MISS;

	struct addr128 backend;
	__u16 tport, hairpin;
	struct svc_fwd_key fk = { .net = srcnet, .proto = p->proto, .cport = sport,
				  .client = p->src, .vip = p->dst, .vport = dport };
	struct svc_fwd_val *pin = bpf_map_lookup_elem(&svc_fwd, &fk);
	int record = !pin || svc_opens(skb, p);
	if (pin && record && !pin_in_row(sv, pin))
		pin = NULL;
	if (pin) {
		backend = pin->backend;
		tport = pin->tport;
		hairpin = pin->hairpin;
	} else {
		__u32 n = sv->n;
		if (!n)
			return SVC_MISS;
		if (n > SVC_MAX_BACKENDS)
			n = SVC_MAX_BACKENDS;
		// ClientIP affinity: drop the source port from the selection hash so
		// every flow from one client picks the same backend (the flow-pin
		// still keys on the real port, so each connection is tracked).
		__u16 hport = (sv->flags & SVC_F_AFFINITY) ? 0 : sport;
		// Multiply-shift reduction (idx = hash * n >> 32), NOT `% n`. Modulo
		// depends on the hash's LOW bits, and the kernel hands out ephemeral
		// source ports of one parity in a burst (Talos: all-even) — starving
		// the low bits so every flow from a client collapsed onto one backend
		// (found live on the dev cluster). The high 32 bits of the 64-bit product carry
		// the full avalanche, so this is uniform for any n and any port stride.
		__u32 idx = (__u32)(((__u64)svc_hash(p, hport, dport) * n) >> 32);
		// Bound the index with an AND the compiler cannot elide (a plain
		// `if (idx >= MAX)` is provably dead to clang — idx < n <= MAX — so
		// it gets optimized out and the verifier never sees a bound on the
		// map-value pointer math). The asm emits a real BPF instruction.
		asm volatile("%0 &= %1" : "+r"(idx) : "i"(SVC_MAX_BACKENDS - 1));
		backend = sv->be[idx].ip;
		tport = sv->be[idx].port;
		hairpin = addr128_eq(&backend, &p->src) ? 1 : 0;
		struct svc_fwd_val fv = { .backend = backend, .tport = tport, .hairpin = hairpin };
		bpf_map_update_elem(&svc_fwd, &fk, &fv, BPF_ANY);
	}
	if (record) {
		struct svc_rev_key rk = { .net = srcnet, .proto = p->proto, .cport = sport,
					  .backend = backend, .client = p->src, .tport = tport };
		struct svc_rev_val rv = { .vip = p->dst, .vport = dport };
		bpf_map_update_elem(&svc_rev, &rk, &rv, BPF_ANY);
	}

	if (p->is_v6) {
		struct addr128 odst = p->dst, nb = backend;
		nat_addr6(skb, p->proto, IP6_DADDR_OFF, &odst, &nb);
		if (dport != tport)
			nat_port6(skb, p->proto, L4_DPORT_OFF6, dport, tport);
		if (hairpin) {
			struct addr128 osrc = p->src, lp = SVC_LOOPBACK6;
			nat_addr6(skb, p->proto, IP6_SADDR_OFF, &osrc, &lp);
		}
	} else {
		nat_addr(skb, p->proto, IP_DADDR_OFF, v4_of_128(&p->dst), v4_of_128(&backend));
		if (dport != tport)
			nat_port(skb, p->proto, L4_DPORT_OFF, dport, tport);
		if (hairpin)
			nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), bpf_htonl(SVC_LOOPBACK));
	}
	p->dst = backend; // delivery continues toward the backend
	return 0;
}

// svc_return: the reply half, at the client's to_pod — backend:tport back to
// vip:vport. A hit is sanctioned (the forward direction was admitted).
static __always_inline int svc_return(struct __sk_buff *skb, struct pkt *p, __u32 dstnet)
{
	// net 0 included: a default-network ClusterIP (kpr-fed, KPR increment 3)
	// reply must un-DNAT backend->vip too. A non-service reply simply misses the
	// svc_rev lookup below and returns SVC_MISS, so this is safe for all net-0
	// traffic — just one extra hash lookup on the reply path.
	if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
		return SVC_MISS;
	if (!p->is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return SVC_MISS;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return SVC_MISS;

	struct svc_rev_key rk = { .net = dstnet, .proto = p->proto, .cport = dport,
				  .backend = p->src, .client = p->dst, .tport = sport };
	struct svc_rev_val *rv = bpf_map_lookup_elem(&svc_rev, &rk);
	if (!rv)
		return SVC_MISS;

	if (p->is_v6) {
		struct addr128 osrc = p->src, vip = rv->vip;
		nat_addr6(skb, p->proto, IP6_SADDR_OFF, &osrc, &vip);
		if (sport != rv->vport)
			nat_port6(skb, p->proto, L4_SPORT_OFF6, sport, rv->vport);
	} else {
		__u32 vip4 = v4_of_128(&rv->vip);
		nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), vip4);
		if (sport != rv->vport)
			nat_port(skb, p->proto, L4_SPORT_OFF, sport, rv->vport);
	}
	return TC_ACT_OK;
}

// ep_return: the reply half of a VPCEndpoint flow, at the client's to_pod —
// backend:tport -> fabric:cport back to vip:vport -> VPC IP. Returns SVC_MISS
// for anything else addressed to the fabric IP.
static __always_inline int ep_return(struct __sk_buff *skb, struct pkt *p, struct bridge_ep *be)
{
	if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
		return SVC_MISS;
	if (!p->is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return SVC_MISS;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return SVC_MISS;

	__u32 net = be->net;
	struct addr128 vpc_ip = be->vpc_ip;
	struct svc_rev_key rk = { .net = net, .proto = p->proto, .pad = SVC_REV_ENDPOINT, .cport = dport,
				  .backend = p->src, .client = p->dst, .tport = sport };
	struct svc_rev_val *rv = bpf_map_lookup_elem(&svc_rev, &rk);
	if (!rv)
		return SVC_MISS;
	struct addr128 vip = rv->vip;
	__u16 vport = rv->vport;

	count_ns(net, skb->len, NS_EP, 1);
	if (p->is_v6) {
		struct addr128 osrc = p->src, odst = p->dst;
		nat_addr6(skb, p->proto, IP6_SADDR_OFF, &osrc, &vip);
		nat_addr6(skb, p->proto, IP6_DADDR_OFF, &odst, &vpc_ip);
		if (sport != vport)
			nat_port6(skb, p->proto, L4_SPORT_OFF6, sport, vport);
	} else {
		nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), v4_of_128(&vip));
		nat_addr(skb, p->proto, IP_DADDR_OFF, v4_of_128(&p->dst), v4_of_128(&vpc_ip));
		if (sport != vport)
			nat_port(skb, p->proto, L4_SPORT_OFF, sport, vport);
	}
	return TC_ACT_OK;
}

// svc_hairpin_reverse: the reply of a self-dial, at the pod's own from_pod —
// the server half answers to the loopback; restore vip:vport -> client and
// deliver straight back into the same pod.
static __always_inline int svc_hairpin_reverse(struct __sk_buff *skb, struct pkt *p, __u32 srcnet)
{
	if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	if (!p->is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return TC_ACT_SHOT;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_SHOT;

	// Hairpin means client == backend == this pod (the packet's source).
	struct svc_rev_key rk = { .net = srcnet, .proto = p->proto, .cport = dport,
				  .backend = p->src, .client = p->src, .tport = sport };
	struct svc_rev_val *rv = bpf_map_lookup_elem(&svc_rev, &rk);
	if (!rv)
		return TC_ACT_SHOT; // loopback-addressed with no flow: nothing legitimate

	struct addr128 client = p->src;
	if (p->is_v6) {
		struct addr128 osrc = p->src, vip = rv->vip, odst = p->dst, ncl = client;
		nat_addr6(skb, p->proto, IP6_SADDR_OFF, &osrc, &vip);
		if (sport != rv->vport)
			nat_port6(skb, p->proto, L4_SPORT_OFF6, sport, rv->vport);
		nat_addr6(skb, p->proto, IP6_DADDR_OFF, &odst, &ncl);
	} else {
		nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), v4_of_128(&rv->vip));
		if (sport != rv->vport)
			nat_port(skb, p->proto, L4_SPORT_OFF, sport, rv->vport);
		nat_addr(skb, p->proto, IP_DADDR_OFF, v4_of_128(&p->dst), v4_of_128(&client));
	}
	struct endpoint *l = local_of(srcnet, client);
	if (!l)
		return TC_ACT_SHOT;
	return srcnet ? deliver_local(skb, l) : deliver_resolved(skb, l, &client);
}

// lb_return: the reply half of LoadBalancer/NodePort ingress
// (docs/lb-ingress.md), at the BACKEND's from_pod — the client is external,
// so the reply cannot ride a client-node to_pod the way ClusterIP/ServiceVIP
// replies do. A svc_rev hit whose entry from_uplink wrote (rv->lb) restores
// backend:tport -> lbIP:port with the client untouched (source preservation
// end to end) and exits by the public uplink, mirroring the floating exits:
// v4 picks the neighbour like floating_egress_snat (on the floating subnet
// the destination is its own neighbour, off it the agent-supplied virtual
// router); v6 resolves via the FIB like floating_egress_snat6. Works for
// net-0 and VPC-pod backends alike — the pinned reply identity is whatever
// address the pod answers from. Non-LB traffic misses (one LRU lookup) or
// hits with lb==0 (a same-node ClusterIP flow) and is left to the normal
// path.
#define LB_MISS -1

struct lb_exit {
	__u32 uplink;
	__be32 nh, base, mask;
};

// lb_exit_of: the link a reply as `vip` leaves by, and that link's router.
static __always_inline void lb_exit_of(const struct addr128 *vip, __u32 arrival, struct lb_exit *x)
{
	// The flow's own arrival link is the most exact answer: it is right even for
	// an address no link's subnet covers. A flow that arrived over the overlay
	// has none, and falls back to the frontend address's own link.
	x->uplink = arrival;
	x->nh = 0;
	x->base = 0;
	x->mask = 0;
	struct ext_egress *xl = ext_link_of(vip);
	if (xl) {
		if (!x->uplink)
			x->uplink = xl->ifindex;
		// The router belongs to that link; name it only if we leave by it.
		if (x->uplink == xl->ifindex) {
			x->nh = xl->nh;
			x->base = xl->base;
			x->mask = xl->mask;
		}
	}
	// The node-wide cell before the default uplink: ext_links has no v6
	// entries, and a v6 reply with no arrival link would otherwise move off a
	// secondary link that carries it.
	if (!x->uplink)
		x->uplink = cfg(CFG_FLOAT_IFINDEX);
	if (!x->uplink)
		x->uplink = cfg(CFG_UPLINK_IFINDEX);
}

static __always_inline int lb_return(struct __sk_buff *skb, struct pkt *p, __u32 srcnet)
{
	if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
		return LB_MISS;
	if (!p->is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return LB_MISS;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return LB_MISS;

	struct svc_rev_key rk = { .net = 0, .proto = p->proto, .cport = dport,
				  .backend = p->src, .client = p->dst, .tport = sport };
	struct svc_rev_val *rv = bpf_map_lookup_elem(&svc_rev, &rk);
	if (!rv || (rv->lb != 1 && rv->lb != 2))
		return LB_MISS;
	// A forwarded flow answers through the node that received the request: the
	// frontend identity restored here, the uplink exit taken there.
	if (rv->lb == 2) {
		struct addr128 *vp = bpf_map_lookup_elem(&lb_via, &rk);
		if (!vp)
			return TC_ACT_SHOT;
		__u32 via = bpf_ntohl(v4_of_128(vp));
		struct addr128 vvip = rv->vip;
		__u16 vvport = rv->vport;
		count_ns(srcnet, skb->len, NS_LB, 0);
		if (p->is_v6) {
			nat_addr6(skb, p->proto, IP6_SADDR_OFF, &p->src, &vvip);
			if (sport != vvport)
				nat_port6(skb, p->proto, L4_SPORT_OFF6, sport, vvport);
		} else {
			nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), v4_of_128(&vvip));
			if (sport != vvport)
				nat_port(skb, p->proto, L4_SPORT_OFF, sport, vvport);
		}
		return encap(skb, 0, via, 1);
	}
	// The LoadBalancer door, outbound: a VPC backend answering an external
	// client as the LB frontend. srcnet is 0 for a default-network backend, and
	// count_ns ignores net 0 — that traffic is the platform's, not a tenant's
	// (docs/north-south.md).
	count_ns(srcnet, skb->len, NS_LB, 0);

	struct addr128 vip = rv->vip;
	__u16 vport = rv->vport;
	struct lb_exit x;
	lb_exit_of(&vip, rv->ifindex, &x);
	if (!x.uplink)
		return TC_ACT_OK;

	if (p->is_v6) {
		nat_addr6(skb, p->proto, IP6_SADDR_OFF, &p->src, &vip);
		if (sport != vport)
			nat_port6(skb, p->proto, L4_SPORT_OFF6, sport, vport);
		return bpf_redirect_neigh(x.uplink, NULL, 0, 0);
	}

	nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), v4_of_128(&vip));
	if (sport != vport)
		nat_port(skb, p->proto, L4_SPORT_OFF, sport, vport);

	return ext_redirect(skb, x.uplink, x.nh, x.base, x.mask);
}

// Per-CPU scratch for lb_ingress: the svc/ct keys and values are ~200 bytes
// of struct building that must not live on the stack — from_uplink (352
// bytes) + an lb_ingress that builds them locally exceeded the verifier's
// 512-byte combined call-stack limit (found live: 640).
struct lb_scratch {
	struct svc_fwd_key fk;
	struct svc_rev_key rk;
	struct svc_fwd_val fv;
	struct svc_rev_val rv;
	struct svc_key sk;
	struct addr128 backend; // the row backend (a pod/fabric address)
	struct addr128 dst;     // the delivered identity (VPC IP when bridged)
	struct lb_src_key lk;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct lb_scratch);
	__uint(max_entries, 1);
} lb_scratch SEC(".maps");

// lb_prog holds the LB-ingress program for the tail call out of from_uplink.
// A tail-callee gets a FRESH 512-byte stack and its own 1M-insn verification
// budget — the structural end of the combined-stack fights (from_pod is 496
// bytes, from_uplink 352; any BPF-to-BPF callee of theirs re-fights the
// limit). The agent re-populates slot 0 on every load; an unpopulated slot
// makes the tail call fall through to TC_ACT_OK (LB delivery off, nothing
// else affected).
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 11); // 0: lb_ingress (from_uplink), 1: lb_dsr
	                        // (from_overlay), 2: hf_ingress (host firewall,
	                        // every host-stack fall-through), 3: hf_egress
	                        // (node -> remote pod, from_pod's remotes hit),
	                        // 4: vpc_egress (from_pod's route decision),
	                        // 5: from_pod (vpc_egress hands a packet back),
	                        // 6: nat_reverse (from_uplink, from_overlay),
	                        // 7: endpoint (from_pod's VPCEndpoint hit),
	                        // 8: from_router (from_pod's anti-spoof miss)
	                        // 9: to_router (a route to a Port),
	                        // 10: masquerade (from_pod at the uplink)
	__type(key, __u32);
	__type(value, __u32);
} lb_prog SEC(".maps");

// lb_ingress: the inbound half at from_uplink (docs/lb-ingress.md) — dst may
// be a Service LB IP or this node's own address on a NodePort. kpr filled
// svc_vips at net 0 with THIS node's ready backends only (etp: Local as a
// per-node table filter): admit by loadBalancerSourceRanges when the row is
// flagged, select a local backend (lockstep with svc_forward — avalanched
// multiply-shift), pin the flow (lb=1 -> the reply exits via lb_return at
// the backend's from_pod), DNAT with the client source preserved, deliver
// locally. A VPC-pod backend is a second, bridge-shaped hop: the row carries
// the pod's FABRIC address, `bridges` maps it to {net, VPC IP}, the DNAT
// goes straight to the VPC IP (no client masquerade — source preservation is
// the point and the reply exits this same node), and SecurityGroups gate
// unconditionally, as on every deliberate external surface (the floating
// rule). A mis-attracted node has no row: the probe misses and the packet
// falls to the kernel — Local's contract (do not serve).
//
// Reached by TAIL CALL from from_uplink's tail (lb_prog): inlined there it
// blew the 1M-insn verification budget, and as a BPF-to-BPF callee its frame
// had to fit in 512 minus from_uplink's 352 bytes — the SG gate alone broke
// that. A tail-callee is its own program: fresh stack, own budget. The
// per-CPU scratch (above) still carries the key building; the clang
// store-elision hazard it guards against is position-independent.
SEC("tc")
int cozyplane_lb_ingress(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_OK;
	if (p.proto != IPPROTO_TCP && p.proto != IPPROTO_UDP)
		return TC_ACT_OK;
	if (!p.is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			goto miss; // IP options: not an LB row, but maybe host-destined
	}
	__u16 sport, dport;
	if (p.is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		    : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_OK;

	__u32 zero = 0;
	struct lb_scratch *s = bpf_map_lookup_elem(&lb_scratch, &zero);
	if (!s)
		return TC_ACT_OK;
	// Every field written explicitly, pads included — NO memset. Found live:
	// clang folded a memset-then-overwrite sequence on this per-CPU value
	// into dropping the overwrites (fwd keys landed with proto/cport/client
	// zeroed), and the barriers before each map call keep the stores from
	// being elided or sunk past the reader.
	s->fk.net = 0;
	s->fk.proto = p.proto;
	s->fk.pad = 0;
	s->fk.cport = sport;
	s->fk.client = p.src;
	s->fk.vip = p.dst;
	s->fk.vport = dport;
	s->fk.pad2 = 0;

	s->sk.net = 0;
	s->sk.proto = p.proto;
	s->sk.pad = 0;
	s->sk.port = dport;
	s->sk.vip = p.dst;
	asm volatile("" ::: "memory");
	struct svc_val *sv = bpf_map_lookup_elem(&svc_vips, &s->sk);
	if (!sv || !sv->n)
		goto miss;
	__u16 via = (sv->flags & SVC_F_LB_VIA) ? LB_OPT_F_VIA : 0;

	if (sv->flags & SVC_F_SRC_RANGES) {
		s->lk.prefixlen = 256; // full vip + full client: longest possible match
		s->lk.vip = p.dst;
		s->lk.client = p.src;
		asm volatile("" ::: "memory");
		if (!bpf_map_lookup_elem(&lb_src, &s->lk))
			return TC_ACT_SHOT; // declared ranges, no match: firewall drop
	}

	__u16 tport;
	asm volatile("" ::: "memory");
	struct svc_fwd_val *pin = bpf_map_lookup_elem(&svc_fwd, &s->fk);
	int record = !pin || svc_opens(skb, &p);
	if (pin && record && !pin_in_row(sv, pin))
		pin = NULL;
	if (pin) {
		s->backend = pin->backend;
		tport = pin->tport;
	} else {
		__u32 n = sv->n;
		if (n > SVC_MAX_BACKENDS)
			n = SVC_MAX_BACKENDS;
		// Lockstep with svc_forward: ClientIP affinity drops the source
		// port; Knuth multiplicative hash + fold, multiply-shift reduce.
		__u16 hport = (sv->flags & SVC_F_AFFINITY) ? 0 : sport;
		__u32 h = svc_hash(&p, hport, dport);
		__u32 idx = (__u32)(((__u64)h * n) >> 32);
		asm volatile("%0 &= %1" : "+r"(idx) : "i"(SVC_MAX_BACKENDS - 1));
		s->backend = sv->be[idx].ip;
		tport = sv->be[idx].port;
	}

	// A VPC-pod backend: the row's address is the pod's fabric handle; the
	// tenant identity is one bridges hop away (bridges is node-local, so this
	// resolves only when the backend lives HERE — a remote VPC backend takes
	// the DSR path below and is bridged on its own node). The DNAT target and
	// the pinned reply identity are the VPC IP.
	struct bridge_ep *be = bridge_of(s->backend);
	struct endpoint *l;
	// `remote` is a SCALAR on purpose: spelling this as `!be && !l` lets
	// clang fuse the two null tests into a pointer OR (`r1 |= r0`), which
	// the verifier prohibits ("bitwise operator |= on pointer").
	int remote = 0;
	if (be) {
		s->dst = be->vpc_ip;
		// The bridge entry outlives the local one when a VM has migrated away
		// and the row still names its source pod: nothing here can take it.
		l = local_of(be->net, be->vpc_ip);
		if (!l)
			return TC_ACT_SHOT;
		// Tenet 7: ingress into a VPC is something the VPC's own boundary admits.
		// No gateway with ingress.loadBalancer, no door — whoever created the
		// Service (docs/north-south.md).
		if (!bpf_map_lookup_elem(&vpc_ingress, &be->net)) {
			count_ns_denied(be->net, NS_LB);
			return TC_ACT_SHOT;
		}
		if (!ns_sg_admit(be->net, be->vpc_ip, s->fk.client, p.proto, tport)) {
			count_sg_drop(be->net);
			return TC_ACT_SHOT;
		}
		// The LoadBalancer door, inbound, counted on the backend's node: here
		// for a local backend, in lb_dsr for one DSR'd onward.
		count_ns(be->net, skb->len, NS_LB, 1);
	} else {
		s->dst = s->backend;
		l = local_of(0, s->backend);
		remote = (l == NULL);
	}

	if (!pin) {
		// The flow pin lives at the ingress node either way — stickiness for
		// every later packet of the flow, local or DSR'd.
		s->fv.backend = s->backend; // the ROW backend: re-resolved per packet
		s->fv.tport = tport;
		s->fv.hairpin = 0; // client is external, never a backend
		asm volatile("" ::: "memory");
		bpf_map_update_elem(&svc_fwd, &s->fk, &s->fv, BPF_ANY);
	}

	// Remote backend (etp: Cluster rows carry the cluster-wide set): DNAT to
	// the backend, keep the client source, and encapsulate to its node —
	// remotes at net 0 maps pod addresses to nodes. The reply identity is
	// pinned THERE (lb_dsr, from the Geneve option). Under DSR the reply exits
	// that node's uplink; under SVC_F_LB_VIA it comes back here already
	// answering as the frontend, and the pin below keeps its arrival link.
	if (remote) {
		__u32 *node_ip = remote_of(0, s->backend);
		if (!node_ip) {
			// A pinned backend whose address is gone: the next packet selects again.
			if (pin)
				bpf_map_delete_elem(&svc_fwd, &s->fk);
			return TC_ACT_SHOT; // a row backend with no home is misprogrammed
		}
		if (via && record) {
			s->rk.net = 0;
			s->rk.proto = p.proto;
			s->rk.pad = 0;
			s->rk.cport = sport;
			s->rk.backend = p.dst;
			s->rk.client = p.src;
			s->rk.tport = dport;
			s->rk.pad2 = 0;
			s->rv.vip = p.dst;
			s->rv.vport = dport;
			s->rv.lb = 3;
			s->rv.ifindex = skb->ingress_ifindex;
			asm volatile("" ::: "memory");
			bpf_map_update_elem(&svc_rev, &s->rk, &s->rv, BPF_ANY);
		}
		s->rv.vip = p.dst; // scratch: carries {vip, vport} into encap_lb
		s->rv.vport = dport;
		if (p.is_v6) {
			nat_addr6(skb, p.proto, IP6_DADDR_OFF, &p.dst, &s->dst);
			if (dport != tport)
				nat_port6(skb, p.proto, L4_DPORT_OFF6, dport, tport);
		} else {
			nat_addr(skb, p.proto, IP_DADDR_OFF, v4_of_128(&p.dst), v4_of_128(&s->dst));
			if (dport != tport)
				nat_port(skb, p.proto, L4_DPORT_OFF, dport, tport);
		}
		return encap_lb(skb, *node_ip, &s->rv.vip, s->rv.vport, via);
	}

	if (record) {
		s->rk.net = 0;
		s->rk.proto = p.proto;
		s->rk.pad = 0;
		s->rk.cport = sport;
		s->rk.backend = s->dst; // the DELIVERED identity: what the reply carries
		s->rk.client = p.src;
		s->rk.tport = tport;
		s->rk.pad2 = 0;
		s->rv.vip = p.dst;
		s->rv.vport = dport;
		s->rv.lb = 1;
		s->rv.ifindex = skb->ingress_ifindex;
		asm volatile("" ::: "memory");
		bpf_map_update_elem(&svc_rev, &s->rk, &s->rv, BPF_ANY);
	}

	if (p.is_v6) {
		nat_addr6(skb, p.proto, IP6_DADDR_OFF, &p.dst, &s->dst);
		if (dport != tport)
			nat_port6(skb, p.proto, L4_DPORT_OFF6, dport, tport);
	} else {
		nat_addr(skb, p.proto, IP_DADDR_OFF, v4_of_128(&p.dst), v4_of_128(&s->dst));
		if (dport != tport)
			nat_port(skb, p.proto, L4_DPORT_OFF, dport, tport);
	}
	if (be)
		return deliver_local(skb, l);
	return l ? deliver_resolved(skb, l, &s->dst) : deliver_net0(skb, s->dst);

miss:
	// No LB row claimed it: this is host-destined (or transit) traffic on
	// its way to the kernel — the host firewall sees it first
	// (docs/host-firewall.md).
	if (HF_ARMED())
		bpf_tail_call(skb, &lb_prog, 2);
	return TC_ACT_OK;
}

// uplink_hairpin turns a frame this node addressed to itself back into the
// uplink's ingress, where from_uplink delivers it like one from the wire
// (docs/floating-ha.md §4.5). The wire would lose it: no switch returns a frame
// to its sender. Two kinds reach the uplink's egress, both with equal MACs:
//   - to an external address the platform serves, resolved by arp_answer;
//   - to the node's own address, from bpf_redirect_neigh: the FIB answers with
//     the loopback, whose MACs are zero. A floating pod answering a client on its
//     own node sends these.
// GATEWAY_MAC as the destination tells from_uplink the frame is the node's own,
// whatever the uplink's MAC is now. Runs last, after the host firewall. TC_ACT_OK
// when the frame is for somebody else, or this is not the uplink's egress.
static __always_inline int uplink_hairpin(struct __sk_buff *skb)
{
	if (skb->ifindex != cfg(CFG_UPLINK_IFINDEX))
		return TC_ACT_OK;
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end || __builtin_memcmp(eth->h_dest, eth->h_source, sizeof(eth->h_dest)))
		return TC_ACT_OK;
	// It came in by the uplink already: from_uplink found no live target and
	// the kernel is forwarding it back. Once more would loop until the TTL ends.
	if (skb->ingress_ifindex == skb->ifindex)
		return TC_ACT_SHOT;
	__u8 gw[6] = GATEWAY_MAC;
	if (bpf_skb_store_bytes(skb, 0, gw, sizeof(gw), 0) < 0)
		return TC_ACT_SHOT;
	return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}

// cozyplane_hf_ingress: the host firewall (docs/host-firewall.md), lb_prog
// slot 2 — tail-called (only under CFG_HF_ENABLED) from every fall-through
// that hands a packet to this node's host stack: from_uplink / lb_ingress
// miss (external and node→node), from_overlay's net-0 exit (cross-node
// pod→node via the node_remotes encap), and from_pod's final exit (same-node
// pod→node; at the uplink egress the same call carries node-ORIGINATED
// traffic, which only feeds the UDP reply-pin). A tail call means a fresh
// 512-byte stack and its own verifier budget — the policy from_pod's
// 496-byte frame could never host inline.
static __always_inline int hf_verdict(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_OK;
	if (p.proto != IPPROTO_TCP && p.proto != IPPROTO_UDP)
		return TC_ACT_OK; // ICMP/ARP/NDP are never gated (PMTU, ping, ND)
	__u16 sport, dport;
	if (p.is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		    : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_OK;

	if (!bpf_map_lookup_elem(&hf_self, &p.dst)) {
		// Not host-destined (broadcast/multicast/transit stay ungated).
		// NODE-ORIGINATED traffic passing the uplink-egress fall-through:
		// the egress half (docs/host-firewall.md). (A forged self-sourced
		// packet could seed pins from outside, but the same forgery already
		// rides the np_nodes exemption below — the node-address trust model
		// is the underlay's anti-spoofing; path-trust is the fix, see
		// docs/policy-layers.md.)
		if (!bpf_map_lookup_elem(&hf_self, &p.src))
			return TC_ACT_OK;

		// node -> node stays exempt, always: kubelet<->apiserver, etcd, and
		// the agent's own API access ride it. This is what makes egress
		// isolation impossible to self-lock-out with.
		if (bpf_map_lookup_elem(&np_nodes, &p.dst))
			return TC_ACT_OK;

		if (cfg(CFG_HF_EG_ENABLED)) {
			int gate = 1;
			if (p.proto == IPPROTO_TCP) {
				__u8 flags = 0;
				__u32 l4o = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
				bpf_skb_load_bytes(skb, l4o + 13, &flags, 1);
				gate = (flags & 0x02) && !(flags & 0x10);
			}
			if (gate && !hf_gate(&hf_eallow, p.proto, dport, &p.dst)) {
				hf_count_drop(NP_DIR_EG);
				return TC_ACT_SHOT;
			}
		}
		// Admitted (or egress not isolated): pin the UDP reply so it passes
		// the INGRESS gate on the way back.
		if (p.proto == IPPROTO_UDP) {
			struct np_ct_key ck = {
				.pod = p.src,
				.peer = p.dst,
				.pport = sport,
				.rport = dport,
				.proto = IPPROTO_UDP,
			};
			__u8 one = 1;
			bpf_map_update_elem(&hf_ct, &ck, &one, BPF_ANY);
		}
		return TC_ACT_OK;
	}

	// Host-destined. Baseline exemptions first (docs/host-firewall.md): the
	// firewall must not be able to kill the cluster it runs on.
	if (bpf_map_lookup_elem(&np_nodes, &p.src))
		return TC_ACT_OK; // node-sourced: kubelet/apiserver plumbing, Geneve outers
	if (p.proto == IPPROTO_TCP) {
		__u8 flags = 0;
		__u32 l4off = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
		bpf_skb_load_bytes(skb, l4off + 13, &flags, 1);
		if (!(flags & 0x02) || (flags & 0x10))
			return TC_ACT_OK; // not a bare SYN: established, or a reply
	} else {
		if (dport == bpf_htons((__u16)cfg(CFG_GENEVE_PORT)))
			return TC_ACT_OK; // never sever the overlay's own transport
		struct np_ct_key ck = {
			.pod = p.dst,
			.peer = p.src,
			.pport = dport,
			.rport = sport,
			.proto = IPPROTO_UDP,
		};
		if (bpf_map_lookup_elem(&hf_ct, &ck))
			return TC_ACT_OK; // the reply to a node-originated flow
	}

	if (!cfg(CFG_HF_ENABLED))
		return TC_ACT_OK; // egress-only object: ingress is not isolated

	if (!hf_gate(&hf_allow, p.proto, dport, &p.src)) {
		hf_count_drop(NP_DIR_IN);
		return TC_ACT_SHOT;
	}
	// Admitted inbound UDP: pin the node's REPLY so it passes the egress
	// gate (statefulness is symmetric — the key is the one just computed).
	if (p.proto == IPPROTO_UDP) {
		struct np_ct_key ck = {
			.pod = p.dst,   // the node
			.peer = p.src,  // the client
			.pport = dport,
			.rport = sport,
			.proto = IPPROTO_UDP,
		};
		__u8 one = 1;
		bpf_map_update_elem(&hf_ct, &ck, &one, BPF_ANY);
	}
	return TC_ACT_OK;
}

SEC("tc")
int cozyplane_hf_ingress(struct __sk_buff *skb)
{
	int r = hf_verdict(skb);
	return r == TC_ACT_OK ? uplink_hairpin(skb) : r;
}

// cozyplane_hf_egress: the host firewall's egress half for node -> REMOTE POD
// (docs/host-firewall.md) — the one node-originated path that never reaches a
// fall-through, because from_pod's remotes-hit encapsulates it. Tail-called
// from there (lb_prog slot 3) for node-sourced TCP/UDP; a tail call never
// returns, so on admit this program performs the encap itself. An unpopulated
// slot falls through to from_pod's inline encap: fail-OPEN on delivery, never
// a black hole.
SEC("tc")
int cozyplane_hf_egress(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_OK;
	__u16 sport, dport;
	if (p.is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		    : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_OK;

	// node -> local pod never gets here (it is delivered, not encapsulated);
	// node -> node is exempt at the call site. This is node -> remote pod.
	//
	// The gate runs ONLY when egress is isolated: this program is reached
	// whenever EITHER direction is armed (one tail call serves both), so an
	// ingress-only firewall must fall straight through to the encap — gating
	// against an empty hf_eallow here would drop every node->remote-pod flow
	// (hostNetwork cluster DNS among them).
	if (cfg(CFG_HF_EG_ENABLED)) {
		int gate = 1;
		if (p.proto == IPPROTO_TCP) {
			__u8 flags = 0;
			__u32 l4o = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
			bpf_skb_load_bytes(skb, l4o + 13, &flags, 1);
			gate = (flags & 0x02) && !(flags & 0x10);
		}
		if (gate && !hf_gate(&hf_eallow, p.proto, dport, &p.dst)) {
			hf_count_drop(NP_DIR_EG);
			return TC_ACT_SHOT;
		}
	}
	if (p.proto == IPPROTO_UDP) {
		struct np_ct_key ck = {
			.pod = p.src,
			.peer = p.dst,
			.pport = sport,
			.rport = dport,
			.proto = IPPROTO_UDP,
		};
		__u8 one = 1;
		bpf_map_update_elem(&hf_ct, &ck, &one, BPF_ANY);
	}

	// Admitted: re-resolve the destination and do the encap from_pod would
	// have done (net 0 — a node source is never in a VPC).
	__u32 *node_ip = remote_of(0, p.dst);
	if (!node_ip)
		return TC_ACT_OK; // raced with a remotes update: let the kernel try
	return encap(skb, 0, *node_ip, 0);
}

// lb_clamp_mss: lower a SYN's leading MSS option by the LB option's size, so
// the peer's segments still fit the underlay once forwarded with it.
static __always_inline void lb_clamp_mss(struct __sk_buff *skb, __u32 l4off)
{
	__u8 hdr[2]; // data offset, flags
	if (bpf_skb_load_bytes(skb, l4off + 12, hdr, sizeof(hdr)) < 0)
		return;
	if (!(hdr[1] & 0x02) || (hdr[0] >> 4) < 6)
		return;
	__u8 opt[4];
	if (bpf_skb_load_bytes(skb, l4off + 20, opt, sizeof(opt)) < 0)
		return;
	if (opt[0] != 2 || opt[1] != 4)
		return;
	__u16 mss = ((__u16)opt[2] << 8) | opt[3];
	if (mss <= 536 + sizeof(struct lb_geneve_opt))
		return;
	__be16 old = bpf_htons(mss), new = bpf_htons(mss - sizeof(struct lb_geneve_opt));
	bpf_l4_csum_replace(skb, l4off + 16, old, new, sizeof(new));
	bpf_skb_store_bytes(skb, l4off + 22, &new, sizeof(new), 0);
}

// lb_reply_exit: on the node that received a forwarded flow, send its reply,
// already answering as the frontend, out by the link the request arrived on.
static __always_inline int lb_reply_exit(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	if (p.proto != IPPROTO_TCP && p.proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	__u16 sport, dport;
	if (p.is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		    : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_SHOT;
	struct svc_rev_key rk = { .net = 0, .proto = p.proto, .cport = dport,
				  .backend = p.src, .client = p.dst, .tport = sport };
	struct svc_rev_val *rv = bpf_map_lookup_elem(&svc_rev, &rk);
	struct lb_exit x;
	lb_exit_of(&p.src, (rv && rv->lb == 3) ? rv->ifindex : 0, &x);
	if (!x.uplink)
		return TC_ACT_SHOT;
	if (p.proto == IPPROTO_TCP)
		lb_clamp_mss(skb, p.is_v6 ? ETH_HLEN + 40 : ETH_HLEN + 20);
	if (p.is_v6)
		return bpf_redirect_neigh(x.uplink, NULL, 0, 0);
	return ext_redirect(skb, x.uplink, x.nh, x.base, x.mask);
}

// cozyplane_lb_dsr: the receiving half of etp: Cluster (docs/lb-ingress.md),
// tail-called from from_overlay when a net-0 decap carries the LB option, or
// the gateway bit that marks a forwarded flow's reply (lb_reply_exit).
// The ingress node already DNAT'd to the backend and preserved the client;
// this node — where the backend lives and where the reply will exit — pins
// the frontend identity from the option (svc_rev, lb=1, lookup-first so
// only a SYN rewrites the LRU), takes the bridges hop for a
// VPC-pod backend (its VPC's ingress switch and SecurityGroups checked here,
// where the pod is local), and delivers.
SEC("tc")
int cozyplane_lb_dsr(struct __sk_buff *skb)
{
	struct bpf_tunnel_key tk;
	if (bpf_skb_get_tunnel_key(skb, &tk, sizeof(tk), 0) < 0)
		return TC_ACT_SHOT;
	if (tk.tunnel_id & TUN_F_GATEWAY)
		return lb_reply_exit(skb);
	struct lb_geneve_opt lopt;
	if (bpf_skb_get_tunnel_opt(skb, (void *)&lopt, sizeof(lopt)) < (int)sizeof(lopt) ||
	    lopt.opt_class != bpf_htons(SG_OPT_CLASS) || lopt.type != LB_OPT_TYPE)
		return TC_ACT_SHOT; // tail-called on a match; anything else is malformed
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	if (p.proto != IPPROTO_TCP && p.proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	__u16 sport, dport;
	if (p.is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		    : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_SHOT;

	__u32 zero = 0;
	struct lb_scratch *s = bpf_map_lookup_elem(&lb_scratch, &zero);
	if (!s)
		return TC_ACT_SHOT;

	struct bridge_ep *be = bridge_of(p.dst);
	struct endpoint *l;
	if (be) {
		s->dst = be->vpc_ip;
		// As in lb_ingress: a VM that migrated away is not delivered to.
		l = local_of(be->net, be->vpc_ip);
		if (!l)
			return TC_ACT_SHOT;
		// The VPC's boundary, as in lb_ingress: the ingress node cannot tell a
		// remote backend is a VPC pod, so the check for a DSR'd flow is here.
		if (!bpf_map_lookup_elem(&vpc_ingress, &be->net)) {
			count_ns_denied(be->net, NS_LB);
			return TC_ACT_SHOT;
		}
		if (!ns_sg_admit(be->net, be->vpc_ip, p.src, p.proto, dport)) {
			count_sg_drop(be->net);
			return TC_ACT_SHOT;
		}
		count_ns(be->net, skb->len, NS_LB, 1);
	} else {
		s->dst = p.dst;
		l = local_of(0, p.dst);
	}

	// Pin the reply identity (explicit stores + barriers: the clang
	// store-elision hazard on per-CPU values, see lb_ingress).
	s->rk.net = 0;
	s->rk.proto = p.proto;
	s->rk.pad = 0;
	s->rk.cport = sport;
	s->rk.backend = s->dst;
	s->rk.client = p.src;
	s->rk.tport = dport;
	s->rk.pad2 = 0;
	__u16 lb = (lopt.flags & LB_OPT_F_VIA) ? 2 : 1;
	if (lb == 2) {
		// The node to answer through: the one this packet came from.
		struct addr128 from;
		v4_to_128(&from, bpf_htonl(tk.remote_ipv4));
		asm volatile("" ::: "memory");
		struct addr128 *vp = bpf_map_lookup_elem(&lb_via, &s->rk);
		if (!vp || !addr128_eq(vp, &from))
			bpf_map_update_elem(&lb_via, &s->rk, &from, BPF_ANY);
	}
	asm volatile("" ::: "memory");
	struct svc_rev_val *cur = bpf_map_lookup_elem(&svc_rev, &s->rk);
	if (!cur || cur->lb != lb || svc_opens(skb, &p)) {
		s->rv.vip = lopt.vip;
		s->rv.vport = lopt.vport;
		s->rv.lb = lb;
		// Arrived encapsulated: ingress_ifindex is the geneve device, not an
		// uplink, so leave it unset and fall back to the node-wide slot.
		s->rv.ifindex = 0;
		asm volatile("" ::: "memory");
		bpf_map_update_elem(&svc_rev, &s->rk, &s->rv, BPF_ANY);
	}

	if (be) {
		// The second, bridge-shaped DNAT: fabric -> VPC IP.
		if (p.is_v6) {
			nat_addr6(skb, p.proto, IP6_DADDR_OFF, &p.dst, &s->dst);
		} else {
			nat_addr(skb, p.proto, IP_DADDR_OFF, v4_of_128(&p.dst), v4_of_128(&s->dst));
		}
		return deliver_local(skb, l);
	}
	return l ? deliver_resolved(skb, l, &s->dst) : TC_ACT_OK;
}

// ---- VPC DNS steering (split-horizon resolver) ----------------------------
// A VPC pod's query to the cluster DNS address cannot be answered by kube-dns
// (unreachable from a VPC by design); it is steered to the node-local
// split-horizon resolver instead. Both halves are stateless — no ct entry, no
// port allocation: the forward half rewrites {VPC src -> the pod's fabric IP,
// clusterDNS:53 -> node:resolver_port} (sport preserved; fabric IPs are unique,
// so the 5-tuple stays unambiguous), and the reverse half recovers everything
// from the bridges map + config. The fabric source doubles as the per-Port
// handle the resolver keys the tenant view on.

#define DNS_MISS -1

// One branch, not sixteen -- see addr128_eq.
static __always_inline int addr128_zero(const struct addr128 *a)
{
	__u64 a0, a1;
	__builtin_memcpy(&a0, a->b, 8);
	__builtin_memcpy(&a1, a->b + 8, 8);
	return (a0 | a1) == 0;
}

// dns_steer: from_pod's forward half. Called only for a non-gateway VPC pod
// whose destination resolved off-VPC (dstnet == 0) — so a tenant whose own
// CIDR covers the cluster service range keeps its :53 traffic to itself, and
// pod-to-pod DNS inside a VPC is never hijacked.
static __always_inline int dns_steer(struct __sk_buff *skb, struct pkt *p, __u32 srcnet)
{
	__u16 rport = (__u16)cfg(CFG_RESOLVER_PORT);
	if (!rport)
		return DNS_MISS;
	if (p->proto != IPPROTO_UDP && p->proto != IPPROTO_TCP)
		return DNS_MISS;
	if (!p->is_v6) {
		// The fixed offsets below assume an options-free v4 header,
		// like the rest of the bridge NAT.
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return DNS_MISS;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return DNS_MISS;
	if (dport != bpf_htons(53))
		return DNS_MISS;

	// The query's wire destination is the cluster DNS address — or, under a
	// socket-LB kube-proxy replacement that already translated the ClusterIP
	// at connect() time, one of its backends: any *cluster-internal* :53 the
	// pod cannot legitimately reach is the cluster resolver in some form. A
	// tenant's DNS to an off-cluster server (via its egress gateway) never
	// matches; in-VPC :53 never even gets here (dstnet != 0).
	__u32 fam = p->is_v6 ? 1 : 0;
	struct addr128 *dns = bpf_map_lookup_elem(&dns_ips, &fam);
	if (!dns || addr128_zero(dns))
		return DNS_MISS;
	if (!addr128_eq(dns, &p->dst) && !is_internal(p->dst))
		return DNS_MISS;

	struct local_key fk = { .net = srcnet, .ip = p->src };
	struct addr128 *fabp = bpf_map_lookup_elem(&fabric_of, &fk);
	if (!fabp)
		return DNS_MISS; // no same-family fabric handle: fall through (drop/gateway)

	// Remember the original destination: the reply must appear to come from
	// it (a connected socket filters on it, and the socket-LB reverse hook
	// translates it back to the ClusterIP for the application).
	struct dns_ct_key ck = { .proto = p->proto, .sport = sport, .fabric = *fabp };
	bpf_map_update_elem(&dns_ct, &ck, &p->dst, BPF_ANY);

	if (p->is_v6) {
		__u32 zero = 0;
		struct addr128 *n6 = bpf_map_lookup_elem(&node_ip6, &zero);
		if (!n6 || addr128_zero(n6))
			return DNS_MISS;
		struct addr128 fab = *fabp, node = *n6;
		nat_addr6(skb, p->proto, IP6_SADDR_OFF, &p->src, &fab);
		nat_addr6(skb, p->proto, IP6_DADDR_OFF, &p->dst, &node);
		nat_port6(skb, p->proto, L4_DPORT_OFF6, bpf_htons(53), bpf_htons(rport));
		return TC_ACT_OK; // up the host stack to the resolver socket
	}

	__u32 node4 = cfg(CFG_NODE_IP);
	if (!node4)
		return DNS_MISS;
	__u32 fab4 = v4_of_128(fabp);
	nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), fab4);
	nat_addr(skb, p->proto, IP_DADDR_OFF, v4_of_128(&p->dst), node4);
	nat_port(skb, p->proto, L4_DPORT_OFF, bpf_htons(53), bpf_htons(rport));
	return TC_ACT_OK;
}

// dns_return: to_pod's reverse half. The resolver's reply —
// node:resolver_port -> fabric:sport, routed here by the fabric /32 — is
// rewritten back to clusterDNS:53 -> VPC IP before delivery, so the pod's stub
// resolver sees the answer come from the address it queried. Sanctioned path:
// on a hit the packet is delivered without the ingress isolation check, like
// the bridge. Kubelet probes to the same fabric IP never match: their source
// port is ephemeral, not the reserved resolver port.
static __always_inline int dns_return(struct __sk_buff *skb, struct pkt *p)
{
	__u16 rport = (__u16)cfg(CFG_RESOLVER_PORT);
	if (!rport)
		return DNS_MISS;
	if (p->proto != IPPROTO_UDP && p->proto != IPPROTO_TCP)
		return DNS_MISS;
	if (!p->is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return DNS_MISS;
	}
	__u16 sport, dport;
	if (p->is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		     : l4_ports(skb, &sport, &dport) < 0)
		return DNS_MISS;
	if (sport != bpf_htons(rport))
		return DNS_MISS;

	// Source must be this node (the resolver binds the node address).
	if (p->is_v6) {
		__u32 zero = 0;
		struct addr128 *n6 = bpf_map_lookup_elem(&node_ip6, &zero);
		if (!n6 || addr128_zero(n6) || !addr128_eq(n6, &p->src))
			return DNS_MISS;
	} else {
		if (v4_of_128(&p->src) != cfg(CFG_NODE_IP))
			return DNS_MISS;
	}

	struct bridge_ep *be = bridge_of(p->dst);
	if (!be)
		return DNS_MISS;

	// Restore the query's original wire destination as the reply source (the
	// ClusterIP, or the backend a socket-LB KPR had translated it to). On an
	// LRU eviction fall back to the cluster DNS address — correct for every
	// non-socket-LB deployment.
	struct addr128 orig;
	struct dns_ct_key ck = { .proto = p->proto, .sport = dport, .fabric = p->dst };
	struct addr128 *op = bpf_map_lookup_elem(&dns_ct, &ck);
	if (op) {
		orig = *op;
	} else {
		__u32 fam = p->is_v6 ? 1 : 0;
		struct addr128 *dns = bpf_map_lookup_elem(&dns_ips, &fam);
		if (!dns || addr128_zero(dns))
			return DNS_MISS;
		orig = *dns;
	}

	if (p->is_v6) {
		struct addr128 vpc = be->vpc_ip;
		nat_addr6(skb, p->proto, IP6_SADDR_OFF, &p->src, &orig);
		nat_addr6(skb, p->proto, IP6_DADDR_OFF, &p->dst, &vpc);
		nat_port6(skb, p->proto, L4_SPORT_OFF6, bpf_htons(rport), bpf_htons(53));
		return TC_ACT_OK;
	}
	__u32 vpc4 = v4_of_128(&be->vpc_ip);
	nat_addr(skb, p->proto, IP_SADDR_OFF, v4_of_128(&p->src), v4_of_128(&orig));
	nat_addr(skb, p->proto, IP_DADDR_OFF, v4_of_128(&p->dst), vpc4);
	nat_port(skb, p->proto, L4_SPORT_OFF, bpf_htons(rport), bpf_htons(53));
	return TC_ACT_OK;
}

// ---- VPC egress: NAT gateways and route tables (docs/vpc-egress.md) ------

#define E2BIG 7 // vmlinux.h carries no errno macros

// stat_inc adds one to a u64 counter, creating it on first use.
static __always_inline void stat_inc(void *map, void *key)
{
	__u64 *v = bpf_map_lookup_elem(map, key);
	if (v) {
		__sync_fetch_and_add(v, 1);
		return;
	}
	__u64 one = 1;
	if (bpf_map_update_elem(map, key, &one, BPF_NOEXIST) != 0) {
		v = bpf_map_lookup_elem(map, key); // another CPU created it first
		if (v)
			__sync_fetch_and_add(v, 1);
	}
}

static __always_inline void nat_stat(__u32 natgw, __u32 counter)
{
	struct nat_stat_key k = { .natgw = natgw, .counter = counter };
	stat_inc(&nat_stats, &k);
}

static __always_inline void route_drop(__u32 net, __u32 reason)
{
	struct route_drop_key k = { .net = net, .reason = reason };
	stat_inc(&route_drops, &k);
}

// tcp_fin reports whether a TCP segment carries FIN or RST.
static __always_inline __u8 tcp_fin(struct __sk_buff *skb, __u32 l4off)
{
	__u8 f = 0;
	if (bpf_skb_load_bytes(skb, l4off + 13, &f, 1) < 0)
		return 0;
	return (f & 0x05) ? 1 : 0; // FIN 0x01, RST 0x04
}

// nat_flow returns the NAT gateway port of a flow (network order), allocating
// one for a new flow, or 0 after counting why it could not (§4.2, §4.3).
// nat_rev is the flow; a nat_fwd hit counts only if nat_rev still names this
// pod and port under the NAT gateway the route now picks. The datapath only
// inserts into nat_rev, never overwrites: the agent's sweep frees ports.
static __always_inline __u16 nat_flow(__u8 proto, __u32 net, const struct addr128 *pod,
				      const struct addr128 *remote, __u16 pod_port, __u16 remote_port,
				      __u32 natgw, const __u16 *blocks, __u32 nb, __u32 bs, __u8 fin)
{
	__u64 now = bpf_ktime_get_ns();
	struct nat_fwd_key fk = {
		.proto = proto, .net = net,
		.pod_ip = *pod, .remote_ip = *remote,
		.pod_port = pod_port, .remote_port = remote_port,
	};
	struct nat_rev_key rk = {
		.proto = proto, .natgw = natgw,
		.remote_ip = *remote, .remote_port = remote_port,
	};
	struct nat_fwd_val *fv = bpf_map_lookup_elem(&nat_fwd, &fk);
	if (fv && fv->natgw == natgw) {
		rk.port = fv->port;
		struct nat_rev_val *rv = bpf_map_lookup_elem(&nat_rev, &rk);
		if (rv && rv->net == net && rv->pod_port == pod_port && addr128_eq(&rv->pod_ip, pod)) {
			rv->last_seen = now;
			if (fin)
				rv->flags |= NAT_F_FIN;
			return rk.port;
		}
	}

	__u32 quota = cfg(CFG_NAT_VPC_QUOTA);
	__u32 *flows = bpf_map_lookup_elem(&nat_flows, &net);
	if (quota && flows && *flows >= quota) {
		nat_stat(natgw, NATS_QUOTA);
		return 0;
	}

	struct nat_rev_val nv = {
		.last_seen = now, .net = net, .pod_ip = *pod,
		.pod_port = pod_port, .flags = fin ? NAT_F_FIN : 0,
	};
	__u16 port = 0;
	int full = 0, tries = 0;
#pragma unroll
	for (int i = 0; i < NAT_ATTEMPTS; i++) {
		if (port || full)
			break;
		tries++;
		__u32 r = bpf_get_prandom_u32();
		__u32 bi = (r >> 16) % nb;
		if (bi >= NATGW_BLOCKS)
			continue;
		__u32 hp = NAT_BASE_PORT + (__u32)blocks[bi] * bs + (r & 0xffff) % bs;
		if (hp > 65535)
			continue;
		rk.port = bpf_htons(hp);
		long err = bpf_map_update_elem(&nat_rev, &rk, &nv, BPF_NOEXIST);
		if (err == 0)
			port = rk.port;
		else if (err == -E2BIG)
			full = 1;
	}
	if (tries > NAT_DEEP)
		nat_stat(natgw, NATS_DEEP);
	if (!port) {
		nat_stat(natgw, full ? NATS_TABLE_FULL : NATS_EXHAUSTED);
		return 0;
	}
	struct nat_fwd_val nfv = { .natgw = natgw, .port = port };
	if (bpf_map_update_elem(&nat_fwd, &fk, &nfv, BPF_ANY) != 0) {
		bpf_map_delete_elem(&nat_rev, &rk);
		nat_stat(natgw, NATS_TABLE_FULL);
		return 0;
	}
	if (flows) {
		__sync_fetch_and_add(flows, 1);
	} else {
		__u32 one = 1;
		bpf_map_update_elem(&nat_flows, &net, &one, BPF_NOEXIST);
	}
	return port;
}

// nat_gw_of loads the NAT gateway's state this node needs to SNAT: the
// address of the family, and the active blocks. Returns 0 after counting why
// the node cannot NAT through it.
static __always_inline int nat_gw_of(__u32 natgw, int is_v6, struct addr128 *ip,
				     __u16 *blocks, __u32 *nb, __u32 *bs, __u32 *net)
{
	struct nat_gw *g = bpf_map_lookup_elem(&nat_gw, &natgw);
	if (!g) {
		nat_stat(natgw, NATS_NO_BLOCK);
		return 0;
	}
	struct addr128 zero = {};
	*ip = is_v6 ? g->ip6 : g->ip;
	if (addr128_eq(ip, &zero)) {
		nat_stat(natgw, NATS_NO_ADDRESS);
		return 0;
	}
	*nb = g->nblocks;
	*bs = g->block_size;
	*net = g->net;
	if (!*nb || *nb > NATGW_BLOCKS || !*bs) {
		nat_stat(natgw, NATS_NO_BLOCK);
		return 0;
	}
	__builtin_memcpy(blocks, g->blocks, sizeof(g->blocks));
	return 1;
}

// nat_snat: SNAT a VPC Port's v4 packet to NAT gateway `natgw` and send it out
// the link that carries the NAT gateway's address (§4.4).
static __always_inline int nat_snat(struct __sk_buff *skb, struct pkt *p, __u32 net, __u32 natgw)
{
	struct addr128 natip;
	__u16 blocks[NATGW_BLOCKS];
	__u32 nb, bs, gnet;
	if (!nat_gw_of(natgw, 0, &natip, blocks, &nb, &bs, &gnet))
		return TC_ACT_SHOT;
	if (gnet != net) {
		nat_stat(natgw, NATS_NO_ADDRESS); // another VPC's NAT gateway
		return TC_ACT_SHOT;
	}

	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > end || ip->ihl != 5) {
		nat_stat(natgw, NATS_UNSUPPORTED);
		return TC_ACT_SHOT;
	}
	__u32 osrc = ip->saddr;
	__u8 proto = ip->protocol;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP && proto != IPPROTO_ICMP) {
		nat_stat(natgw, NATS_UNSUPPORTED);
		return TC_ACT_SHOT;
	}
	if (!ns_egress_ok(skb, net, 0, proto, p->src, p->dst))
		return TC_ACT_SHOT;

	__u32 uplink;
	__be32 xnh = 0, xbase = 0, xmask = 0;
	struct ext_egress *xl = ext_link_of(&natip);
	if (xl) {
		uplink = xl->ifindex;
		xnh = xl->nh;
		xbase = xl->base;
		xmask = xl->mask;
	} else {
		uplink = cfg(CFG_UPLINK_IFINDEX);
	}
	if (!uplink)
		return TC_ACT_SHOT;

	__u16 sport, dport = 0;
	__u8 fin = 0;
	if (proto == IPPROTO_ICMP) {
		__u8 type;
		if (icmp_echo(skb, &type, &sport) < 0 || type != ICMP_ECHO_REQUEST) {
			nat_stat(natgw, NATS_UNSUPPORTED);
			return TC_ACT_SHOT;
		}
	} else {
		if (l4_ports(skb, &sport, &dport) < 0)
			return TC_ACT_SHOT;
		if (proto == IPPROTO_TCP)
			fin = tcp_fin(skb, L4_OFF);
	}
	__u16 port = nat_flow(proto, net, &p->src, &p->dst, sport, dport, natgw, blocks, nb, bs, fin);
	if (!port)
		return TC_ACT_SHOT;

	nat_addr(skb, proto, IP_SADDR_OFF, osrc, v4_of_128(&natip));
	if (proto == IPPROTO_ICMP)
		nat_icmp_id(skb, sport, port);
	else
		nat_port(skb, proto, L4_SPORT_OFF, sport, port);
	count_ns(net, skb->len, NS_GW, 0);
	return ext_redirect(skb, uplink, xnh, xbase, xmask);
}

// nat_snat6: the v6 twin of nat_snat.
static __always_inline int nat_snat6(struct __sk_buff *skb, struct pkt *p, __u32 net, __u32 natgw)
{
	struct addr128 natip;
	__u16 blocks[NATGW_BLOCKS];
	__u32 nb, bs, gnet;
	if (!nat_gw_of(natgw, 1, &natip, blocks, &nb, &bs, &gnet))
		return TC_ACT_SHOT;
	if (gnet != net) {
		nat_stat(natgw, NATS_NO_ADDRESS);
		return TC_ACT_SHOT;
	}
	__u8 proto = p->proto;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP && proto != IPPROTO_ICMPV6) {
		nat_stat(natgw, NATS_UNSUPPORTED);
		return TC_ACT_SHOT;
	}
	if (!ns_egress_ok(skb, net, 1, proto, p->src, p->dst))
		return TC_ACT_SHOT;
	// ext_links holds no v6 entries yet (docs/lb-ingress.md); the node-wide
	// floating cell stays the v6 answer, as for v6 FloatingIP egress.
	struct ext_egress *xl = ext_link_of(&natip);
	__u32 uplink = xl ? xl->ifindex : cfg(CFG_FLOAT_IFINDEX);
	if (!uplink)
		uplink = cfg(CFG_UPLINK_IFINDEX);
	if (!uplink)
		return TC_ACT_SHOT;

	__u16 sport, dport = 0;
	__u8 fin = 0;
	if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		if (icmp6_echo(skb, &type, &sport) < 0 || type != ICMP6_ECHO_REQUEST) {
			nat_stat(natgw, NATS_UNSUPPORTED);
			return TC_ACT_SHOT;
		}
	} else {
		if (l4_ports6(skb, &sport, &dport) < 0)
			return TC_ACT_SHOT;
		if (proto == IPPROTO_TCP)
			fin = tcp_fin(skb, L4_OFF6);
	}
	__u16 port = nat_flow(proto, net, &p->src, &p->dst, sport, dport, natgw, blocks, nb, bs, fin);
	if (!port)
		return TC_ACT_SHOT;

	nat_addr6(skb, proto, IP6_SADDR_OFF, &p->src, &natip);
	if (proto == IPPROTO_ICMPV6)
		nat_icmp6_id(skb, sport, port);
	else
		nat_port6(skb, proto, L4_SPORT_OFF6, sport, port);
	count_ns(net, skb->len, NS_GW, 0);
	return bpf_redirect_neigh(uplink, NULL, 0, 0);
}

// nat_owner_or_encap: the block of `port` names the node holding the flow. Returns
// 1 when that is this node, 0 when the packet is not ours to deliver; otherwise
// it has already been encapsulated to the owner and *verdict holds the result.
static __always_inline int nat_owner_or_encap(struct __sk_buff *skb, __u32 natgw, __u32 net,
					      __u32 bs, __u16 port, int *verdict)
{
	__u16 hp = bpf_ntohs(port);
	if (hp < NAT_BASE_PORT)
		return 0;
	struct nat_blk_key bk = { .natgw = natgw, .block = (hp - NAT_BASE_PORT) / bs };
	__u32 *owner = bpf_map_lookup_elem(&nat_blk_owner, &bk);
	if (!owner)
		return 0;
	if (*owner != bpf_ntohl(cfg(CFG_NODE_IP))) {
		*verdict = encap(skb, net, *owner, 0);
		return -1;
	}
	return 1;
}

// nat_reverse4: a v4 packet addressed to a NAT gateway — a reply, or an ICMP
// error about a flow (§4.4, §4.5). Delivered to the pod if this node holds
// the flow, forwarded to the owner if another node does, dropped otherwise.
static __always_inline int nat_reverse4(struct __sk_buff *skb, struct pkt *p, __u32 natgw, __u32 net, __u32 bs)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > end || ip->ihl != 5)
		return TC_ACT_SHOT;
	__u8 proto = ip->protocol, lproto = proto;
	__u32 odst = ip->daddr;
	struct addr128 remote = p->src;
	__u16 port, rport = 0;
	__u8 fin = 0;
	int err = 0;
	struct emb e = {};
	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		if (l4_ports(skb, &rport, &port) < 0)
			return TC_ACT_SHOT;
		if (proto == IPPROTO_TCP)
			fin = tcp_fin(skb, L4_OFF);
	} else if (proto == IPPROTO_ICMP) {
		__u8 type;
		__u16 id;
		if (icmp_echo(skb, &type, &id) < 0)
			return TC_ACT_SHOT;
		if (type == ICMP_ECHO_REPLY) {
			port = id;
		} else if (icmp_v4_err(type)) {
			// The embedded packet is the one the NAT gateway sent:
			// NAT:port -> remote:rport.
			if (emb_load(skb, &e) < 0 || e.saddr != odst)
				return TC_ACT_SHOT;
			if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
				return TC_ACT_SHOT; // errors about echo flows are dropped
			err = 1;
			lproto = e.proto;
			port = e.sport;
			rport = e.dport;
			v4_to_128(&remote, e.daddr);
		} else {
			return TC_ACT_SHOT;
		}
	} else {
		return TC_ACT_SHOT;
	}

	int verdict = TC_ACT_SHOT;
	int mine = nat_owner_or_encap(skb, natgw, net, bs, port, &verdict);
	if (mine < 0)
		return verdict;
	if (!mine)
		return TC_ACT_SHOT;

	struct nat_rev_key rk = {
		.proto = lproto, .port = port, .natgw = natgw,
		.remote_ip = remote, .remote_port = rport,
	};
	struct nat_rev_val *rv = bpf_map_lookup_elem(&nat_rev, &rk);
	if (!rv || rv->net != net)
		return TC_ACT_SHOT; // no such flow: nothing unsolicited gets in
	struct addr128 pod = rv->pod_ip;
	__u16 pport = rv->pod_port;
	if (!err) {
		rv->last_seen = bpf_ktime_get_ns();
		rv->flags |= NAT_F_REPLY;
		if (fin)
			rv->flags |= NAT_F_FIN;
	}
	struct endpoint *l = local_of(net, pod);
	if (!l)
		return TC_ACT_SHOT; // the pod went away under the flow

	__u32 pod4 = v4_of_128(&pod);
	if (err) {
		nat_addr(skb, IPPROTO_ICMP, IP_DADDR_OFF, odst, pod4);
		emb_rewrite(skb, &e, pod4, e.daddr, EMB_SPORT_OFF, e.sport, pport);
	} else {
		nat_addr(skb, proto, IP_DADDR_OFF, odst, pod4);
		if (proto == IPPROTO_ICMP)
			nat_icmp_id(skb, port, pport);
		else
			nat_port(skb, proto, L4_DPORT_OFF, port, pport);
	}
	// Gateway-forwarded ingress, assigned rather than OR'd: to_pod's isolation
	// escape tests skb->mark == GW_MARK for equality.
	skb->mark = GW_MARK;
	count_ns(net, skb->len, NS_GW, 1);
	return deliver_local(skb, l);
}

// nat_reverse6: the v6 twin of nat_reverse4.
static __always_inline int nat_reverse6(struct __sk_buff *skb, struct pkt *p, __u32 natgw, __u32 net, __u32 bs)
{
	__u8 proto = p->proto, lproto = proto;
	struct addr128 odst = p->dst, remote = p->src;
	__u16 port, rport = 0;
	__u8 fin = 0;
	int err = 0;
	struct emb6 e = {};
	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		if (l4_ports6(skb, &rport, &port) < 0)
			return TC_ACT_SHOT;
		if (proto == IPPROTO_TCP)
			fin = tcp_fin(skb, L4_OFF6);
	} else if (proto == IPPROTO_ICMPV6) {
		__u8 type;
		__u16 id;
		if (icmp6_echo(skb, &type, &id) < 0)
			return TC_ACT_SHOT;
		if (type == ICMP6_ECHO_REPLY) {
			port = id;
		} else if (icmp6_err(type)) {
			if (emb6_load(skb, &e) < 0 || !addr128_eq(&e.saddr, &odst))
				return TC_ACT_SHOT;
			if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
				return TC_ACT_SHOT;
			err = 1;
			lproto = e.proto;
			port = e.sport;
			rport = e.dport;
			remote = e.daddr;
		} else {
			return TC_ACT_SHOT;
		}
	} else {
		return TC_ACT_SHOT;
	}

	int verdict = TC_ACT_SHOT;
	int mine = nat_owner_or_encap(skb, natgw, net, bs, port, &verdict);
	if (mine < 0)
		return verdict;
	if (!mine)
		return TC_ACT_SHOT;

	struct nat_rev_key rk = {
		.proto = lproto, .port = port, .natgw = natgw,
		.remote_ip = remote, .remote_port = rport,
	};
	struct nat_rev_val *rv = bpf_map_lookup_elem(&nat_rev, &rk);
	if (!rv || rv->net != net)
		return TC_ACT_SHOT;
	struct addr128 pod = rv->pod_ip;
	__u16 pport = rv->pod_port;
	if (!err) {
		rv->last_seen = bpf_ktime_get_ns();
		rv->flags |= NAT_F_REPLY;
		if (fin)
			rv->flags |= NAT_F_FIN;
	}
	struct endpoint *l = local_of(net, pod);
	if (!l)
		return TC_ACT_SHOT;

	if (err) {
		nat_addr6(skb, IPPROTO_ICMPV6, IP6_DADDR_OFF, &odst, &pod);
		emb6_rewrite(skb, &e, &pod, &e.daddr, EMB6_SPORT_OFF, e.sport, pport);
	} else {
		nat_addr6(skb, proto, IP6_DADDR_OFF, &odst, &pod);
		if (proto == IPPROTO_ICMPV6)
			nat_icmp6_id(skb, port, pport);
		else
			nat_port6(skb, proto, L4_DPORT_OFF6, port, pport);
	}
	skb->mark = GW_MARK;
	count_ns(net, skb->len, NS_GW, 1);
	return deliver_local(skb, l);
}

// cozyplane_nat_reverse (lb_prog slot 6): from_uplink and from_overlay tail-call
// it for a packet addressed to a NAT gateway (nat_addrs hit), so neither hook
// carries the reverse path's frame.
SEC("tc")
int cozyplane_nat_reverse(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	struct nat_addr_val *a = bpf_map_lookup_elem(&nat_addrs, &p.dst);
	if (!a || !a->block_size)
		return TC_ACT_SHOT;
	__u32 natgw = a->natgw, net = a->net, bs = a->block_size;
	if (p.is_v6)
		return nat_reverse6(skb, &p, natgw, net, bs);
	return nat_reverse4(skb, &p, natgw, net, bs);
}

// rt_back hands a packet vpc_egress does not decide back to from_pod (slot 5),
// marked RT_DONE so from_pod carries on past its tail call.
static __always_inline int rt_back(struct __sk_buff *skb)
{
	skb->mark |= RT_DONE;
	bpf_tail_call(skb, &lb_prog, 5);
	return TC_ACT_SHOT;
}

// encap_rt sends a packet of a route to a Port to another node, under the VPC's
// VNI: kind RT_DMAC_HOP toward the Port, with the route table that chose it, or
// RT_DMAC_FWD from it.
static __always_inline int encap_rt(struct __sk_buff *skb, __u32 net, __u32 node_ip, __u8 kind, __u32 table)
{
	__u32 geneve = cfg(CFG_GENEVE_IFINDEX);
	if (!geneve)
		return TC_ACT_SHOT;
	__u8 dmac[6] = { 0x02, 0xcf, kind, table >> 16, table >> 8, table };
	if (bpf_skb_store_bytes(skb, 0, dmac, sizeof(dmac), 0) < 0)
		return TC_ACT_SHOT;
	struct bpf_tunnel_key tkey = { .tunnel_id = net, .remote_ipv4 = node_ip };
	if (bpf_skb_set_tunnel_key(skb, &tkey, sizeof(tkey), BPF_F_ZERO_CSUM_TX) < 0)
		return TC_ACT_SHOT;
	return bpf_redirect(geneve, 0);
}

// rt_l4_fixed reports whether the L4 header is where the security-group checks
// read it: they take a fixed offset, so IP options or an IPv6 extension header
// would show them other bytes.
static __always_inline int rt_l4_fixed(struct __sk_buff *skb, const struct pkt *p)
{
	if (!p->is_v6) {
		__u8 vihl;
		return bpf_skb_load_bytes(skb, IP_HDR_OFF, &vihl, 1) == 0 && vihl == 0x45;
	}
	switch (p->proto) {
	case 0:   // hop-by-hop options
	case 43:  // routing
	case 44:  // fragment
	case 51:  // authentication
	case 60:  // destination options
	case 135: // mobility
		return 0;
	}
	return 1;
}

// rt_frag_grouped reports whether the packet is an IPv4 fragment (MF set or a
// non-zero offset) and ip a Port in some group. sg_l4 cannot classify a fragment,
// so on a route to a Port a grouped pod neither sends nor gets any. IPv6 fragments
// never come this far (rt_l4_fixed).
static __always_inline int rt_frag_grouped(struct __sk_buff *skb, const struct pkt *p, __u32 net, struct addr128 ip)
{
	__be16 frag = 0;
	if (p->is_v6)
		return 0;
	bpf_skb_load_bytes(skb, IP_HDR_OFF + 6, &frag, 2);
	if (!(frag & bpf_htons(0x3fff)))
		return 0;
	struct local_key k = { .net = net, .ip = ip };
	struct sg_ids *m = bpf_map_lookup_elem(&sg_members, &k);
	return m && m->id[0];
}

// cozyplane_to_router (lb_prog slot 9): hands a packet to the Port its route
// names, addresses unchanged (docs/vpc-egress.md §3.4). Tail-called from
// vpc_egress, whose stack has no room for it. The sender's groups decide here
// whether the packet may leave the VPC toward the destination, as for every other
// route; the target's groups are not asked, they are about the target's own
// traffic.
SEC("tc")
int cozyplane_to_router(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	__u32 ifindex = skb->ifindex;
	__u32 *sp = bpf_map_lookup_elem(&ports, &ifindex);
	if (!sp)
		return TC_ACT_SHOT;
	__u32 net = PORT_NET(*sp);
	struct local_key pk = { .net = net, .ip = p.src };
	__u32 *tbl = bpf_map_lookup_elem(&port_rt, &pk);
	if (!tbl)
		return TC_ACT_SHOT;
	__u32 table = *tbl;
	// rt_port holds only the RT_PORT routes, and vpc_egress has just matched one.
	struct lpm_key rk = { .prefixlen = LPM_FULL, .scope_net = table, .addr = p.dst };
	struct addr128 *hp = bpf_map_lookup_elem(&rt_port, &rk);
	if (!hp) {
		route_drop(net, RTD_NO_PORT);
		return TC_ACT_SHOT;
	}
	struct addr128 hop = *hp;
	if (!rt_l4_fixed(skb, &p))
		return TC_ACT_SHOT;
	if (rt_frag_grouped(skb, &p, net, p.src) || !ns_egress_ok(skb, net, p.is_v6, p.proto, p.src, p.dst)) {
		count_sg_drop(net);
		return TC_ACT_SHOT;
	}
	struct endpoint *ep = local_of(net, hop);
	if (ep) {
		// The target's own packet to a destination routed to it: it would
		// come straight back.
		if (ep->ifindex == ifindex) {
			route_drop(net, RTD_NO_PORT);
			return TC_ACT_SHOT;
		}
		skb->mark |= RT_HOP;
		return deliver_local(skb, ep);
	}
	__u32 *node = remote_of(net, hop);
	if (!node) {
		route_drop(net, RTD_NO_PORT);
		return TC_ACT_SHOT;
	}
	return encap_rt(skb, net, *node, RT_DMAC_HOP, table);
}

// cozyplane_vpc_egress (lb_prog slot 4): the route decision for a VPC Port's
// off-VPC or peered packet (docs/vpc-egress.md §3, §5.2). It acts on nat,
// internet, port, blackhole and unresolved routes; everything else goes back to
// from_pod unchanged.
SEC("tc")
int cozyplane_vpc_egress(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	__u32 ifindex = skb->ifindex;
	__u32 *sp = bpf_map_lookup_elem(&ports, &ifindex);
	if (!sp)
		return rt_back(skb);
	__u32 srcnet = PORT_NET(*sp);
	if (!srcnet || (*sp & PORT_F_GATEWAY))
		return rt_back(skb);
	// Cluster-internal destinations are not routed (§3.1 step 2).
	if (is_internal(p.dst))
		return rt_back(skb);
	struct local_key pk = { .net = srcnet, .ip = p.src };
	__u32 *tbl = bpf_map_lookup_elem(&port_rt, &pk);
	if (!tbl)
		return rt_back(skb); // no table: local and peer routes only
	struct lpm_key rk = { .prefixlen = LPM_FULL, .scope_net = *tbl, .addr = p.dst };
	struct rt_val *r = bpf_map_lookup_elem(&vpc_routes, &rk);
	if (!r) {
		// Local and peer CIDRs are in every table; a miss on one of them
		// is the agent catching up, so let from_pod deliver it.
		if (net_of(&networks, srcnet, p.dst))
			return rt_back(skb);
		// The legacy gateway pod still takes unmatched traffic (§3.1 step 4).
		if (bpf_map_lookup_elem(&gateways, &srcnet))
			return rt_back(skb);
		route_drop(srcnet, RTD_NO_ROUTE);
		return TC_ACT_SHOT;
	}
	__u8 kind = r->kind;
	__u32 natgw = r->natgw;
	if (kind == RT_LOCAL || kind == RT_PEER)
		return rt_back(skb);
	if (kind == RT_PORT)
		bpf_tail_call(skb, &lb_prog, 9);
	if (kind == RT_NAT)
		return p.is_v6 ? nat_snat6(skb, &p, srcnet, natgw) : nat_snat(skb, &p, srcnet, natgw);
	if (kind == RT_INTERNET) {
		int fr;
		if (p.is_v6) {
			fr = floating_egress_snat6(skb, &p, srcnet);
		} else {
			struct iphdr *ip;
			if (parse_ipv4(skb, &ip) < 0)
				return TC_ACT_SHOT;
			fr = floating_egress_snat(skb, ip, srcnet);
		}
		if (fr != FLOAT_MISS)
			return fr;
		route_drop(srcnet, RTD_NO_FLOATING_IP);
		return TC_ACT_SHOT;
	}
	if (kind == RT_BLACKHOLE) {
		route_drop(srcnet, RTD_BLACKHOLE);
		return TC_ACT_SHOT;
	}
	route_drop(srcnet, RTD_UNRESOLVED);
	return TC_ACT_SHOT;
}

// cozyplane_from_router (lb_prog slot 8): a VPC Port's packet whose source is not
// the Port's own address, tail-called from from_pod's anti-spoof check
// (docs/vpc-egress.md §3.4). It goes on only when
//   - the source lies in a destination that a route of this VPC sends to this
//     very Port, so what the Port forwards is what it was given to route;
//   - the source is nobody's inside: not an address of the VPC or of a peer, not
//     the cluster's, not link-local. A route such as 0.0.0.0/0 covers them all;
//   - the destination is an address of the same VPC: not a peer, which routes
//     nothing to this Port, and not the outside.
// Everything else is the spoofing it looks like, dropped and counted as such. The
// destination's groups judge the packet in to_pod.
SEC("tc")
int cozyplane_from_router(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	__u32 ifindex = skb->ifindex;
	__u32 *sp = bpf_map_lookup_elem(&ports, &ifindex);
	if (!sp)
		return TC_ACT_SHOT;
	__u32 net = PORT_NET(*sp);
	if (!net || (*sp & PORT_F_GATEWAY))
		return TC_ACT_SHOT;

	int ok = 0;
	struct lpm_key k = { .prefixlen = LPM_FULL, .scope_net = net, .addr = p.src };
	struct fwd_ports *f = bpf_map_lookup_elem(&fwd_src, &k);
	if (f) {
		for (int i = 0; i < FWD_PORTS; i++) {
			if (addr128_zero(&f->ip[i]))
				break;
			struct endpoint *ep = local_of(net, f->ip[i]);
			if (ep && ep->ifindex == ifindex) {
				ok = 1;
				break;
			}
		}
	}
	if (ok && p.is_v6) {
		// Link-local, multicast, unspecified and loopback.
		if (v6_link_scoped(&p.src) || (p.src.b[0] == 0 && p.src.b[1] == 0))
			ok = 0;
	} else if (ok) {
		// 0/8, 127/8, 169.254/16 (the pod's gateway and the ServiceVIP
		// loopback among them), multicast and above.
		__u32 a = bpf_ntohl(v4_of_128(&p.src));
		__u8 top = a >> 24;
		if (top == 0 || top == 127 || top >= 224 || (a >> 16) == 0xa9fe)
			ok = 0;
	}
	if (!ok || net_of(&networks, net, p.src) || is_internal(p.src) || !rt_l4_fixed(skb, &p) ||
	    net_of(&networks, net, p.dst) != net) {
		__u64 *d = bpf_map_lookup_elem(&sg_drops, &net);
		if (d)
			(*d)++;
		return TC_ACT_SHOT;
	}

	struct endpoint *l = local_of(net, p.dst);
	if (l) {
		skb->mark |= RT_FWD;
		return deliver_local(skb, l);
	}
	__u32 *node = remote_of(net, p.dst);
	if (!node)
		return TC_ACT_SHOT;
	return encap_rt(skb, net, *node, RT_DMAC_FWD, 0);
}

// cozyplane_endpoint: a VPC pod's packet to a VPCEndpoint address
// (docs/vpc-endpoints.md), tail-called from from_pod after its anti-spoof check.
// DNATs to a backend of the offered Service, SNATs to the pod's fabric IP and
// delivers on the default network; ep_return restores the reply.
SEC("tc")
int cozyplane_endpoint(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	if (p.proto != IPPROTO_TCP && p.proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	__u32 ifindex = skb->ifindex;
	__u32 *sp = bpf_map_lookup_elem(&ports, &ifindex);
	if (!sp)
		return TC_ACT_SHOT;
	__u32 net = PORT_NET(*sp);
	if (!net || (*sp & PORT_F_GATEWAY))
		return TC_ACT_SHOT;
	if (!p.is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0 || ip->ihl != 5)
			return TC_ACT_SHOT;
	}
	__u16 sport, dport;
	if (p.is_v6 ? l4_ports6(skb, &sport, &dport) < 0
		    : l4_ports(skb, &sport, &dport) < 0)
		return TC_ACT_SHOT;

	// Only the pod's own VPC: a peer's endpoint is not reachable through a peering.
	struct svc_key sk = { .net = net, .vip = p.dst, .proto = p.proto, .port = dport };
	struct svc_val *sv = bpf_map_lookup_elem(&svc_vips, &sk);
	if (!sv || !(sv->flags & SVC_F_ENDPOINT))
		return TC_ACT_SHOT;

	// The pod's default-network identity; a Port without one of this family
	// has no endpoint access.
	struct local_key lk = { .net = net, .ip = p.src };
	struct addr128 *fabp = bpf_map_lookup_elem(&fabric_of, &lk);
	if (!fabp) {
		count_ns_denied(net, NS_EP);
		return TC_ACT_SHOT;
	}
	struct addr128 fab = *fabp;

	// The endpoint is a door out of the VPC: a grouped pod needs a to:{cidr}
	// rule covering the endpoint address, like any other off-VPC egress.
	if (!ns_egress_ok(skb, net, p.is_v6, p.proto, p.src, p.dst)) {
		count_ns_denied(net, NS_EP);
		return TC_ACT_SHOT;
	}

	struct addr128 backend;
	__u16 tport;
	struct svc_fwd_key fk = { .net = net, .proto = p.proto, .cport = sport,
				  .client = p.src, .vip = p.dst, .vport = dport };
	struct svc_fwd_val *pin = bpf_map_lookup_elem(&svc_fwd, &fk);
	int record = !pin || svc_opens(skb, &p);
	if (pin && record && !pin_in_row(sv, pin))
		pin = NULL;
	if (pin) {
		backend = pin->backend;
		tport = pin->tport;
	} else {
		__u32 n = sv->n;
		if (!n) {
			count_ns_denied(net, NS_EP);
			return TC_ACT_SHOT;
		}
		if (n > SVC_MAX_BACKENDS)
			n = SVC_MAX_BACKENDS;
		__u16 hport = (sv->flags & SVC_F_AFFINITY) ? 0 : sport;
		__u32 idx = (__u32)(((__u64)svc_hash(&p, hport, dport) * n) >> 32);
		asm volatile("%0 &= %1" : "+r"(idx) : "i"(SVC_MAX_BACKENDS - 1));
		backend = sv->be[idx].ip;
		tport = sv->be[idx].port;
		struct svc_fwd_val fv = { .backend = backend, .tport = tport };
		bpf_map_update_elem(&svc_fwd, &fk, &fv, BPF_ANY);
	}
	if (record) {
		struct svc_rev_key rk = { .net = net, .proto = p.proto, .pad = SVC_REV_ENDPOINT, .cport = sport,
					  .backend = backend, .client = fab, .tport = tport };
		struct svc_rev_val rv = { .vip = p.dst, .vport = dport };
		bpf_map_update_elem(&svc_rev, &rk, &rv, BPF_ANY);
	}

	count_ns(net, skb->len, NS_EP, 0);
	if (p.is_v6) {
		struct addr128 osrc = p.src, odst = p.dst;
		nat_addr6(skb, p.proto, IP6_SADDR_OFF, &osrc, &fab);
		nat_addr6(skb, p.proto, IP6_DADDR_OFF, &odst, &backend);
		if (dport != tport)
			nat_port6(skb, p.proto, L4_DPORT_OFF6, dport, tport);
	} else {
		nat_addr(skb, p.proto, IP_SADDR_OFF, v4_of_128(&p.src), v4_of_128(&fab));
		nat_addr(skb, p.proto, IP_DADDR_OFF, v4_of_128(&p.dst), v4_of_128(&backend));
		if (dport != tport)
			nat_port(skb, p.proto, L4_DPORT_OFF, dport, tport);
	}

	int r = deliver_net0(skb, backend);
	if (r == TC_ACT_OK && HF_ARMED())
		bpf_tail_call(skb, &lb_prog, 2);
	return r;
}

// cozyplane_masquerade (lb_prog slot 10): the cluster-egress masquerade, reached
// from from_pod at the uplink for the packets masq_wanted accepts. A program of
// its own for the stack: from_pod has no room for a flow's keys and value.
SEC("tc")
int cozyplane_masquerade(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	int m = p.is_v6 ? masq_snat6(skb, &p) : masq_snat(skb, &p);
	return m == TC_ACT_OK ? uplink_hairpin(skb) : m;
}

SEC("tc")
int cozyplane_from_pod(struct __sk_buff *skb)
{
	// The veth is point-to-point: whatever MAC the pod addressed, the frame is the host's.
	if (skb->pkt_type == PACKET_OTHERHOST)
		bpf_skb_change_type(skb, PACKET_HOST);

	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return arp_answer(skb);

	__u32 ifindex = skb->ifindex;
	__u32 srcnet = 0, is_gw = 0;
	__u32 *sp = bpf_map_lookup_elem(&ports, &ifindex);
	if (sp) {
		srcnet = PORT_NET(*sp);
		is_gw = *sp & PORT_F_GATEWAY;
	}

	// At the uplink-egress attachment only: bpf cluster-egress masquerade
	// (#10). A kernel-forwarded pod packet leaving the cluster gets SNAT'd
	// here instead of by an iptables MASQUERADE rule. Everything else (node
	// traffic, geneve encap, floated egress with its public source) misses.
	if (ifindex == cfg(CFG_UPLINK_IFINDEX) && masq_wanted(skb, &p)) {
		bpf_tail_call(skb, &lb_prog, 10);
		return TC_ACT_SHOT; // a pod address must not leave the node
	}

	// A v6 VPC pod's reply to fe80::1 is the return half of the v6 fabric bridge:
	// un-NAT it and deliver on the default network. Tested before the link-scoped
	// bypass below because it is *unicast* to the gateway, whereas NDP is to the
	// solicited-node multicast — so the two never collide.
	struct addr128 gw6 = LINK_LOCAL_GW6;
	if (p.is_v6 && addr128_eq(&p.dst, &gw6))
		return bridge_reverse6(skb, &p, srcnet);

	// A self-dialled ServiceVIP's reply half answers to the hairpin loopback;
	// like fe80::1 above, checked before the link-scoped bypass.
	struct addr128 svclp6 = SVC_LOOPBACK6;
	if (p.is_v6 && addr128_eq(&p.dst, &svclp6))
		return svc_hairpin_reverse(skb, &p, srcnet);

	// v6 link-local / multicast (the pod resolving its on-link gateway via NDP,
	// router solicitations, …) is link-scoped: hand it to the kernel so the host
	// veth answers, never overlay-deliver it or subject it to isolation.
	if (p.is_v6 && v6_link_scoped(&p.dst))
		return TC_ACT_OK;

	// Source-address RPF (docs/security-groups.md § anti-spoof). A VPC pod's
	// SecurityGroup identity is keyed on its source IP (sg_members[{net,src}]),
	// so a pod forging a co-VPC neighbour's address would inherit that
	// neighbour's groups — on every path, since the destination node reads the
	// source's groups by this (spoofable) p.src too. Authenticate it here, at the
	// origin veth: the source must own the address it claims — locals[{srcnet,
	// p.src}] must resolve to THIS veth. A forged co-VPC IP maps to a different
	// veth (or nothing); drop it before it can influence any downstream
	// identity decision. Gateway legs are exempt (they forward off-VPC sources),
	// and from_router lets the target of a route forward from that route's
	// destination (docs/vpc-egress.md §3.4); it drops everything else.
	// Inline, no callee (from_pod's 496-byte frame; the 544 lesson); the drop
	// counts against the per-VPC sg_drops counter.
	if (srcnet && !is_gw) {
		struct endpoint *self = local_of(srcnet, p.src);
		if (!self || self->ifindex != ifindex) {
			bpf_tail_call(skb, &lb_prog, 8);
			__u64 *d = bpf_map_lookup_elem(&sg_drops, &srcnet);
			if (d)
				(*d)++;
			return TC_ACT_SHOT;
		}
	}

	// The destination's network, resolved within the source's scope: its own
	// CIDR or a peer's. Overlapping CIDRs in other VPCs are invisible here.
	// Family-agnostic — the addresses are already 128-bit map keys.
	__u32 dstnet = net_of(&networks, srcnet, p.dst);

	// VPC DNS: a pod's off-VPC query to the cluster DNS address is steered to
	// the node-local split-horizon resolver — checked before the floating/
	// gateway/isolation logic so every VPC pod (floating, gateway'd, or plain)
	// gets DNS the same way, and only when the destination resolved off-VPC,
	// so a tenant whose CIDR covers the service range shadows it (sovereignty).
	if (srcnet && !is_gw && !dstnet) {
		int d = dns_steer(skb, &p, srcnet);
		if (d != DNS_MISS)
			return d;
	}

	// LoadBalancer/NodePort reply (docs/lb-ingress.md): a backend — net-0 pod
	// or VPC pod — answering the external client whose flow from_uplink
	// DNAT'd. Checked before the floating/gateway/masquerade paths would
	// claim the reply (the client must see the LB IP: a floating backend's
	// own EIP SNAT or the node masquerade would rewrite it wrong). Pod-veth
	// attachment only, external destinations only (!dstnet); costs one LRU
	// miss on other off-net egress.
	if (!is_gw && !dstnet && ifindex != cfg(CFG_UPLINK_IFINDEX)) {
		int lr = lb_return(skb, &p, srcnet);
		if (lr != LB_MISS)
			return lr;
	}

	// NetworkPolicy, the from_pod half (docs/network-policy.md). Two duties,
	// both inline (from_pod hosts no BPF-to-BPF callee) with every key in
	// per-CPU scratch:
	//
	// 1. The UDP reply-pin: an outbound UDP query pins {pod, peer, ports}
	//    when this pod's ingress is isolated OR the responder's egress is —
	//    the reply is policy-checked for BOTH directions at this node's
	//    to_pod, and the pin sanctions both (upstream-stateful UDP, no
	//    cross-node state).
	// 2. The external-egress gate: pod-to-pod egress is enforced at the
	//    destination's to_pod, but an identity-less destination (off-
	//    cluster) has no to_pod anywhere — gate it here via the reserved-
	//    ANY pair rows and the np_cidr LPM. Node-destined egress is exempt
	//    (apiserver/kubelet plumbing — a documented deviation).
	//
	// Cost when idle: one hash lookup for TCP from a non-isolated pod, two
	// for UDP.
	if (!srcnet && !dstnet && ifindex != cfg(CFG_UPLINK_IFINDEX) &&
	    (p.proto == IPPROTO_TCP || p.proto == IPPROTO_UDP)) {
		struct np_ident_val *ni = bpf_map_lookup_elem(&np_ident, &p.src);
		int eg = ni && (ni->flags & NP_EG_ISOLATED);
		if (ni && (eg || p.proto == IPPROTO_UDP)) {
			struct np_ident_val *di = bpf_map_lookup_elem(&np_ident, &p.dst);
			int want_pin = 0, want_gate = 0;
			if (p.proto == IPPROTO_UDP) {
				want_pin = (ni->flags & NP_ING_ISOLATED) != 0;
				if (di && (di->flags & NP_EG_ISOLATED))
					want_pin = 1;
			}
			if (eg && !di) {
				if (!bpf_map_lookup_elem(&np_nodes, &p.dst))
					want_gate = 1;
			}
			__u32 zero = 0;
			struct np_scratch_val *s = NULL;
			if (want_pin || want_gate)
				s = bpf_map_lookup_elem(&np_scratch, &zero);
			__u32 l4off = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
			if (s && want_pin) {
				s->ck.pod = p.src;
				s->ck.peer = p.dst;
				bpf_skb_load_bytes(skb, l4off, &s->ck.pport, 2);
				bpf_skb_load_bytes(skb, l4off + 2, &s->ck.rport, 2);
				s->ck.proto = IPPROTO_UDP;
				s->ck.pad[0] = 0;
				s->ck.pad[1] = 0;
				s->ck.pad[2] = 0;
				__u8 one = 1;
				asm volatile("" ::: "memory");
				bpf_map_update_elem(&np_ct, &s->ck, &one, BPF_ANY);
			}
			if (s && want_gate) {
				// Gate new TCP connections and all UDP (sg_l4 semantics,
				// hand-rolled through scratch to keep this frame flat).
				int gate = 1;
				bpf_skb_load_bytes(skb, l4off + 2, &s->q.dport, 2);
				if (p.proto == IPPROTO_TCP) {
					s->q.pad[0] = 0;
					bpf_skb_load_bytes(skb, l4off + 13, &s->q.pad[0], 1);
					gate = (s->q.pad[0] & 0x02) && !(s->q.pad[0] & 0x10);
				}
				if (gate) {
					int ok = 0;
					s->ak.prefixlen = 160 + 16;
					s->ak.dst_id = NP_SRC_ANY; // empty to: admits external
					s->ak.src_id = ni->id;
					s->ak.dir = NP_DIR_EG;
					s->ak.proto = p.proto;
					s->ak.pad = 0;
					s->ak.port = s->q.dport;
					asm volatile("" ::: "memory");
					if (bpf_map_lookup_elem(&np_allow, &s->ak))
						ok = 1;
					if (!ok) {
						s->cd.prefixlen = 96 + 128;
						s->cd.dir = NP_DIR_EG;
						s->cd.proto = p.proto;
						s->cd.port = s->q.dport;
						s->cd.id = ni->id;
						s->cd.addr = p.dst;
						asm volatile("" ::: "memory");
						__u8 *v = bpf_map_lookup_elem(&np_cidr, &s->cd);
						if (v && *v)
							ok = 1;
						if (!ok) {
							s->cd.port = 0;
							asm volatile("" ::: "memory");
							v = bpf_map_lookup_elem(&np_cidr, &s->cd);
							if (v && *v)
								ok = 1;
						}
					}
					if (!ok) {
						// Inline drop count, key via scratch: from_pod
						// at 496 bytes affords neither count_np_drop's
						// frame (496+48 = 544 blew the 512 combined-
						// stack limit on 6.8) nor a new stack slot.
						s->cd.prefixlen = NP_DIR_EG;
						asm volatile("" ::: "memory");
						__u64 *d = bpf_map_lookup_elem(&np_drops, &s->cd.prefixlen);
						if (d)
							(*d)++;
						return TC_ACT_SHOT;
					}
				}
			}
		}
	}

	// The north-south bridge and floating IPs are v4-only today (v6 fabric IPs
	// and an NDP responder are later phases), so a v6 packet skips straight to
	// the family-agnostic overlay delivery below.
	if (!p.is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0)
			return TC_ACT_OK;
		// A VPC pod's reply to the gateway (169.254.1.1) is the return half of
		// the north-south bridge: un-NAT it and deliver on the default network.
		if (ip->daddr == bpf_htonl(LINK_LOCAL_GW))
			return bridge_reverse(skb, ip, srcnet);
		// A self-dialled ServiceVIP's reply half answers to the hairpin
		// loopback: restore vip -> client and re-deliver into the pod.
		if (ip->daddr == bpf_htonl(SVC_LOOPBACK))
			return svc_hairpin_reverse(skb, &p, srcnet);
	}

	// The route decision (docs/vpc-egress.md §3, §5.2): a VPC Port's off-VPC
	// or peered packet goes to vpc_egress, which SNATs it through a NAT gateway,
	// sends it out as the Port's FloatingIP, or drops it — or hands it back
	// marked RT_DONE for the east-west, peered and gateway-pod paths below.
	//
	// A handed-back packet reaches this branch again — every test before it is
	// a function of the packet alone — so this is where RT_DONE is cleared.
	if (srcnet && !is_gw && dstnet != srcnet) {
		__u32 m = skb->mark;
		if (!(m & RT_DONE)) {
			bpf_tail_call(skb, &lb_prog, 4);
			return TC_ACT_SHOT; // slot unpopulated: no route decision is possible
		}
		skb->mark = m & ~RT_DONE;
	}

	// Isolation: same-network or explicitly peered traffic only (egress side) —
	// except a VPC pod's off-net traffic, which goes to the VPC's egress
	// gateway when one exists. Fabric->VPC and unpeered cross-VPC still drop.
	if (!nets_allowed(srcnet, dstnet)) {
		if (!srcnet || dstnet)
			return TC_ACT_SHOT;
		// North-south egress (v2): a grouped pod's off-VPC egress to the gateway
		// is default-deny, opened by a to:{cidr} rule. DNS already returned via
		// dns_steer; a grouped pod's replies pass (SYN-gated inside). No
		// sg_drops bump here — from_pod is too stack-heavy to host the
		// count_sg_drop BPF-to-BPF call (the reason metering lives in to_pod).
		if (!ns_egress_ok(skb, srcnet, p.is_v6, p.proto, p.src, p.dst))
			return TC_ACT_SHOT;
		struct gw_entry *g = bpf_map_lookup_elem(&gateways, &srcnet);
		if (!g)
			return TC_ACT_SHOT; // closed island: no gateway for this VPC
		// The gateway door, outbound: this is the VPC's traffic leaving through
		// its own gateway, and the one crossing that is *declared* rather than
		// incidental. Counted here, at the branch, rather than at the gateway pod
		// — where it would already wear the platform's identity, not the tenant's
		// (docs/north-south.md §1).
		count_ns(srcnet, skb->len, NS_GW, 0);
		if (!g->node_ip) {
			struct endpoint *gl = local_of(srcnet, g->gw_ip);
			if (!gl)
				return TC_ACT_SHOT;
			return deliver_local(skb, gl);
		}
		// Remote gateway: encapsulate toward its node under the VPC's VNI;
		// from_overlay there hands the packet to the gateway's veth.
		return encap(skb, srcnet, g->node_ip, 0);
	}

	// The gateway door, inbound: the gateway pod handing traffic back to a tenant
	// in its own VPC — the return half of everything counted above (and the DNS
	// the gateway proxies). It is east-west by address, but it is the boundary by
	// meaning: every byte here came from, or is going to, outside the VPC.
	if (is_gw && srcnet && dstnet == srcnet)
		count_ns(srcnet, skb->len, NS_GW, 1);

	// ServiceVIP DNAT. VPC ServiceVIPs (net != 0) for VPC pods; and — once
	// kube-proxy is gone (KPR increment 3) — default-network (net 0) ClusterIPs
	// too, fed by cozyplane-kpr. The rewrite updates p.dst, so delivery below
	// carries on toward the backend; a miss leaves the packet untouched. Only
	// clients whose connect() socket-LB never rewrote (a bridge-bound VM guest,
	// a raw socket) still carry a VIP destination here — a socket-LB'd pod
	// already carries dst = backend, so the svc_vips lookup misses. Gateways
	// never DNAT (is_gw); skipped at the uplink-egress attachment (ifindex ==
	// uplink) — host ClusterIP is socket-LB'd, and the outgoing Geneve/egress
	// path should not pay a per-packet lookup.
	if (!is_gw && ifindex != cfg(CFG_UPLINK_IFINDEX) &&
	    svc_forward(skb, &p, srcnet, dstnet) == SVC_ENDPOINT) {
		bpf_tail_call(skb, &lb_prog, 7);
		return TC_ACT_SHOT; // slot unpopulated: an endpoint is never delivered un-NATed
	}

	// Same-node destination: redirect through the pod's veth egress (-> to_pod)
	// — VPC nets only. Default-network (net 0) traffic is delivered by the
	// kernel, as the model requires: a direct redirect would bypass netfilter,
	// and with it kube-proxy's conntrack — a ClusterIP reply from a same-node
	// backend then reaches the client still carrying the backend's source,
	// never un-DNAT'd, and the client's socket discards it. (Latent since M0;
	// surfaced whenever the scheduler co-located a client with its coredns.)
	if (dstnet) {
		struct endpoint *l = local_of(dstnet, p.dst);
		if (l) {
			// A gateway forwarding into its VPC may carry an off-VPC source
			// (the internet's reply); mark it so the destination's anti-spoof
			// admits it.
			if (is_gw)
				skb->mark = GW_MARK;
			return deliver_local(skb, l);
		}
	}

	// Remote destination in the same network (or a peer): encapsulate. Stamp a
	// grouped source pod's net so the receiver trusts it across a peering.
	// srcnet is the source node's own view (the veth's `ports` entry).
	__u32 *node_ip = remote_of(dstnet, p.dst);
	if (node_ip) {
		int grouped = 0;
		if (srcnet && !is_gw) {
			struct local_key sk = { .net = srcnet, .ip = p.src };
			if (bpf_map_lookup_elem(&sg_members, &sk))
				grouped = 1;
		}
		// Node-originated to a REMOTE POD (a hostNetwork pod resolving
		// cluster DNS via socket-LB is exactly this): the one node-origin
		// path that never reaches a host-stack fall-through, because this
		// encap consumes it. Hand it to the host firewall's egress program
		// (docs/host-firewall.md) — a tail call costs from_pod no stack (the
		// 544 lesson) and it performs the encap itself on admit. An
		// unpopulated slot falls through to the inline encap below.
		if (!srcnet && HF_ARMED() &&
		    (p.proto == IPPROTO_TCP || p.proto == IPPROTO_UDP) &&
		    bpf_map_lookup_elem(&hf_self, &p.src) &&
		    !bpf_map_lookup_elem(&np_nodes, &p.dst))
			bpf_tail_call(skb, &lb_prog, 3);
		return encap_sg(skb, dstnet, *node_ip, is_gw, srcnet, grouped);
	}

	// A default-network pod addressing a *node* (its reply to a hostNetwork
	// client, or a dial to a node service): encapsulate it to that node over the
	// overlay so the underlay only ever carries node source IPs. The kernel path
	// below would emit it with the pod's source, which a spoof-guarding fabric
	// (OCI) drops — black-holing every cross-node node<->pod flow. Gated to the
	// pod-veth attachment: at the uplink egress this hook also sees the Geneve
	// *outer* (node->node) frames, and encapsulating those would loop forever.
	// Default network only (srcnet==0): a VPC pod reaching the host is isolated.
	if (!srcnet && ifindex != cfg(CFG_UPLINK_IFINDEX)) {
		__u32 *nnode = node_remote_of(p.dst);
		if (nnode)
			return encap(skb, 0, *nnode, 0);
	}

	// Same-node north-south: a default-network packet to a local VPC pod's
	// fabric IP. Redirect into the pod's veth (to_pod does the DNAT), bypassing
	// the kernel FORWARD chain so no netfilter accept rule is needed. Fabric IPs
	// are v4-only, so a v6 packet always misses here and falls to the kernel.
	struct bridge_ep *be = bridge_of(p.dst);
	if (be) {
		struct endpoint *l = local_of(be->net, be->vpc_ip);
		if (l) {
			skb->mark |= NS_MARK; // pod-originated north-south -> subject to SG
			return deliver_local(skb, l);
		}
	}

	// Off-cluster / node: the kernel handles it — after the host firewall
	// (docs/host-firewall.md). Same-node pod→node ends here; at the uplink
	// egress the same tail call carries node-originated traffic, whose UDP
	// pins its reply inside hf_ingress. A tail call costs from_pod no stack.
	if (HF_ARMED())
		bpf_tail_call(skb, &lb_prog, 2);
	return uplink_hairpin(skb);
}

// to_pod_routed delivers a packet of a route to a Port (docs/vpc-egress.md §3.4).
// Toward the target (RT_HOP) the sender's groups have already judged it. From the
// target (RT_FWD) it comes from outside the VPC, so the destination's groups judge
// it like any other north-south source: only a from:{cidr} rule admits it. TCP is
// SYN-gated and a grouped pod gets no fragments, as on a floating IP.
static __always_inline int to_pod_routed(struct __sk_buff *skb, struct pkt *p, __u32 routed)
{
	__u32 ifindex = skb->ifindex;
	__u32 *dp = bpf_map_lookup_elem(&ports, &ifindex);
	__u32 net = dp ? PORT_NET(*dp) : 0;
	if (!net)
		return TC_ACT_SHOT;
	if (routed & RT_FWD) {
		if (rt_frag_grouped(skb, p, net, p->dst)) {
			count_sg_drop(net);
			return TC_ACT_SHOT;
		}
		__u16 dport;
		__u32 l4off = p->is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
		if (sg_l4(skb, p->proto, l4off, &dport) &&
		    !ns_sg_admit(net, p->dst, p->src, p->proto, dport)) {
			count_sg_drop(net);
			return TC_ACT_SHOT;
		}
	}
	count_dir(net, skb->len, 1);
	return TC_ACT_OK;
}

// cozyplane_to_pod: destination-side hook (pod ingress). Every delivery path
// leaves via the destination veth, so this runs for same-node, cross-node, and
// node->pod traffic alike — the placement-independent point for ingress policy.
SEC("tc")
int cozyplane_to_pod(struct __sk_buff *skb)
{
	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_OK;

	// A packet of a route to a Port (docs/vpc-egress.md §3.4). Its outside
	// address must meet none of the lookups below: a floating IP or a fabric IP
	// may well equal it.
	__u32 routed = skb->mark & (RT_HOP | RT_FWD);
	if (routed)
		return to_pod_routed(skb, &p, routed);

	// The split-horizon resolver's DNS reply re-enters the pod here; un-NAT it
	// before the bridge below would masquerade it to the gateway address.
	int dr = dns_return(skb, &p);
	if (dr != DNS_MISS)
		return dr;

	// The north-south bridge and floating IPs are v4-only today; a v6 packet
	// goes straight to the family-agnostic isolation check below.
	if (!p.is_v6) {
		struct iphdr *ip;
		if (parse_ipv4(skb, &ip) < 0)
			return TC_ACT_OK;
		// The forward half of the north-south bridge: a packet whose destination
		// is a fabric IP (routed here by the pod's /32) is DNATed to the VPC IP
		// and its client masqueraded to the gateway, then delivered — no
		// isolation check (this IS the sanctioned north-south path). Fabric IPs
		// are unique, so the lookup is unambiguous under overlapping VPC CIDRs.
		struct bridge_ep *be = bridge_of(p.dst);
		if (be) {
			// A VPCEndpoint reply is addressed to the fabric IP too.
			int er = ep_return(skb, &p, be);
			if (er != SVC_MISS)
				return er;
			if (parse_ipv4(skb, &ip) < 0)
				return TC_ACT_OK;
			return bridge_forward(skb, ip, be->net, be->vpc_ip);
		}

		// A floating IP: DNAT public->VPC, preserving the external client's
		// source. Also sanctioned north-south (no isolation check follows).
		struct bridge_ep *fe = float_of(p.dst);
		if (fe)
			return floating_forward(skb, ip, fe->net, fe->vpc_ip);

		// A masqueraded reply already carries the gateway source; allow it.
		if (ip->saddr == bpf_htonl(LINK_LOCAL_GW))
			return TC_ACT_OK;
		// The forward half of a hairpinned ServiceVIP self-dial carries the
		// loopback source (from_pod SNAT'd it); it never leaves the veth.
		if (ip->saddr == bpf_htonl(SVC_LOOPBACK))
			return TC_ACT_OK;
	}

	// The forward half of the v6 fabric bridge: destination is a v6 fabric IP ->
	// DNAT to the VPC IP and masquerade the client to fe80::1, then deliver. No
	// isolation check (this IS the sanctioned north-south path). Same bridges map
	// as v4, keyed by the 128-bit address, so a v6 fabric IP resolves here.
	if (p.is_v6) {
		// A v6 floating IP: stateless DNAT public->VPC, client preserved.
		struct bridge_ep *fe6 = float_of(p.dst);
		if (fe6)
			return floating_forward6(skb, &p, fe6->net, fe6->vpc_ip);
		struct bridge_ep *be = bridge_of(p.dst);
		if (be) {
			int er = ep_return(skb, &p, be);
			if (er != SVC_MISS)
				return er;
			return bridge_forward6(skb, &p, be->net, be->vpc_ip);
		}
	}

	// v6 link-local / multicast reaching the pod (an NA from its on-link gateway,
	// router advertisements, …) is link-scoped; admit it without isolation.
	if (p.is_v6 && v6_link_scoped(&p.src))
		return TC_ACT_OK;

	__u32 ifindex = skb->ifindex;
	__u32 dstnet = 0;
	__u32 *dp = bpf_map_lookup_elem(&ports, &ifindex);
	if (dp)
		dstnet = PORT_NET(*dp);

	// A ServiceVIP backend's reply re-enters the client here: restore
	// backend:tport -> vip:vport. A hit is sanctioned — the forward direction
	// was admitted at the client's from_pod (same net or peered).
	int sr = svc_return(skb, &p, dstnet);
	if (sr != SVC_MISS)
		return sr;

	// Recover the source's network from the destination's scope (symmetric to
	// from_pod): its own CIDR or a peer's under this pod's network.
	__u32 srcnet = net_of(&networks, dstnet, p.src);

	// Isolation: same-network or explicitly peered traffic only (ingress side).
	// The exception is gateway-forwarded traffic into a VPC pod: its source is
	// off-VPC (the internet, cluster DNS) so srcnet is 0, but it carries the
	// in-kernel gateway mark that tenants cannot forge.
	if (!nets_allowed(srcnet, dstnet)) {
		// A second exception: an LB/NodePort flow into a VPC-pod backend
		// (docs/lb-ingress.md) — external source, tenant destination, pinned
		// by from_uplink's lb_ingress in svc_rev (net-0-keyed; this node by
		// construction). SecurityGroups were enforced at the DNAT point, so a
		// hit is fully sanctioned, like the bridge/floating paths (return
		// delivered — the SG block below gates east-west, not this). Only
		// isolation-failing packets pay the lookup.
		if (srcnet == 0 && dstnet != 0 &&
		    (p.proto == IPPROTO_TCP || p.proto == IPPROTO_UDP)) {
			__u16 sp2, dp2;
			if ((p.is_v6 ? l4_ports6(skb, &sp2, &dp2)
				     : l4_ports(skb, &sp2, &dp2)) == 0) {
				struct svc_rev_key lrk = { .net = 0, .proto = p.proto,
							   .cport = sp2, .backend = p.dst,
							   .client = p.src, .tport = dp2 };
				struct svc_rev_val *lrv = bpf_map_lookup_elem(&svc_rev, &lrk);
				if (lrv && lrv->lb)
					return TC_ACT_OK;
			}
		}
		if (!(srcnet == 0 && dstnet != 0 && skb->mark == GW_MARK))
			return TC_ACT_SHOT;
	}

	// Security-group ingress (destination-side, #7). Only genuine intra-VPC /
	// peered pod-to-pod traffic is gated: gateway-forwarded ingress (GW_MARK —
	// internet/DNS replies) is north-south and stateful-reply territory, left
	// alone. A same-VPC peered source's groups come from its own net
	// (sg_members[{srcnet, src}]); a peer with no admitting rule still misses and
	// is dropped once the destination is grouped (AWS-shaped default-deny).
	//
	// SG_OK means from_overlay already enforced this cross-node packet
	// with the source net from the Geneve TLV — skip the inferred net here
	// rather than re-check it.
	//
	// A VPC pod acting as its net's gateway transits off-VPC egress: the packet
	// arrives on the gateway's veth (dstnet is the gateway's net) but its
	// destination is *not* a VPC address (the internet/cluster). That is
	// north-south egress, gated at the true source's from_pod by ns_egress_ok —
	// it must not be re-gated as east-west here, or sg_egress_admit would drop
	// every grouped source (the off-VPC dst is ungrouped) and break all TCP/UDP
	// north-south egress. A normal east-west delivery always has an in-VPC dst.
	int ns_transit = net_of(&networks, dstnet, p.dst) == 0;
	if (dstnet && !ns_transit && !(skb->mark & (GW_MARK | SG_OK))) {
		__u16 dport;
		__u32 l4off = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
		if (sg_l4(skb, p.proto, l4off, &dport)) {
			// The source's groups live under its own net (the peer's VNI across
			// a peering). A flow is delivered only if the destination's ingress
			// and the source's egress both admit it.
			struct sg_query q = {
				.dst = { .net = dstnet, .ip = p.dst },
				.src = { .net = srcnet, .ip = p.src },
				.dport = dport,
				.proto = p.proto,
			};
			if (!sg_admit(&q) || !sg_egress_admit(&q)) {
				count_sg_drop(dstnet);
				return TC_ACT_SHOT;
			}
		}
	}

	// NetworkPolicy ingress at net 0 (docs/network-policy.md): the same
	// destination-side gate SecurityGroups use, on the default network's own
	// maps. Everything delivered into a net-0 pod passes here — same-node
	// redirects, decapsulated cross-node traffic (kernel-routed onto the
	// veth), LB/NodePort deliveries post-DNAT with the client source
	// preserved. Sanctioned replies returned earlier (svc_return). TCP is
	// SYN-gated; an admitted UDP flow's reply enters via the np_ct pin its
	// egress wrote; node-origin plumbing is exempt inside np_ingress.
	if (!dstnet) {
		__u16 dport;
		__u32 l4off = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
		if (sg_l4(skb, p.proto, l4off, &dport)) {
			__u32 zero = 0;
			struct np_scratch_val *s = bpf_map_lookup_elem(&np_scratch, &zero);
			if (!s)
				return TC_ACT_SHOT; // unreachable (ARRAY); fail closed
			s->q.src = p.src;
			s->q.dst = p.dst;
			s->q.proto = p.proto;
			s->q.dport = dport;
			s->q.sport = 0;
			if (p.proto == IPPROTO_UDP)
				bpf_skb_load_bytes(skb, l4off, &s->q.sport, 2);
			asm volatile("" ::: "memory");
			if (!np_ingress(s)) {
				count_np_drop(NP_DIR_IN);
				return TC_ACT_SHOT;
			}
			if (!np_egress(s)) {
				count_np_drop(NP_DIR_EG);
				return TC_ACT_SHOT;
			}
			// Node-originated UDP into a local pod: its only datapath
			// crossing is this delivery, so the host firewall's reply-pin
			// is written here (self-sourced only, inside the callee).
			if (p.proto == IPPROTO_UDP && HF_ARMED())
				hf_pin_local(s);
		}
	}

	// Meter admitted east-west traffic (#2), both directions from this one
	// placement-independent delivery hook: rx for the destination's net, tx
	// for the source's (same net intra-VPC, the peer's across a peering). A
	// VPC pod's own from_pod is too stack-heavy to host a BPF-to-BPF call, so
	// all east-west metering happens here. North-south (bridge/floating) and
	// ServiceVIP replies return earlier and aren't metered yet.
	count_dir(srcnet, skb->len, 0);
	count_dir(dstnet, skb->len, 1);

	return TC_ACT_OK;
}

// cozyplane_from_overlay: attached at the ingress of the Geneve device, where
// packets arrive already decapsulated but with the tunnel key still readable.
// For VPC traffic it *is* the delivery step: the kernel cannot route two
// overlapping VPC IPs, so we demux by the tunnel VNI and redirect into the
// matching local pod (or the local gateway). Default-network traffic
// (tunnel VNI = the configured default) is left to the kernel — the fabric
// bridge and default pods keep their unique-IP routing.
SEC("tc")
int cozyplane_from_overlay(struct __sk_buff *skb)
{
	struct bpf_tunnel_key tk;
	if (bpf_skb_get_tunnel_key(skb, &tk, sizeof(tk), 0) < 0)
		return TC_ACT_OK;

	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_OK;

	__u32 gw = tk.tunnel_id & TUN_F_GATEWAY;
	__u32 vni = (__u32)tk.tunnel_id & ~TUN_F_GATEWAY;
	if (vni == cfg(CFG_VNI)) {
		// etp: Cluster DSR (docs/lb-ingress.md): the ingress node DNAT'd an
		// LB/NodePort flow to a backend on THIS node and stamped the frontend
		// identity. Checked before the bridge below — a bridged fabric dst
		// with the option must take the DSR pin, not the masquerading bridge.
		// One get_tunnel_opt on net-0 decaps only; east-west VPC traffic
		// never pays it.
		// The gateway bit means nothing else on this net: it marks the reply
		// of a flow this node forwarded to a backend's node.
		struct lb_geneve_opt lopt;
		if (gw || (bpf_skb_get_tunnel_opt(skb, (void *)&lopt, sizeof(lopt)) >= (int)sizeof(lopt) &&
		    lopt.opt_class == bpf_htons(SG_OPT_CLASS) && lopt.type == LB_OPT_TYPE)) {
			bpf_tail_call(skb, &lb_prog, 1);
			return TC_ACT_SHOT; // slot unpopulated: no correct delivery exists
		}
		// Default network: a local VPC pod's fabric IP goes to its veth (to_pod DNATs).
		struct bridge_ep *be = bridge_of(p.dst);
		if (be) {
			struct endpoint *l = local_of(be->net, be->vpc_ip);
			if (l) {
				skb->mark |= NS_MARK; // pod-originated north-south -> subject to SG
				return deliver_local(skb, l);
			}
		}
		// A local default-network pod, unless a kube-proxy needs the kernel path.
		if (cfg(CFG_NET0_DIRECT)) {
			struct endpoint *l0 = local_of(0, p.dst);
			if (l0)
				return deliver_resolved(skb, l0, &p.dst);
		}
		// Handed to the kernel. Cross-node pod→node (the node_remotes
		// encap) exits here — if it is addressed to this node itself, the
		// host firewall gets it first (docs/host-firewall.md).
		if (HF_ARMED())
			bpf_tail_call(skb, &lb_prog, 2);
		return TC_ACT_OK;
	}

	// A packet of a route to a Port, marked in the inner MAC by encap_rt.
	__u8 dmac[6];
	if (bpf_skb_load_bytes(skb, 0, dmac, sizeof(dmac)) == 0 && !gw &&
	    dmac[0] == 0x02 && dmac[1] == 0xcf && (dmac[2] == RT_DMAC_HOP || dmac[2] == RT_DMAC_FWD)) {
		struct local_key to = { .net = vni, .ip = p.dst };
		__u32 table = 0, mark = RT_FWD;
		if (dmac[2] == RT_DMAC_HOP) {
			table = (__u32)dmac[3] << 16 | (__u32)dmac[4] << 8 | dmac[5];
			struct lpm_key rk = { .prefixlen = LPM_FULL, .scope_net = table, .addr = p.dst };
			struct addr128 *hop = bpf_map_lookup_elem(&rt_port, &rk);
			if (!hop)
				return TC_ACT_SHOT;
			to.ip = *hop;
			mark = RT_HOP;
		}
		struct endpoint *rep = bpf_map_lookup_elem(&locals, &to);
		if (rep) {
			skb->mark |= mark;
			return deliver_local(skb, rep);
		}
		// Moved to another node by a live migration.
		__u32 *moved = bpf_map_lookup_elem(&migrate_fwd, &to);
		if (moved)
			return encap_rt(skb, vni, *moved, dmac[2], table);
		return TC_ACT_SHOT;
	}

	// A local pod in this VPC (intra-VPC, peered, or a gateway->tenant reply).
	// The lookup is 128-bit, so a v6 VPC pod is delivered exactly like a v4 one.
	struct endpoint *ep = local_of(vni, p.dst);
	if (ep) {
		if (gw) {
			skb->mark = GW_MARK;
		} else {
			// A grouped source's node stamped its net in a Geneve option.
			// Enforce here, the only place the tunnel metadata is readable,
			// and mark it done so to_pod won't re-check with an inferred net.
			// An ungrouped source carries no option and falls through to
			// to_pod.
			struct sg_geneve_opt_v1 opt;
			int ol = bpf_skb_get_tunnel_opt(skb, (void *)&opt, sizeof(opt));
			if (ol >= (int)sizeof(struct sg_geneve_opt) && opt.opt_class == bpf_htons(SG_OPT_CLASS) &&
			    (opt.type == SG_OPT_TYPE || opt.type == SG_OPT_TYPE_V1)) {
				__u16 dport;
				__u32 l4off = p.is_v6 ? (ETH_HLEN + 40) : (ETH_HLEN + 20);
				if (sg_l4(skb, p.proto, l4off, &dport)) {
					struct sg_query q = {
						.dst = { .net = vni, .ip = p.dst },
						.src = { .net = opt.src_net, .ip = p.src },
						.dport = dport,
						.proto = p.proto,
					};
					if (!sg_admit(&q) || !sg_egress_admit(&q)) {
						count_sg_drop(vni);
						return TC_ACT_SHOT;
					}
				}
				skb->mark |= SG_OK;
			}
		}
		return deliver_local(skb, ep);
	}

	// A NAT gateway reply (or an ICMP error about a NATed flow), forwarded
	// here by the node that received it because this node holds the block
	// (docs/vpc-egress.md §4.4). Same reverse path as from_uplink's.
	{
		struct nat_addr_val *na = bpf_map_lookup_elem(&nat_addrs, &p.dst);
		if (na && na->net == vni) {
			bpf_tail_call(skb, &lb_prog, 6);
			return TC_ACT_SHOT;
		}
	}

	// Inbound to a floating IP, forwarded here by the node that announced it
	// (docs/floating-ha.md): the destination is still the PUBLIC address, so
	// local_of missed above — `locals` is keyed by VPC IP. Resolve it through
	// `floating` and hand it to the pod's veth, where to_pod's floating_forward
	// DNATs public->VPC and applies the north-south SG gate, exactly as it does
	// for a packet that arrived on this node's own uplink.
	//
	// This MUST come before the gateway lookup below: a public destination is
	// not a local pod, so it would otherwise fall into `gateways` and be
	// delivered into this VPC's gateway pod — a mis-delivery, not a drop. It
	// must equally come AFTER the SG-TLV block above: a floating packet carries
	// no identity option (its source is an external client, not a group member)
	// and must not be judged as east-west traffic.
	struct bridge_ep *fe = float_of(p.dst);
	if (fe && fe->net == vni) {
		struct endpoint *fep = local_of(fe->net, fe->vpc_ip);
		if (fep)
			return deliver_local(skb, fep);
	}

	// Not a local pod: tenant->outside traffic for a gateway hosted here.
	struct gw_entry *g = bpf_map_lookup_elem(&gateways, &vni);
	if (g && !g->node_ip) {
		struct endpoint *gep = local_of(vni, g->gw_ip);
		if (gep)
			return deliver_local(skb, gep);
	}

	// Migration forwarding (stage 2): this was the source node of a VM that
	// has moved. A remote node with a stale `remotes` entry still delivered
	// here; re-encapsulate to the target so nothing drops during the cutover
	// window. The target hosts the VM locally, so there is no loop.
	struct local_key mk = { .net = vni, .ip = p.dst };
	__u32 *tgt = bpf_map_lookup_elem(&migrate_fwd, &mk);
	if (tgt)
		return encap(skb, vni, *tgt, 0);

	return TC_ACT_OK;
}

// cozyplane_to_overlay keys host-routed packets for remote default-network pods (Geneve egress).
SEC("tc")
int cozyplane_to_overlay(struct __sk_buff *skb)
{
	struct bpf_tunnel_key tk;
	if (bpf_skb_get_tunnel_key(skb, &tk, sizeof(tk), 0) == 0)
		return TC_ACT_OK; // keyed by an encap redirect already

	struct pkt p;
	if (parse_ip(skb, &p) < 0)
		return TC_ACT_SHOT;
	__u32 *node_ip = remote_of(0, p.dst);
	if (!node_ip)
		return TC_ACT_SHOT;
	__u8 macs[12] = OVERLAY_HOST_MACS;
	if (bpf_skb_store_bytes(skb, 0, macs, sizeof(macs), 0) < 0)
		return TC_ACT_SHOT;
	// The host firewall's egress program does the encap itself on admit.
	if (HF_ARMED() && (p.proto == IPPROTO_TCP || p.proto == IPPROTO_UDP) &&
	    bpf_map_lookup_elem(&hf_self, &p.src))
		bpf_tail_call(skb, &lb_prog, 3);

	struct bpf_tunnel_key key = {};
	key.tunnel_id = cfg(CFG_VNI);
	key.remote_ipv4 = *node_ip;
	if (bpf_skb_set_tunnel_key(skb, &key, sizeof(key), BPF_F_ZERO_CSUM_TX) < 0)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

// cozyplane_from_uplink: attached at the node uplink's ingress. It is the only
// entry point for off-cluster ingress, and it DELIVERS — it does not attract.
//
// Cozyplane no longer announces anything (docs/north-south.md, tenet 3): making
// the fabric hand an external address to some node is the platform's job — a CCM
// assigning it to a VNIC, MetalLB, a static route, an address configured on a
// node. What used to be here (an ARP/NDP responder and a gratuitous-ARP emitter,
// elected per address) was MetalLB's L2 mode reimplemented inside a CNI.
//
// Because this hook sits at tc ingress — BEFORE the kernel's routing decision —
// delivery works however the address was attracted, and to whichever node. A
// packet for a floating IP is redirected into the target pod's veth when the pod
// is local and encapsulated to the pod's node when it is not; a reply to a VPC's
// NAT address is un-NAT'd here or forwarded to the node holding the flow. to_pod
// does the public->VPC DNAT (source-preserving) at the far end either way.
// Everything else — overlay traffic, node traffic — is left to the kernel
// untouched, at the cost of one hash lookup.
SEC("tc")
int cozyplane_from_uplink(struct __sk_buff *skb)
{
	// A frame addressed to another host's MAC is not ours. An L2 fabric that
	// floods (an OCI VLAN does) hands every node the frames for an address
	// another node attracts; handling them would deliver one copy per node.
	// GATEWAY_MAC marks the node's own frame, turned back by uplink_hairpin.
	if (skb->pkt_type == PACKET_OTHERHOST) {
		void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
		struct ethhdr *eth = data;
		__u8 gw[6] = GATEWAY_MAC;
		if ((void *)(eth + 1) > end || __builtin_memcmp(eth->h_dest, gw, sizeof(gw)))
			return TC_ACT_OK;
		bpf_skb_change_type(skb, PACKET_HOST);
	}

	struct iphdr *ip;
	if (parse_ipv4(skb, &ip) < 0) {
		// v6 inbound to a floating address: deliver to the local pod like the
		// v4 path below (to_pod on its veth does the public->VPC DNAT).
		struct pkt p6;
		if (parse_ip(skb, &p6) == 0 && p6.is_v6) {
			int m6 = masq_reverse6(skb, &p6);
			if (m6 != MASQ_MISS)
				return m6;
			// A packet to a v6 NAT gateway address (docs/vpc-egress.md §4.4).
			if (bpf_map_lookup_elem(&nat_addrs, &p6.dst)) {
				bpf_tail_call(skb, &lb_prog, 6);
				return TC_ACT_SHOT;
			}
			struct bridge_ep *fe6 = float_of(p6.dst);
			if (fe6) {
				struct endpoint *l6 = local_of(fe6->net, fe6->vpc_ip);
				if (l6)
					return deliver_local(skb, l6);
				// Host is elsewhere: forward over the overlay (v4 arm above).
				__u32 *n6 = remote_of(fe6->net, fe6->vpc_ip);
				if (n6)
					return encap(skb, fe6->net, *n6, 0);
			}
		}
		// v6 exits here without the v4 path's LB tail call below — but
		// host-destined v6 (external clients; pod→node v6 rides the
		// overlay now that node_remotes is dual-family) still owes the
		// host firewall a look (docs/host-firewall.md).
		if (HF_ARMED())
			bpf_tail_call(skb, &lb_prog, 2);
		return TC_ACT_OK;
	}

	// Un-SNAT replies to bpf-masqueraded cluster egress (#10) before netfilter
	// sees them: the kernel's conntrack watched the pod-sourced flow leave, so
	// the restored reply matches ESTABLISHED and routes to the pod normally.
	struct pkt mp;
	if (parse_ip(skb, &mp) == 0 && !mp.is_v6) {
		int m = masq_reverse(skb, &mp);
		if (m != MASQ_MISS)
			return m;
	}

	struct addr128 d128;
	v4_to_128(&d128, ip->daddr);

	// A packet to a NAT gateway address — a reply, or an ICMP error about a
	// NATed flow (docs/vpc-egress.md §4.4, §4.5): reversed here or forwarded
	// to the node holding the flow, in a tail-called program.
	if (bpf_map_lookup_elem(&nat_addrs, &d128)) {
		bpf_tail_call(skb, &lb_prog, 6);
		return TC_ACT_SHOT;
	}

	struct bridge_ep *fe = float_of(d128);
	if (fe) {
		struct endpoint *l = local_of(fe->net, fe->vpc_ip);
		if (l)
			return deliver_local(skb, l);
		// The pod lives elsewhere: we attracted the address, another node
		// delivers it. `floating` gave us the pod's {net, VPC IP} — exactly
		// the key `remotes` is fed with per-pod — so the host is one lookup
		// away. Encapsulate verbatim (public dst and client src intact) and
		// let from_overlay hand it to the pod's veth, where to_pod DNATs it
		// like any other floating packet. The reply does NOT come back
		// through here: the host SNATs it to the public address and sends it
		// straight to the client (docs/floating-ha.md).
		__u32 *node_ip = remote_of(fe->net, fe->vpc_ip);
		if (node_ip)
			return encap(skb, fe->net, *node_ip, 0);
		return TC_ACT_OK; // no live target anywhere: leave it to the kernel
	}

	// LoadBalancer/NodePort ingress (docs/lb-ingress.md): dst may be a
	// Service LB IP or this node's address on a NodePort — a tail call into
	// its own program (fresh stack + budget; see lb_prog). Falls through to
	// TC_ACT_OK when the agent hasn't populated the slot. An LB miss chains
	// into the host firewall from inside lb_ingress; if the LB slot itself
	// is unpopulated, run the firewall from here.
	bpf_tail_call(skb, &lb_prog, 0);
	if (HF_ARMED())
		bpf_tail_call(skb, &lb_prog, 2);
	return TC_ACT_OK;
}
