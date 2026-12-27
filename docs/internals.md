# cozyplane internals

How cozyplane works **as built today** (the default network + basic VPCs), and
how the code is organized. For the broader architecture this is converging
toward, read [design.md](design.md); where this doc and the design disagree, this
doc describes reality.

## 1. The model in one paragraph

Every pod interface belongs to a **network**, identified by a small integer
*network id*. The default/system network is id `0`. Each `VPC` gets a unique id
(≥100, also used as the Geneve VNI). All inter-node traffic rides a single
per-node Geneve device; the datapath encapsulates a packet only when its
destination is on another node, and drops it when source and destination
networks differ (unless a `VPCPeering` explicitly connects the two). Services
are not cozyplane's job — kube-proxy or Cilium-KPR handles them, unchanged.

**VPC CIDRs may overlap freely** — two tenants can both use `10.0.0.0/24`, even
the cluster pod CIDR. Everything a tenant addresses is keyed by **(network id,
IP)**, never by IP alone: the `locals`, `remotes`, and `networks` maps carry a
network scope, and cross-node overlay traffic is decapsulated and delivered by
an eBPF program that demuxes on the Geneve VNI (the kernel cannot route two
identical VPC IPs). The default/system network keeps unique cluster-pod-CIDR
addresses and stays on the kernel-routed path, so only genuine VPC overlay
traffic takes the eBPF delivery path. The one rule overlap carries: two VPCs
with overlapping CIDRs cannot **peer** (peered traffic is routed natively, so a
shared address would be ambiguous).

## 2. Components

```
            ┌──────────────── control plane ────────────────┐
            │  sdn-controller        VPC/Port API (CRDs)     │
            │  (assigns VPC VNIs)    group sdn.cozystack.io   │
            └───────▲────────────────────▲───────────────────┘
                    │ watch VPCs          │ get VPC / claim Port
        ┌───────────┴──────────┐   ┌──────┴───────────┐
        │ cozyplane-agent (DS) │   │ cozyplane (CNI)  │
        │ per node, hostNet,   │   │ per pod ADD/DEL, │
        │ privileged           │   │ host-side binary │
        └───────────┬──────────┘   └──────┬───────────┘
                    │ load/pin eBPF,       │ veth + IPAM,
                    │ Geneve, maps,        │ writes ports map,
                    │ FORWARD rule         │ attaches program
                    └──────────┬───────────┘
                          eBPF datapath (bpf/overlay.c)
```

- **`cozyplane-agent`** (`cmd/agent`, DaemonSet, `hostNetwork`, privileged). Owns
  the node datapath: loads and pins the eBPF objects, creates the Geneve device,
  sets sysctls and the FORWARD rule, attaches the classifier to the uplink, and
  publishes node state + a kubeconfig for the plugin. It then *watches* the API
  and keeps the maps in sync: `Node` → remote pod CIDRs, `VPC` → the networks
  map, `Port` → remote VPC pod /32s, `VPCPeering` → the peers map. It depends
  only on the **core** API for the default network, so it can bootstrap before
  the VPC API exists.
- **`cozyplane` CNI plugin** (`cmd/cni`, invoked by kubelet per pod). Sets up the
  pod's veth, allocates the IP, programs the per-veth network id, and attaches
  the classifier. Two paths: default (host-local IPAM) and VPC (claim a `Port`).
- **`sdn-controller`** (`cmd/sdn-controller`, controller-runtime Deployment).
  Assigns each `VPC` a unique network id (VNI) and marks it `Ready`; reaps
  `Port`s on `VPCBinding` deletion; surfaces `VPCPeering` matched/ready status;
  realizes a `VPCGateway` — for one with a pool, entirely in eBPF (no pod); only a
  pool-less `nat.enabled` gateway still gets a per-VPC gateway Deployment.
- **`cozyplane-gateway`** (`cmd/gateway`, one privileged pod per egress-enabled
  VPC). A default-network pod with a gateway-attached second leg; forwards the
  VPC's off-net traffic (masqueraded) under a default-deny filter — internet
  passes, cluster-internal CIDRs drop — and proxies cluster DNS (:53) through
  its own sockets so ClusterIP translation applies.
- **API** (`api/sdn`, group `sdn.cozystack.io/v1alpha1`): `VPC`, `VPCBinding`,
  `VPCPeering`, `Port`. Served as **CRDs** (`config/crd/`) or by the aggregated
  API server (`pkg/apiserver`, `cmd/apiserver`) — a transparent swap because the
  group/version/kind and generated clients are identical.

## 3. The eBPF datapath

One C file, `bpf/overlay.c`, compiled with CO-RE via `bpf2go`. It defines four
maps and one program.

### Maps

| Map | Type | Key → Value | Written by |
|-----|------|-------------|-----------|
| `remotes` | LPM trie | {scope net, dst IP/CIDR} → remote node IP | agent (Nodes + Ports) |
| `networks` | LPM trie | {scope net, CIDR} → dst net id | agent (VPCs + VPCPeerings) |
| `ports` | hash | veth ifindex → network id (bit 31 = gateway leg) | plugin (per pod) |
| `locals` | hash | {net id, pod IP} → {veth ifindex, pod MAC} | plugin (per pod); the MAC is authoritative only in a VPC net (see below) |
| `peers` | hash | {src net id, dst net id} → 1 | agent (VPCPeerings) |
| `gateways` | hash | net id → {gateway .1 IP, node IP (0=local)} | agent (gateway Ports) |
| `bridges` | hash | fabric IP → {net id, VPC IP} | plugin (per VPC pod) |
| `ct_fwd` / `ct_rev` | LRU hash | flows an older agent recorded; drained into the maps below, never added to | agent, datapath delete |
| `snat_fwd` / `snat_rev`, `bridge_fwd` / `bridge_rev` | hash | flows of the masquerade and of the north-south bridge that hold a source port of this node ([Source ports](#source-ports)) | datapath takes, agent frees |
| `snat_use` | hash | client address → flows made, flows over | datapath counts, agent settles |
| `svc_vips` | hash | {net, VIP, proto, port} → backend set + flags | agent (ServiceVIPs) |
| `vpc_counters` | PERCPU hash | net id → {tx,rx bytes/packets} | datapath (in-band) |
| `sg_members` | hash | {net, VPC IP} → up to 16 group ids | agent (Ports' `status.groups`) |
| `sg_rules` | hash | {dst net, src net, dst group, src group, proto, port} → presence | agent (SecurityGroups) |
| `sg_egress` | hash | {src net, dst net, src group, dst group, proto, port} → presence | agent (SecurityGroups) |
| `sg_cidr` / `sg_egress_cidr` | LPM trie | {net, group, proto, port, CIDR} → presence | agent (SecurityGroups) |
| `sg_drops` | PERCPU hash | net id → policy-drop count | datapath (in-band) |
| `params` | array | `[0]`=Geneve ifindex, `[1]`=default VNI | agent |

Per-VPC metering (#2): `count_dir` bumps `vpc_counters` — **both directions
from `to_pod`** (rx for the destination net, tx for the source net), the one
placement-independent delivery hook, so east-west is metered once. It is a
`noinline` BPF-to-BPF subprogram that only looks up and increments (never
allocates): inlining it blew `from_pod` past the verifier's 1M-instruction
budget on a 6.12 kernel (6.8 accepted it — caught only on the dev cluster; the
same divergence took the whole hook down on 6.18, field note 12), and any callee
stack of its own overflowed the 512-byte combined-frame limit against
`from_pod`'s already-large frame. The **agent seeds** a zeroed PERCPU entry per
VPC net (`EnsureVPCCounter`, alongside `SetNetwork`); the datapath can't create
one. PERCPU so the hooks never contend; the agent sums across CPUs and serves
Prometheus text on `:9411/metrics`, labeled by VPC. Net 0 (default) is never
metered; north-south (gateway/floating) and ServiceVIP replies are a follow-up.

Security groups (#7, intra-VPC policy — see [security-groups.md](security-groups.md)):
`to_pod`, right after the isolation check, gates admitted east-west traffic
destination-side. `sg_admit` (another stack-lean `noinline` subprogram, single
`sg_query` pointer arg) looks up the destination's groups in `sg_members`; if
it is grouped, it admits when, for one of those groups, `sg_cidr` covers the
source address or `sg_rules` holds an entry for one of the source's groups,
else drops and bumps `sg_drops`. TCP is gated on new connections only (SYN,
no ACK) so replies pass without a conntrack; UDP always. **Egress** is the
mirror (`sg_egress_admit` over the *source's* groups against `sg_egress`): a
grouped pod's east-west egress is default-deny too, so a flow is delivered only
if the destination's ingress admits the source **and** the source's egress
admits the destination — both loops run on the same gated SYN, in `to_pod` and
in the `from_overlay` TLV path. Gateway-forwarded (`GW_MARK`) ingress is exempt.
The source's groups come from its *own* net
(`sg_members[{srcnet, src}]`) and rules are keyed by `src_net` too, so a
**peered** group can be admitted (`from: {group, vpc}`) while an unreferenced
peer still hits the default-deny. Cross-peer identity is made authoritative by a
**Geneve TLV**: `from_pod` stamps a grouped source's net (from its veth, not
the packet) into a Geneve option on encap; `from_overlay` — the only hook that
sees tunnel metadata — reads it, runs `sg_admit` before delivery, and sets an
`SG_OK` mark so `to_pod` skips the (spoofable) inference. So a
mutually-peered tenant can't wear another peer's *net*. (docs/security-groups.md
has the trust model and its intra-VPC RPF caveat.)

**North-south** (`from.cidr`): grouping closes a pod's north-south too — the
`bridge_forward`/`floating_forward` DNAT points enforce SG before the `bridge_fwd`
alloc, `from: {cidr: 0.0.0.0/0}` reopening it through `sg_cidr`. A cidr rule
matches pods of the VPC by their VPC address too.
Kubelet stays exempt by *path*: pod-originated north-south is eBPF-redirected
(from_pod/from_overlay stamp `NS_MARK`) and gated, while kubelet reaches
`bridge_forward` via the kernel `/32` route unmarked and untouched — a first cut
that keyed on "source == node IP" broke readiness probes and was replaced.
Floating IPs gate unconditionally (never node-originated).

The scoped maps use a `{prefixlen, scope_net, addr}` LPM key: the scope net
occupies the leading 32 bits (always fully specified), so a lookup never
crosses scopes. `networks` doubles as delivery *and* isolation resolution — a
VPC's own CIDR maps to itself at its own scope (`{Nx, Cx} → Nx`); a peering
adds each side's CIDR under the other's scope (`{Nx, Cy} → Ny`), so
`from_pod`/`to_pod` resolve the peer's net and the peers-map verdict admits it.
A peer entry is recognizable (value ≠ scope), which lets the agent prune stale
ones after a restart.

All are pinned under `/sys/fs/bpf/cozyplane/` (`LIBBPF_PIN_BY_NAME`) so the
short-lived plugin and the long-running agent share the same map instances.

### The programs

cozyplane enforces at **two universal hooks** — see the placement-independence
invariant in [design.md](design.md) §4. Both run for every packet regardless of
where source and destination are scheduled. They are attached with **tcx** (BPF
links, pinned), not classic clsact filters: tcx links coexist with other tcx
users (notably Cilium, which reconciles tc on every device and strips foreign
*classic* filters but leaves tcx links alone), and pinning lets them survive the
short-lived CNI plugin.

**`cozyplane_from_pod`** — the egress hook. Attached at the **ingress of every
pod's host-side veth** (a pod's egress) and at the **egress of the node uplink**
(host-originated traffic). It first marks a frame the kernel classified as
another host's (`PACKET_OTHERHOST`) as this host's: the veth is point-to-point,
so the destination MAC decides nothing (§ "The gateway MAC"). A non-IP frame is
an ARP request for the pod's gateway `169.254.1.1` or goes to the kernel: the
request is answered in place with the gateway MAC and sent back out the veth, so
no pod depends on the kernel's proxy ARP. For each IPv4 packet:

1. exempt traffic to the link-local gateway `169.254.1.1` (replies to bridged
   node→pod traffic; the host stack/conntrack handles them);
2. source net = `ports[skb->ifindex]` (absent ⇒ `0`; bit 31 flags a gateway
   leg); dest net = `networks[dst]` (absent ⇒ `0`); if they differ and
   `peers[{src,dst}]` misses: a VPC pod's off-net traffic (`srcnet≠0`,
   `dstnet=0`) is handed to `gateways[srcnet]` — local gateway by redirect
   into its VPC leg, remote by encap to its node — and everything else
   (fabric→VPC, unpeered cross-VPC, no gateway) is **dropped**;
3. if the destination is a **local pod in a VPC net** (`dstnet != 0` and
   `locals[dst]` hits): rewrite the dst MAC to the pod's MAC and `bpf_redirect`
   to its veth — same-node delivery *through* the destination's ingress hook,
   no kernel-routing shortcut. **Net 0 is deliberately excluded**: the default
   network is delivered by the kernel, because a direct redirect bypasses
   netfilter and with it kube-proxy's conntrack — a ClusterIP reply from a
   same-node backend would reach the client still carrying the backend's
   source, never un-DNAT'd (a latent M0 bug, found when the scheduler
   co-located the e2e client with its coredns);
4. else if **remote** (`remotes[dst]` hit): rewrite the inner dst MAC to the
   shared overlay MAC, set the Geneve tunnel key (`tunnel_id` = source net id,
   remote = node IP), `bpf_redirect` to the Geneve device;
5. else `TC_ACT_OK` (off-cluster / node / fabric-bridge — the kernel handles it,
   including the conntrack bridge DNAT for VPC fabric IPs).

**`cozyplane_to_pod`** — the ingress hook. Attached at the **egress of every
pod's host-side veth**. Every delivery path leaves via the destination veth
(same-node redirect from step 3, cross-node decap-then-route, node→pod bridge),
so this is the placement-independent point for ingress policy. For each packet:

1. exempt source `169.254.1.1` (bridge/masqueraded node→pod traffic);
2. dest net = `ports[skb->ifindex]` (flag bit masked); source net =
   `networks[src]`; **drop** if they differ and `peers[{src,dst}]` misses —
   unless the packet carries the **gateway mark**: traffic a VPC's egress
   gateway forwards inward has an off-VPC source (the internet, cluster DNS),
   so `srcnet` is 0, but it was blessed in-kernel (see below) and tenants
   cannot forge that. This keeps the anti-spoof property: an in-VPC pod
   spoofing an external source is still dropped.

**`cozyplane_from_overlay`** — attached at the **ingress of the Geneve
device**, where packets arrive decapsulated but with the tunnel key readable.
Gateway plumbing only; everything else passes through untouched:

1. a `TUN_F_GATEWAY` bit in the VNI marks gateway-forwarded traffic — re-apply
   the gateway mark (`skb->mark`) so the destination veth's `to_pod` admits it
   (the mark itself doesn't survive encapsulation; the VNI bit does);
2. an off-net destination arriving on a VPC's VNI is tenant→outside traffic
   for a gateway hosted on **this** node: the kernel has no route for it, so
   redirect it into the gateway's VPC leg (through the gateway's `to_pod`);
3. on the default VNI, a local default-network pod is delivered by redirect
   into its veth when `params[CFG_NET0_DIRECT]` is set, i.e. when no
   kube-proxy needs its conntrack to see the packet (see "Trick 2"). With a
   kube-proxy present it goes to the kernel instead.

**Which MAC a local delivery uses.** A VPC delivery (`deliver_local`) writes the
MAC in `locals`: the Port pins it, and the interface keeps it. A
default-network delivery (`deliver_resolved`: the `from_overlay` redirect
above, `lb_ingress`/`lb_dsr` to a local backend, and the bridge and ServiceVIP
hairpin replies to a local net-0 client) redirects with `bpf_redirect_neigh`
and the pod's address as next hop, so the host veth's neighbour entry supplies
the MAC, as the kernel's own routing did. The MAC CNI ADD recorded is not the
one that answers when KubeVirt's bridge binding moves the pod interface's MAC
aside and the guest holds its own ([#101](../../issues/101)). Both helpers
leave through the veth's egress, so `to_pod` runs either way.

**`cozyplane_to_overlay`** — attached at the **egress of the Geneve device**.
A packet an encap redirect already keyed passes; anything else is the host
stack's own, routed to a remote default-network pod by the agent's cluster-CIDR
route on `cozyplane0`: it gets the overlay MAC as destination, a different
source MAC (the Geneve receive path drops a frame sourced from its own MAC, and
every node's is the same), and the tunnel key of the pod's node (`remotes`), or
is dropped when there is none. With the host firewall
armed, TCP/UDP from a node address goes through `hf_egress` first, as it does on
the uplink.

The gateway mark is set in exactly two places — `from_pod` at a gateway leg
(same-node delivery) and `from_overlay` (cross-node) — both in-kernel, so
"came through the gateway" is unforgeable from inside any pod.

Cross-node decapsulation itself is still done by the kernel Geneve device (see
the two tricks below); the decapped packet is then routed out the destination
veth and so still passes `to_pod`. Moving decap into an eBPF program (needed for
overlapping CIDRs) is future work and must preserve this invariant.

### Trick 1 — the shared Geneve MAC (decap delivery)

The Geneve device runs in `collect_metadata` (external) mode and carries L2
frames. A decapsulated frame still has the *sending* node's inner Ethernet
destination MAC, which is foreign on the receiver, so the kernel marks it
`PACKET_OTHERHOST` and refuses to route it. `skb->pkt_type` is read-only in tc,
so instead every node's Geneve device is given the **same fixed MAC**
(`02:cf:cf:cf:cf:cf`, `datapath.OverlayMAC` / `OVERLAY_DMAC`), and the encap path
rewrites the inner destination to it. The decapsulated frame is then addressed to
the receiver's own Geneve device → `PACKET_HOST` → the kernel forwards it to the
local pod via that pod's `/32` route. (This is the Flannel-style trick adapted to
eBPF encap.)

### Trick 2 — FORWARD ACCEPT (conntrack)

Pod egress is encapsulated by a tc `bpf_redirect`, which **bypasses conntrack**.
The decapsulated reply that returns on the Geneve device therefore has no
matching conntrack entry, so kube-proxy's `KUBE-FORWARD ... ctstate INVALID -j
DROP` discards it. The agent inserts `-i cozyplane0 -j ACCEPT` and `-o cozyplane0
-j ACCEPT` at the top of the `FORWARD` chain — **in both families** (`iptables`
*and* `ip6tables`, nft backend) — so overlay traffic is accepted before that
drop. kube-proxy programs the INVALID drop into ip6tables too; with only the v4
ACCEPT, the v6 north-south *reply* toward a default-network pod (the one leg
`from_overlay` hands to the kernel) was dropped exactly when client and server
sat on different nodes.

Without a kube-proxy the question does not arise for local pods:
`from_overlay` delivers default-network traffic to them by redirect, as it does
VPC traffic.

**The rule is conditional (#10):** the agent installs it per family only when
that family's `KUBE-FORWARD` chain exists — i.e. exactly when an iptables-mode
kube-proxy is present, which is also the only world where the drop exists. On a
kube-proxy-replacement node nothing is installed, and netfilter being
unreachable is a warning, not a startup failure. The rule cannot be *designed
away* while coexisting with an iptables kube-proxy: ClusterIP replies must
traverse the client node's conntrack to reverse the service DNAT, so
`from_overlay` deliberately hands default-network traffic to the kernel instead
of redirecting past netfilter. (Coexistence is today's deployment reality, not
an architectural commitment — cozyplane may eventually own Services.)

### Packet walks

**Default network, cross-node (pod A on N1 → pod B on N2):** A sends → host veth
ingress → `from_pod` (srcnet 0, dstnet 0, allowed) → `remotes` hit at scope 0
(B's node) → inner MAC rewritten, tunnel key {vni=1, N2}, redirect to Geneve →
out the uplink as Geneve/UDP 6081 → N2 receives, kernel decaps (frame addressed
to N2's Geneve MAC), `from_overlay` sees the default VNI and redirects it into
B's veth with B's MAC from the neighbour table (no kube-proxy) or passes it to
the kernel, which routes it to B via B's `/32` (kube-proxy present) → B. Reply
retraces it.

**Node → remote pod:** the agent routes the cluster CIDR (`--cluster-cidr`, each
family) via `cozyplane0` at the pod MTU (`--mtu`), sourced from the node's
default-route address (v4) or its InternalIP (v6); the device is NOARP, so the next hop is its own overlay
MAC. Host stack routes the packet out `cozyplane0` → `to_overlay` → `remotes`
hit → tunnel key set → Geneve. This is what makes Service return paths and
apiserver→pod work. Without `--cluster-cidr` the packet leaves by the uplink and
the uplink egress `from_pod` encapsulates it instead (srcnet 0 because the
uplink isn't in `ports`).

**Isolation (VPC pod → default pod):** srcnet = the VPC's id; `net_of(networks,
srcnet, dst)` misses (the default network's addresses aren't in the VPC's scope)
→ dstnet 0 → off-net → drop (or the gateway, if one exists). Same for
VPC→other-VPC. A `VPCPeering` is the exception: it adds the peer's CIDR to each
side's scope, so `net_of` resolves the peer's net, `peers[{src,dst}]` admits it,
and the packet is delivered exactly like same-VPC traffic (native IPs, no NAT;
`locals[{dstnet,dst}]` redirect same-node, `remotes[{dstnet,dst}]` encap
cross-node). Overlapping CIDRs make this ambiguous, so they can't peer.

**VPC, cross-node under overlapping CIDRs (A in VPC-X → B in VPC-X, another VPC-Y
pod shares B's IP):** A → `from_pod` resolves dstnet = X (B is in X's scope) →
`remotes[{X, B-ip}]` hit → encap with **tunnel_id = X** → B's node. There
`from_overlay` reads VNI X, looks up `locals[{X, B-ip}]`, and redirects into B's
veth — *not* the kernel's `/32` route, which couldn't tell B from the VPC-Y pod
sharing the IP. The VPC-Y pod is reached only under tunnel_id Y. Same-node, A's
`from_pod` uses `locals[{X, B-ip}]` directly.

**Egress (VPC pod → 8.8.8.8, gateway on another node):** srcnet = VPC id,
dstnet 0, peers miss → `gateways[srcnet]` hit → encap to the gateway's node
(VNI = the VPC's) → `from_overlay` there sees an off-net dst on a VPC VNI →
redirect into the gateway's VPC leg (through its `to_pod`: src is in-VPC,
allowed) → the gateway pod's kernel forwards it: filter (internal CIDRs
dropped, internet allowed), MASQUERADE to the gateway's fabric IP, out its
default-network leg → node masquerade SNATs to the node → internet. DNS is the
exception: queries to the cluster DNS ClusterIP are REDIRECTed to a proxy in
the gateway, whose *own* sockets dial upstream — under socket-level
kube-proxy-replacement, ClusterIPs are translated at connect(), never for
packets merely forwarded through a pod. The reply
unwinds the two conntracks, and the gateway sends `8.8.8.8 → tenant-IP` out
its **VPC leg**: `from_pod` there is flagged (ports bit 31) so the packet gets
the gateway mark (same-node) or the `TUN_F_GATEWAY` VNI bit (cross-node), and
the tenant's `to_pod` admits the off-VPC source.

### The dual-address bridge (VPC pods)

A VPC pod has two addresses: its `status.podIP` is a unique **fabric** IP from
the node pod CIDR (allocated by host-local, reachable cluster-wide over the
default overlay), while its interface carries the **VPC** (tenant) IP. The fabric
IP is a node-side handle, never configured inside the pod.

The translation is **eBPF NAT** — no iptables, no fwmark, no policy routing.
The datapath keeps its own small connection table (`bridge_fwd`/`bridge_rev`,
see [Source ports](#source-ports)) in place of kernel conntrack, and does the rewrites (checksum-correct)
in the two universal hooks:

- **node/Service/pod → VPC pod:** `to_pod` looks up the packet's destination in
  the pinned `bridges` map (`fabricIP → {net, vpcIP}`). On a hit it DNATs
  `fabricIP → vpcIP` and masquerades the source to `169.254.1.1:gw_port` — a
  masquerade port allocated by probing the reverse key with `BPF_NOEXIST`, so it
  is unique per `{net, vpcIP, pod_port}`. The pod sees only the gateway and never
  learns the node/fabric/client address.
- **VPC pod → reply:** the pod replies to `169.254.1.1`; `from_pod` looks the
  `gw_port` back up in `bridge_rev`, restores `vpcIP → fabricIP` on the source and
  `169.254.1.1 → client` on the destination, and delivers the reply on the
  default network (`deliver_net0`).

TCP, UDP, and **ICMP echo** (ping). ICMP has no L4 ports, so the echo
**identifier** plays the part of the port: a request masquerades its id to a
unique `gw_id` (via the same `bridge_rev` allocation as `gw_port`) and the reply
restores it. Two checksum wrinkles distinguish ICMP from TCP/UDP: an address
rewrite fixes only the **IP** checksum (ICMP's checksum, unlike TCP/UDP's, does
not cover the IP header), and the id rewrite fixes only the **ICMP** checksum.
ICMP *error* messages (fragmentation-needed / PMTU, unreachable, TTL-exceeded)
embed the original packet and are not NAT'd yet — still a follow-up, so
PMTU discovery through the bridge does not work.

This gives the design's directional trust for free: the system/default network
reaches a VPC pod via its fabric IP (north-south, allowed), but a VPC pod can't
initiate outward (dropped by the isolation rule). Because the fabric IP lives in
the node pod CIDR, the default overlay carries it cross-node, so
Services/Endpoints and remote-node access work unchanged.

**Delivery by identity, under overlapping CIDRs.** After the DNAT the
destination is the VPC IP, which two same-node pods in different VPCs may share
— so nothing routes by it. The **fabric IP is unique**, so it is what steers
delivery: a plain `/32` route (`fabricIP → the pod's veth`, netlink) carries
node-originated traffic (kubelet probes) to `to_pod`, and cross-node / same-node
north-south is redirected straight into the pod's veth from `from_overlay` /
`from_pod` (a `bridges` hit resolves the pod's MAC via `locals[{net, vpcIP}]`),
bypassing the kernel FORWARD chain entirely. The NAT itself is keyed by
`{net, vpcIP}`, so the two same-IP pods stay distinct. Like the overlay, the
bridge delivers by identity, never by a shared address.

**The fabric neighbour.** The `/32` route alone cannot carry node-*originated*
traffic: the kernel must resolve the fabric IP's L2 address on the veth, and
nothing answers — the pod's interface carries only the VPC IP (only
default-network pods, which *are* their fabric identity, answer that ARP). So
CNI ADD pins a **permanent neighbour** (`fabricIP lladdr <podMAC> dev <veth>`,
both families) next to the route, and the agent's rebuild heals it on veths
ADDed by older releases. Without it, kubelet-probe-style traffic and the DNS
resolver's replies die in FAILED ARP/NDP before ever reaching `to_pod`'s DNAT
(the eBPF-redirected paths never noticed — they carry the MAC from `locals`).
Like the route, the entry lives and dies with the veth.

### VPC DNS steering (split-horizon resolver)

A VPC pod's `resolv.conf` points at the cluster DNS ClusterIP, which the
isolation rule makes unreachable — so `from_pod` **steers** those queries to a
node-local split-horizon resolver instead ([services-in-vpc.md](services-in-vpc.md)).
Both halves are **stateless** (no ct entry, no port allocation):

- **`dns_steer` (from_pod):** for a non-gateway VPC pod whose destination
  resolved off-VPC (`dstnet == 0` — so a tenant whose own CIDR covers the
  service range shadows it, and intra-VPC `:53` is never hijacked), a TCP/UDP
  packet to `dns_ips[family]:53` is rewritten: source → the pod's **fabric IP**
  (via `fabric_of`, the `bridges` inverse — programmed only for same-family
  pairs), destination → `nodeIP:15353` (`CFG_RESOLVER_PORT`; 0 disables), and
  passed to the host stack. The pod's ephemeral source port is preserved —
  fabric IPs are unique, so the 5-tuple stays unambiguous.
- **`dns_return` (to_pod):** the resolver's reply (`nodeIP:15353 →
  fabricIP:sport`, routed back by the fabric `/32`) is recognized by its
  reserved source port (below the masquerade/NodePort/ephemeral ranges, so a
  kubelet probe can never carry it), un-NAT'd via the `bridges` map, and
  delivered without the ingress isolation check (a sanctioned path, like the
  bridge).

**Socket-LB coexistence (`dns_ct`).** Under a socket-LB kube-proxy replacement
— and Cilium KPR *forces* socket LB on (`NewKPRConfig` overrides
`bpf-lb-sock: false`; validated live on the dev cluster) — the ClusterIP is translated to
a backend pod address at `connect()` time, so the wire packet `from_pod` sees
carries the backend, not `dns_ips`. The steer therefore also matches any
**cluster-internal** `:53` destination (`is_internal`; a tenant's DNS to an
off-cluster server via its gateway never matches, and in-VPC `:53` never gets
here — `dstnet != 0`), and records the original wire destination in `dns_ct`
(LRU, keyed `{proto, pod sport, fabric IP}`). `dns_return` restores it as the
reply's source: the pod's connected socket filters on that exact address, and
the socket-LB `recvmsg` hook translates it back to the ClusterIP for the
application. Under a plain kube-proxy the recorded address is simply the
ClusterIP, so the behaviour is unchanged (LRU eviction falls back to
`dns_ips`).

The rewritten **fabric source doubles as the per-Port identity handle**: the
responder (`cmd/responder`, an unprivileged second container in the agent
DaemonSet) maps it to the querying Port and answers that VPC's view —
annotation-attached headless Services resolve to backend **VPC IPs**
(A/AAAA/per-hostname/SRV), services attached to an *actively peered* VPC
(a Ready `VPCPeering` half; peered CIDRs are disjoint, so the answers are
unambiguous and natively reachable) resolve the same way, every other
cluster-domain name is authoritative NXDOMAIN (never forwarded: other tenants
stay unprovable, and cluster ClusterIPs would be dead ends anyway), and
non-cluster names forward to the node's own upstreams. The agent publishes
`dns_ips` from the `kube-system/kube-dns` Service (`--cluster-dns` overrides,
`--vpc-dns=false` disables); the responder autodetects the cluster domain
by asking the `kube-dns` ClusterIP for the PTR record of the `kubernetes`
Service, once its informers have synced (which waits for the aggregated
apiserver) and before it binds its sockets; `CLUSTER_DOMAIN` overrides.

### ServiceVIPs (ClusterIP inside a VPC)

An attached non-headless Service gets a **ServiceVIP**: an address from the
VPC's own space (allocated top-down; Ports walk bottom-up), discovered only
through the split-horizon resolver, and load-balanced entirely in `from_pod`
([services-in-vpc.md](services-in-vpc.md)):

- **Forward:** after admission (same net or peered — so a peered client uses
  the peer's VIPs), a TCP/UDP packet to `svc_vips[{net, vip, proto, port}]`
  is DNAT'd to one of ≤16 backends `{VPC IP, target port}`. The backend is a
  5-tuple hash **pinned per flow** in `svc_fwd` (LRU) — a backend-set change
  never moves an established connection — and the reverse entry lands in
  `svc_rev`, both on the client's node, where both directions of the flow are
  guaranteed to pass. Two hash subtleties, both found live: the mix must
  **avalanche** (a plain XOR left `% n` constant because the kernel strides
  ephemeral ports), and the reduction must be **multiply-shift**
  (`hash * n >> 32`), not modulo — Talos hands out single-parity ports in a
  burst, starving the low bits `% n` reads, so a whole client collapsed onto
  one backend even with avalanching. Multiply-shift buckets on the
  fully-mixed high bits. Delivery then simply continues toward the rewritten
  destination (locals/remotes/overlay — placement-independent).
- **Reverse:** the client's `to_pod` looks up `svc_rev` and restores
  `backend:target → vip:port`; a hit is sanctioned (the forward direction was
  admitted).
- **VPC endpoints:** a `svc_vips` entry flagged `SVC_F_ENDPOINT` fronts a
  default-network Service. `from_pod` tail-calls `cozyplane_endpoint`
  (`lb_prog` slot 7), which also rewrites the source to the pod's fabric IP and
  delivers on the default network; `to_pod` restores the reply before the
  north-south bridge sees it ([vpc-endpoints.md](vpc-endpoints.md) §3).
- **Hairpin:** a backend dialling its own service and selecting itself has
  its client half SNAT'd to a reserved loopback (`169.254.42.1` /
  `fe80::2a01`) so the two directions stay distinguishable inside one pod;
  the whole flow lives on that pod's veth (out and straight back in), and
  `from_pod` reverses it on the reply.

The agents project ServiceVIPs into `svc_vips` (full-state diff); the
controller owns allocation (live union of Ports + ServiceVIPs — the CNI's
Port claim counts VIPs as used, too) and backend resolution (EndpointSlice →
Port → VPC IP; fabric addresses never appear). A Port always wins an IP
conflict: the VIP is the movable kind and reallocates.

### Floating IPs (external north-south)

**Cozyplane does not attract a floating address — it delivers one.** Something else
puts the address on the wire (a CCM assigning it to a node's VNIC, MetalLB, a static
route, or simply an address configured on a node); cozyplane's job starts when the
packet arrives. There is no ARP/NDP responder, no announcer election and no
gratuitous-ARP emitter: that layer existed and was **deleted**, because it was
MetalLB's L2 mode reimplemented inside a CNI (`docs/floating-ha.md` §5,
`docs/north-south.md` tenet 3).

What makes that work is that **`from_uplink` runs at tc ingress, ahead of the
kernel's routing decision**. So it does not matter *which* node the address was
attracted to: whichever node sees the packet resolves the pod and delivers it,
locally or over the overlay. A live migration therefore makes no L2 claim at all —
the address does not move.

Floating IPs are dual-family, and both families share the same maps and the same
stateless model — inbound public→VPC DNAT preserving the client
(`floating_forward`/`floating_forward6`), outbound VPC→public SNAT out the uplink
(`floating_egress_snat`/`floating_egress_snat6`) — including the ICMP/ICMPv6 error
embedded-header rewrites, so PMTU and traceroute work through a floating address in
either family.

The dual-address bridge above is *internal* north-south: a fabric IP reachable
from the cluster's default overlay. A **floating IP** is the same idea turned
outward — a routable public address, reachable from off-cluster, bound 1:1 to a
tenant IP — realized as an **extension of the eBPF bridge, not the gateway**. No
iptables, no gateway pod: it is the fabric bridge with an external address and
the client-masquerade removed, so the tenant sees the *real* caller. An address is
drawn from the pool of the VPC's `VPCGateway`, so a VPC with no boundary has no
external address (`docs/north-south.md`). The pieces:

- **`floating` map** (`publicIP → {net, vpcIP}`), programmed by the agent on
  **every** node — the external-facing sibling of `bridges`. It says where an
  address leads, not who owns it. Cluster-wide precisely *because* any node may be
  the one the address lands on.
- **An uplink-ingress hook** (`from_uplink`). A tc program at the node uplink's
  ingress catches `client → publicIP` and `bpf_redirect`s it into the target's
  veth by identity (`locals[{net, vpcIP}]`) when the pod is local — and
  Geneve-encapsulates it to the pod's node (`remotes[{net, vpcIP}]`) when it is
  not, since **the node the address was attracted to need not be the host**. Either
  way it does *not* rewrite the packet: the DNAT happens where the bridge's does, in
  `to_pod`. This mirrors the bridge exactly (`from_uplink` is to floating what
  `from_pod`/`from_overlay` are to the fabric bridge).
  A packet that arrives by the second path needs one more thing: `from_overlay`'s VPC
  branch probes `floating` **before** its `gateways` lookup, because a public inner
  destination misses `locals` (keyed by VPC IP) and would otherwise be delivered
  *into the VPC's gateway pod* — a mis-delivery, not a drop.
- **`to_pod` does the inbound DNAT** (`floating_forward`, beside `bridge_forward`).
  It DNATs `publicIP → vpcIP` on the destination, keeping the external client as
  the source — *not* masqueraded to `169.254.1.1`. It is **stateless**: a plain
  `floating`-map lookup, no conntrack. Like `bridge_forward` it returns delivered,
  so the isolation check below never runs.
- **Egress through `from_pod`** — the address is a *true public IP*, used for the
  pod's **outbound** traffic too, not just replies. `from_pod` looks the pod's
  `{net, vpcIP}` up in a reverse map (`floating_egress`); on a hit it SNATs the
  source `vpcIP → publicIP` and **`bpf_redirect_neigh`s it out the uplink** (kernel
  neighbour resolution for the destination). This one path covers both a reply to
  an inbound connection *and* a connection the pod originates — the mapping is a
  stateless 1:1 bijection either way (which is why `float_ct` is gone). The
  redirect matters: the reply would otherwise face `rp_filter` and the FORWARD
  chain; `redirect_neigh` bypasses them and fills the L2 header from the
  destination's neighbour entry — the datapath's usual "don't route, deliver by
  identity."
- **Internet only takes the public IP; internal still goes to the gateway.**
  Before the SNAT, `from_pod` checks the destination against an `internal` LPM map
  (pod/service/node CIDRs, programmed by the agent). Only *non*-internal (internet)
  destinations egress from the public IP; a cluster-internal destination falls
  through to the normal path — the VPC gateway, which proxies cluster DNS on `:53`
  and denies the rest, exactly as for a non-floating pod. So a floating pod keeps
  the **same internal reachability** as any tenant pod (its own VPC and peers via
  overlay delivery, cluster DNS via the gateway, other system services denied) and
  simply *also* egresses the internet from its public IP. A floating pod needs no
  gateway to work; if the VPC has none, its internal/DNS traffic is dropped like
  any gateway-less VPC's and it uses external DNS.

**Inbound walk (external client → floatingIP → tenant pod B in VPC-X), address
attracted onto B's own node:** `client → floatingIP` arrives → `from_uplink`
redirects it into B's veth (`locals[{X, B-ip}]`) → `to_pod`'s `floating_forward`
DNATs it to `client → B-ip`, keeping the client source → B replies `B-ip → client`
toward `169.254.1.1` → `from_pod` finds `floating_egress[{X, B-ip}]`, SNATs the
source `B-ip → floatingIP`, and `redirect_neigh`s it out the uplink, unmasqueraded.

**Inbound walk, address attracted onto some other node N:** `client → floatingIP`
arrives at **N** → `from_uplink` misses `locals`, hits `remotes[{X, B-ip}]`, and
Geneve-encapsulates the packet **verbatim** (public destination and client source
both intact) to B's node → `from_overlay`'s floating probe resolves it to B and
delivers into the veth → `to_pod` DNATs exactly as above, because it keys on the
destination and has **no notion of provenance**. B's reply leaves **B's own node**
directly (`floating_egress_snat`, sourced as the floating IP) and never touches N.
That is DSR: N carries only the request half.

**Outbound walk (B originates a connection to the internet):** identical from
`from_pod` on — `floating_egress[{X, B-ip}]` hits, the destination is not
cluster-internal, so `B-ip → dst` is SNATed to `floatingIP → dst` and redirected
out the uplink. The remote sees B's public IP as the source, matching the address
it is reached on. The reply retraces the inbound walk (`from_uplink` → DNAT). It
is one stateless bijection: inbound DNAT via `floating`, outbound SNAT via
`floating_egress`, no conntrack on either side.

**No gateway.** A floating pod uses neither the VPC's egress gateway nor any
conntrack; both directions are the 1:1 map. A floating IP is `Ready` once its
target IP is a **live Port** (a running pod to deliver to); with no live target the
address stays reserved but silent (see §4, the controller). Egress is distributed
(DVR) — the reply leaves from the pod's own node, sourced as the public address,
whichever node attracted the request.

### Addressing / byte order (for maintainers)

- `remotes` / `networks` LPM keys are `{prefixlen, scope_net, addr}` with
  `addr` in **network byte order** (LPM matches MSB-first) and `scope_net` an
  opaque net id matched for equality in the leading 32 bits. In Go `addr` is
  filled with `binary.LittleEndian.Uint32(ip4)` so its native-endian marshaling
  lands the bytes in network order; the C side uses `ip->daddr` directly. See
  `datapath.lpmKey`.
- `remotes` values are the remote node IP in **host byte order**, because
  `bpf_skb_set_tunnel_key`'s `remote_ipv4` is host-order (the kernel does
  `cpu_to_be32`). Filled with `binary.BigEndian.Uint32(ip4)`.
- `locals` keys are `{net id, pod IP}`, the IP in **network byte order** too
  (the C side keys on `ip->daddr`); see `datapath.localKey`.

This byte-order contract is locked by `datapath/keys_test.go`, which asserts the
keys marshal to the address in network order regardless of host endianness — so
an accidental endianness flip fails the build, not just a packet at runtime.

### IPv6 / dual-stack — unified 128-bit keys (in progress)

The API is already family-agnostic (`VPC.cidrs`, `Port.ip`, … are strings), so
IPv6 is a datapath change, not an API one. Every map address widens from a
`__u32` to a **128-bit** field. There is one map set, not a v4 set beside a v6
set — the maps stay keyed by `{net_id, address}`, only wider. `net_id` (the VNI)
is the scope, exactly as before; the address is now 16 bytes in network order (a
v6 LPM key is `{prefixlen, scope_net, addr[16]}`). The delivery hooks parse
either family, read src/dst as 128-bit, and drive the same lookups.

`addr128_eq` and `addr128_zero` compare the 16 bytes as two `__u64`s under a
single branch, never as a byte loop with an early return: sixteen branches leave
the verifier sixteen fall-through states, and each re-explores the rest of the
caller. Two of these guards sit near the top of `from_pod`, and the byte-loop
form alone accounted for 93% of that hook's verifier cost — 485k states against
a 1M ceiling (see field note 12). Keep new address predicates branch-flat.

**A v4 address is stored in its RFC 6052 (NAT64) form**, `64:ff9b::a.b.c.d` (the
v4 in the low 32 bits under a `/96` prefix), *not* the RFC 4291 IPv4-mapped
`::ffff:a.b.c.d`. The difference matters for the future: `::ffff:` is a
representation form the IPv6 stack will not route on the wire, so a v6 pod could
never use it to reach a v4 pod; `64:ff9b::` is an ordinary global v6 address
built for exactly that. Storing v4 in the NAT64 form means a later cross-family
translator — a v6 pod addressing a v4 pod as `64:ff9b::v4` — will *match the
stored map entry*, so cross-family peering becomes a translation problem to solve
rather than one the representation forecloses. The prefix is the well-known
`64:ff9b::/96` for now; RFC 6052 network-specific prefixes (appropriate for the
private v4 tenants actually use) are a later config knob, so it lives behind one
constant.

**Mixed-family multi-tenancy falls out for free**, which is the main reason for
unified keys over parallel maps. Tenant A can run a v4 VPC and tenant B a v6 VPC
in the *same* cluster and the *same* maps: A's pods are `64:ff9b::10.x` entries
under net X, B's are native `fd00::x` under net Y — distinct 128-bit values,
distinct nets, no possibility of collision (and no second map set to keep in
sync). A dual-stack VPC's pod simply has two entries, one per family, under its
one net. Peering *across* families (a v4 VPC ↔ a v6 VPC) still needs a NAT64-style
translator and is deferred — but, per the representation choice above, it is *not*
precluded: same-family peering works today, cross-family is future work the map
layout already accommodates.

The transport is unaffected: v6 VPC traffic rides the existing Geneve underlay as
a v6 inner packet under a v4 outer (the tunnel key stays the node's v4 IP), so v6
VPCs work on a v4 cluster. What v6 *north-south* needs (a v6 fabric IP for a pod)
is a dual-stack cluster (v6 node pod CIDRs); the overlay does not.

Built in two steps so neither is debugged against the other: **(1)** re-key every
map and the Go marshaling to 128-bit with v4 stored v4-mapped, still parsing only
v4 — the v4 e2e must stay green, proving the plumbing; **(2)** add v6 parse +
overlay delivery on top.

Step 2's parse is one `parse_ip` that reads either an IPv4 or IPv6 frame into a
`struct pkt {is_v6, proto, src, dst}` — both addresses already the 128-bit map
key (v4 in NAT64 form, v6 native). It *copies* the addresses onto the stack, so
they survive any later in-place NAT rewrite that would invalidate a header
pointer. Each of the three delivery hooks (`from_pod`, `to_pod`, `from_overlay`)
then drives the same `net_of` / `local_of` / `remote_of` / `encap` lookups
regardless of family — `from_overlay` never touches L4, so it is entirely
family-agnostic; `from_pod`/`to_pod` gate their **v4-only** branches behind
`!is_v6` and re-derive the `struct iphdr *` there. Those v4-only branches are the
`169.254.1.1` fabric bridge (`bridge_forward`/`bridge_reverse`) and the floating
NAT (`floating_forward`/`floating_egress_snat`) — all of which rewrite IPv4
checksums or advertise via ARP. A v6 packet skips straight to overlay delivery;
the fabric-IP lookups it would otherwise reach (`bridge_of`) can only ever hold
v4 keys, so they miss harmlessly. `from_uplink` stays v4-only (floating-IP
ingress + ARP): a v6 frame there is left to the kernel.

One wrinkle the overlay path forced: v6 neighbour discovery *is* an IPv6 packet,
whereas v4 ARP is not and so never reaches these hooks. A pod resolving its
on-link gateway sends an NS to that gateway's solicited-node **multicast**, which
—being off-net from the VPC's point of view—the isolation rule would drop.
`v6_link_scoped` short-circuits link-local (`fe80::/10`) and multicast
(`ff00::/8`) to `TC_ACT_OK` in both `from_pod` (on dst) and `to_pod` (on src):
that traffic never leaves the pod↔host-veth link, so the kernel and the host veth
handle it. The host veth **owns** `fe80::1` (assigned outright, not proxied):
Linux NDP *proxy* does not answer for link-local targets, so unlike v4's
`169.254.1.1`, which `from_pod` answers ARP for, the gateway address is a real
address on the veth.

The upshot is v6 gets **intra-VPC and cross-node overlay delivery, isolation, and
same-family peering** for free — everything that flows through the overlay path,
including ICMPv6 east-west (the delivery path never inspects L4). The v6 fabric
bridge (north-south), v6 floating IPs (NDP responder), and v6 gateway egress are
later phases.

### IPv6 north-south — the v6 fabric bridge (planned)

East-west v6 works on a v4 cluster; **north-south v6 needs a dual-stack cluster**,
because a pod's reachable fabric IP comes from the node pod CIDR, and only a
dual-stack cluster gives nodes a v6 pod CIDR. With that, the design is the exact
parallel of the v4 fabric bridge (`bridges` map, `bridge_fwd`/`bridge_rev` conntrack — all
already `addr128`-keyed and reusable across families), with three v6-specific
points:

- **Checksums differ.** IPv6 has *no* header checksum, so a v6 address rewrite
  never touches an L3 csum (there is none). But TCP, UDP, *and* ICMPv6 all carry
  the address in their pseudo-header checksum — including ICMPv6, unlike ICMPv4,
  whose checksum ignores the IP header. So `nat_addr6` fixes only the L4 csum, but
  must fix it over the full **16-byte** address change (eight 16-bit words via
  `bpf_l4_csum_replace`), for every L4 proto including ICMPv6. Header offsets use
  the fixed 40-byte IPv6 header (no options): L4 at `ETH_HLEN + 40`.

- **The masquerade gateway is `fe80::1`** (the address the host veth already owns),
  the direct analog of `169.254.1.1`. `to_pod` DNATs fabric→VPC and masquerades
  the client to `fe80::1:gw_port`; the pod replies to `fe80::1`, which `from_pod`
  reverses. This collides with the `v6_link_scoped` bypass above — a reply to
  `fe80::1` is link-local — so `from_pod` must test `dst == fe80::1` (unicast to
  the gateway → `bridge_reverse6`) **before** the link-scoped short-circuit. NDP
  never conflicts: it is to the solicited-node *multicast*, not unicast `fe80::1`.

- **ICMPv6 echo** is type 128/129 (not v4's 8/0); the echo identifier stands in
  for the L4 port in conntrack exactly as for v4, but its rewrite also touches the
  ICMPv6 (pseudo-header) checksum.

A v6 VPC pod then reports its v6 fabric IP as `status.podIP` (kubelet probes,
Services), the CNI programs the v6 `/128` fabric route + `bridges` entry it
currently skips, and a dual-stack e2e proves a default-network client reaching a
v6 pod's fabric IP (TCP + ICMPv6), including under overlapping v6 CIDRs.

## 4. Control flow

### Bootstrap order & invariant

**Invariant:** the default-network path depends only on the core API (Node
objects) and node-local config — never on the VPC API or Services. So bootstrap
is: kube-proxy/Cilium (hostNetwork, no CNI) → cozyplane-agent (brings up the flat
network, nodes go Ready) → CoreDNS / controller / workloads → VPC API usable.

**Nothing before CoreDNS resolves through the cluster DNS.** CoreDNS needs the
agent (it is a pod-network pod), and its ClusterIP needs kpr, so a bootstrap
component that resolved a name through it would wait on itself. The agent and
kpr DaemonSets run `dnsPolicy: Default`: their resolv.conf is the node's and
their `/etc/hosts` the kubelet's copy of the node's, so an apiserver hostname
resolves as it does for the kubelet. The first API call (the agent's own Node,
the responder's node addresses) retries with backoff instead of exiting, so an
apiserver that is not yet reachable or resolvable delays startup rather than
crash-looping it. The responder's one use of the cluster DNS, detecting the
cluster domain, waits until the aggregated apiserver serves (§3, "VPC DNS
steering").

### CNI ADD

The plugin (`cmd/cni`) is a thin host-side binary. It reads the pod's
namespace/name from `CNI_ARGS`, then:

- **default path** (`addDefault`): delegate IPAM to the upstream `host-local`
  plugin with the range injected from the node pod CIDR (published by the agent
  in `/run/cozyplane/agent.json`); create the veth; record net id `0`.
- **VPC path** (`addVPC`): parse the pod's `sdn.cozystack.io/vpc` annotation —
  `[<owner-ns>/]<vpc>`, owner namespace defaulting to the pod's (`parseVPCRef`) —
  then **enforce default-deny** (`requireVPCBinding`): a `VPCBinding` in the
  pod's namespace must reference that VPC, or ADD fails. Only then `Get` the VPC
  (must be `Ready`), `claimIP`, and create the veth with the VPC IP and net id.
- **gateway path** (`addGatewayLeg`, on top of the default path): the
  `sdn.cozystack.io/gateway-for` annotation gives the pod a *second* interface
  (`eth1`) carrying the VPC's reserved `.1`. Authorization is by placement:
  the pod must be in the agent's own namespace (published in the agent state —
  only the cozyplane controller creates pods there) and the VPC must have a
  pool-less `nat.enabled` `VPCGateway` (a gateway *with* a pool needs no pod at
  all — see below). The `.1` Port is claimed like any other, marked
  `spec.gateway`; the leg gets the VPC CIDR routed via the proxy-arp'd
  link-local hop (onlink), `ip_forward` is enabled in the netns, and the host
  side is a normal VPC port with the gateway flag (ports bit 31).

`claimIP` is the IPAM design point: it lists the VPC's `Port`s, picks the lowest
free address starting at network+2 (`.0` network and `.1` gateway reserved), and
**creates a cluster-scoped `Port` named `v<vni>.<ip-dashed>`**. The name is keyed
by the globally-unique VNI so it stays unique even though VPC names are only
unique per namespace; because the name encodes the IP, etcd name-uniqueness makes
the claim atomic — concurrent allocators on different nodes that pick the same IP
collide on `AlreadyExists` and retry the next one. No server-side allocator is
needed. (`cmd/cni/main_test.go` locks the address selection, naming, labels, the
retry, and the default-deny check.)

Both paths finish in `setupVeth` → `configurePodIface` (pod side: `/32` address,
link-local `169.254.1.1` default route) and `configureHostVeth` (host side:
`proxy_arp`, `/32` route to the pod, attach the classifier, write `ports`).
`createVeth` creates the pair with the gateway MAC on the host end.

### CNI DEL

Clear `ports[ifindex]`; delete the pod's `Port`(s) (found by the pod-identifying
labels); release host-local IPAM (no-op for VPC pods); delete the veth (which
also removes the tc filter).

### Agent reconciliation

The agent runs four informers, all best-effort except Nodes (the sdn ones share
one informer factory):

- **Nodes** → `remotes[node.podCIDR] = node.InternalIP` (skip self). Default
  network reachability.
- **FabricIPs** → `remotes[0, address] = the node's address` for addresses on
  other nodes. A FabricIP of a default-network `PortClaim` also moves the local
  delivery: the node its `spec.node` names routes the address to the pod's veth
  (host route and `locals`, from the veth's alias record), and every other node
  drops any local route for it, so a staged migration target receives nothing
  until cutover ([live-migration.md](live-migration.md) § "The default network").
- **VPCs** → `networks[vpc.cidr] = vpc.vni` when the VNI is assigned.
- **Ports** → `remotes[port.ip/32] = port.nodeIP` for ports on other nodes. VPC
  pod reachability. (`Port.spec.nodeIP` is filled by the plugin from the agent
  state, so no node-name→IP lookup is needed.) A **local** port turning
  *terminating* (the CNI creates every Port with the
  `sdn.cozystack.io/sever` finalizer, so deletion pauses there) is the
  revocation path: if the owning pod is still alive — same name, same UID, not
  terminating — the agent severs the live datapath (`datapath.SeverLocal`): it
  reassigns the pod's `ports` entry to `QuarantineNet` so `from_pod`/`to_pod`
  drop both directions, drops the `locals` entry, and tears down the bridge.
  Then it releases the finalizer, letting the deletion complete. Because the
  Port stays terminating until acknowledged, a revocation that lands while the
  agent is down replays from the informer's initial sync on restart.
- **VPCPeerings** → the `peers` map. Every peering or VPC event triggers a full
  recompute (`desiredPeerPairs`): a VNI pair is programmed iff two halves
  mutually reference each other and both VPCs have VNIs. The desired set is
  diffed against the *pinned map itself* (not shadow state), so a restarted
  agent prunes pairs whose peerings vanished while it was down; one
  unconditional resync runs at cache sync for the same reason. Deliberately
  not keyed on the controller's status: severing must happen at watch latency
  even if status is stale, and the reciprocal grant's presence is the
  authorization.
- **Gateway Ports** (`spec.gateway`) → the `gateways` map, same resync/diff
  pattern: per VNI, the gateway's `.1` address plus its node (0 when local —
  each agent programs its own view). The VNI is parsed from the Port name
  (`v<vni>.…`, the documented naming contract).

With `--cluster-cidr` set the agent provides the cluster-egress masquerade:
pod CIDRs aren't routable outside the cluster, so without it no default-network
pod — including a gateway forwarding tenant traffic — has an internet return
path. `--masquerade` selects the implementation ([#10](../../issues/10)):

- **`bpf` (default)** — SNAT in the eBPF datapath, no netfilter. `from_pod` at
  the **uplink egress** (already attached there) rewrites a packet whose source
  is in the `masq_srcs` LPM (the pod CIDRs) and whose destination is not
  internal: source → the node IP (`params[CFG_MASQ_IP]`), source port → a
  masquerade port held in `snat_fwd`/`snat_rev` (see [Source ports](#source-ports)).
  The rewrite is a program of its own, tail-called from `from_pod`. Masquerade
  ports come from **16384–29999** — disjoint from the host's ephemeral range
  (32768+), so a reverse lookup can never capture the node's own connections, and
  from the NodePort range (30000+).
  `from_uplink` at the **uplink ingress** un-SNATs matching replies *before*
  netfilter ever sees them, then hands off to the kernel: its conntrack saw the
  original pod-sourced flow leave through FORWARD, so the un-SNAT'd reply
  matches ESTABLISHED and no INVALID drop can fire even under kube-proxy. ICMP
  echo masquerades by identifier, and inbound ICMP *errors* (frag-needed — the
  pod's PMTU signal for its own egress) are translated with the same
  embedded-header rewrite the bridge uses. **Both families**: the v6 pair
  (`masq_snat6`/`masq_reverse6`, node v6 address in the `node_ip6` map) gives
  pod ULAs — including a v6 VPC gateway's forwarded tenant traffic — an
  off-cluster return path, which the kernel rule never did. TCP/UDP/ICMP
  (other protocols don't egress — same practical envelope as before).
- **`iptables`** — the classic `-s <clusterCIDR> ! -d <clusterCIDR> -j
  MASQUERADE` kernel rule (with RETURNs for cozyplane-owned egress interfaces),
  for clusters that prefer netfilter to own NAT.
- **`off`** — the environment masquerades elsewhere.

Net effect of the pair: **cozyplane touches netfilter only if the cluster's
kube-proxy does.**

**Reverse-path filtering** ([#90](../../issues/90)). Without a kube-proxy the
datapath works under any `rp_filter` value, strict included, and the agent writes
none. The kernel checks a packet's source against the route back through the
device it arrived on; for a device with no IPv4 address, which every cozyplane
device is, even loose mode fails when that route uses another device
(`__fib_validate_source`: `no_addr` → `last_resort` → `e_rpf`). Three paths
used to reach that check, and each is closed:

- Default-network traffic from a remote pod to **this node** arrives on
  `cozyplane0`; the cluster-CIDR route makes the route back use `cozyplane0`.
- Traffic from a remote pod or a remote **node** to a **local pod** arrives on
  `cozyplane0` too; `from_overlay` redirects it into the pod's veth, so it never
  reaches the host stack.
- A VPC pod's ARP for `169.254.1.1` carries its VPC IP, which no host route
  reaches; `from_pod` answers it, so the kernel's proxy ARP never validates it.

**The gateway MAC** ([#96](../../issues/96)). Every host veth on every node has
the same MAC, `02:43:5a:50:4c:4e` (`GatewayMAC` / `GATEWAY_MAC`: `02` then ASCII
`CZPLN`), and it is the
answer to every pod's ARP for `169.254.1.1`; the kernel answers NDP for
`fe80::1` with the same address. A PortClaim cannot request it as `spec.mac`.
Two properties follow:

- **The gateway looks the same from every node.** A live-migrated guest keeps
  its neighbour entry for the gateway across the move, and it stays correct.
- **The CNI sets the MAC in the request that creates the veth**, so the kernel
  marks it set, not random. systemd-udevd's default `MACAddressPolicy=persistent`
  replaces a random MAC shortly after the interface appears and leaves a set
  one alone.

Delivery does not depend on either. `from_pod` marks every frame from the pod
as addressed to this host before anything else, so a packet handed to the host
stack is accepted whatever MAC the pod sent it to, and a veth whose MAC was
changed after creation keeps working.

Upgrading from v0.1.6 or earlier needs no step for traffic: pods that exist keep
their old host-veth MAC, and the mark makes that harmless. Two things are left
behind and are the operator's to clear: the `veth_macs` pin
(`rm /sys/fs/bpf/cozyplane/veth_macs` on each node), and the old MACs, which go
as pods are recreated.

Every other path passes on its own: a default-network pod's source has its
`/32` through its veth, and the north-south bridge's reply leaves `from_pod`
already sourced from the pod's fabric IP, whose `/32` points at the same veth.
**With an iptables kube-proxy** (its `KUBE-FORWARD` chain present when the
agent starts, the same check that installs the FORWARD ACCEPTs) the second path
goes through the kernel, because kube-proxy's conntrack must see replies to the
connections it DNATed, and they can come from any source (`kubernetes.default`'s
endpoints are node addresses). A remote pod's source still passes there via the
cluster-CIDR route, but a remote node's routes back via the uplink, so **the host
must keep `rp_filter=0` on both `all` and `cozyplane0`** (the kernel applies the
larger of the two) for node-to-remote-pod traffic. cozyplane writes no `rp_filter` in either mode.
An nftables kube-proxy is not detected, and kube-proxy must be running before the
agent starts.

### Source ports

A flow whose source the datapath rewrites holds a port of this node: `snat_rev` maps
`{proto, port, net, destination}` to the original source, and `snat_fwd` finds the
port from the other side. The insert into `snat_rev` that wins owns the port, and the
insert into `snat_fwd` that wins decides which port a flow has when its first packets
come on two CPUs. Every destination address and port has the whole range to itself:
13616 ports for the masquerade, 64000 for the north-south bridge. The bridge keeps its
flows in tables of its own, `bridge_rev` and `bridge_fwd`, so neither can fill the
other's.

The datapath only takes ports; the agent gives them back. Each packet stamps its flow,
and every 30 seconds the agent looks for flows past their idle timeout. The timeouts
are those of the kernel's conntrack:

| flow | timeout |
|------|---------|
| TCP, established | 5 days, or 7440 s once conntrack has forgotten it |
| TCP, opening, or after a FIN or RST | 120 s |
| UDP, one question and its answer | 30 s |
| UDP, more than that | 120 s |
| ICMP echo | 60 s |

Before it frees a port the agent asks the kernel's conntrack, which sees the same
connection by its original addresses. A connection the kernel still tracks keeps its
port however long it has been quiet. Conntrack's silence counts only once it has known
some flow of this node, and in the bridge only for the node's own connections: a pod's
packets may be handed over in eBPF, past the kernel's stack. Elsewhere the timeouts
decide alone.

Three things are shared, and each has a limit:

| what | limit | drop reason |
|------|-------|-------------|
| ports towards one destination | 13616 masquerade; 59904 bridge, and 4096 more for the node | `exhausted` |
| flows of one client address | 65536 in each pair of tables | `source_limit` |
| flows in a table | 524288 masquerade, 262144 bridge | `table_full` |

The node's own connections through the bridge, for example kubelet probes, have ports
and the last eighth of the table to themselves and are not limited per source.

From 80% of a limit the agent ends flows early, down to 70%: connections closed by
both sides or reset, then those that were never answered, both after 10 s, then UDP
flows quiet for 30 s. Within each group the clients with the most flows go first.
Established TCP connections are touched only from 95%, down to 90%, and only those
that have been quiet for 7440 s. What conntrack tracks stays.
`cozyplane_snat_evictions_total` counts them.

A flow that hits a limit is dropped and counted in `cozyplane_snat_drops_total` by
reason: a pod address must not leave the node. The agent then sweeps out of turn, but
spends no more than a tenth of its time on it. `cozyplane_snat_busiest_destination_ratio`
and `cozyplane_snat_busiest_source_ratio` show how close the busiest ones are to their
limits, and from 80% the agent names them in its log.

Ports are drawn at random, up to 256 times for a new flow. That finds a free one in
practice always up to 95% of the ports taken.

**Upgrade.** Older agents kept these flows in `ct_fwd`/`ct_rev`, without a timestamp
and without freeing them, and the pinned maps outlive the agent. A flow found there
moves to the new maps with its port when its client next sends, and new flows stay off
the ports still listed there. The timeouts of the rest count from the agent's start.
A TCP flow that conntrack would know and does not goes after 120 s. One it may not
know, in the bridge, goes after 7440 s: a connection with the default keepalive has
sent something by then. If more than 95% of the ports towards its destination are
taken, it can go after 15 minutes. A downgrade loses the flows in the new maps, so
open connections through the masquerade and the bridge reset once.

### Map-ABI upgrades — pinned-map reconcile & local-state rebuild

Maps are pinned by name and reused across restarts, so a release that changes a
map's shape (the 128-bit rekey was the first) cannot reuse the old pins: the load
fails and, before this mechanism, the agent crash-looped until the node was
rebooted to clear bpffs ([#7](../../issues/7)). The agent now handles it:

- **Reconcile pins at load.** Before loading, the agent checks every
  pinned-by-name map spec against whatever is pinned under `PinRoot`
  (`MapSpec.Compatible` — the same test map reuse applies) and **removes
  incompatible or unopenable pins**, so the load creates fresh maps. Removing a
  pin is invisible to running pods: the tcx links on their veths keep the old
  program → old map objects alive until re-attach below.
- **The host veth alias is the rebuild record.** `configureHostVeth` stores
  `cozyplane:1;net=…;gw=…;mac=…;ips=…` — exactly the `ports`/`locals` payload —
  as the veth's link alias at ADD. It is host-local (no API dependency), survives
  agent restarts, and dies with the veth. Nothing else persists this state:
  `locals`/`bridges`/`ports` are CNI-written and are *not* derivable from the
  agent's watches (default-network pods have no `Port` object at all).
- **Rebuild + re-attach at every agent start.** The agent walks the `cph*`/`cpg*`
  links: parses the alias and re-`Put`s the `ports` and `locals` entries;
  re-derives a VPC pod's `bridges` entry from the veth's scope-link fabric route
  (the one host route whose destination is not a pod address); then points both
  tcx links at the freshly pinned programs. The link is **adopted and its program
  swapped in place** (`Link.Update`), never replaced by a second link, so there is
  never an unfiltered window *and* never a second generation — see "one link per
  hook" below. Running this unconditionally
  (not just after an ABI break) also closes a second gap: previously an existing
  pod kept executing the *previous release's* program until the pod was
  recreated.
- **One link per hook — the datapath must never run two generations.** tcx is a
  program *list*: attaching a second link at a hook does not replace the first,
  it queues behind it, and the **older link runs first**. The agent therefore
  never attaches on top of itself. `ensureTCX` queries what is already attached
  at `(ifindex, direction)`, adopts the cozyplane link it finds and `Update`s its
  program to the current one, detaches any further cozyplane links, and only
  attaches fresh when the hook carries none of ours. Foreign tcx links (Cilium's)
  are identified by program name and left strictly alone.

  This replaces an assumption that proved false in the field: that removing a
  tcx link's bpffs pin drops its last reference and detaches it. On Linux 6.8 it
  does; on 6.18 (Talos) it does **not**. An agent rollout there left the previous
  generation attached at `from_uplink`, `from_overlay` and every pre-existing
  pod veth, ahead of the new one and reading map objects nothing updated any
  more — a datapath split in half. `DetachVeth` (CNI DEL) asks the kernel to
  detach for the same reason, rather than only unlinking the pin.
  See [bringup-field-notes.md](bringup-field-notes.md) §9.

- **Each load has its own tail-call table.** The kernel empties a program array
  once no process and no pin holds it, even while attached programs still call
  through it. Unpinned, `lb_prog` was empty from the agent's exit until every hook
  had the programs of the next one, and packets that needed a tail call, such as
  the masquerade of pod egress, were dropped. It is pinned under
  `PinRoot/tailcalls/<map ID>`, before anything is attached. It is not pinned by
  name, because the programs of two releases would then share one table for a
  while, and a slot or the maps behind it may differ between them. A minute after
  its start, and before its load, the agent unpins the tables that no attached
  program uses. The first update from a release without this still has the gap.

- **The program pins are swapped, not re-made.** `cozyplane_from_pod` /
  `cozyplane_to_pod` are pinned **pin-aside-then-rename**, so the path is never
  absent. The CNI plugin opens them on every ADD, and a remove-then-pin gap is
  not theoretical: it failed ~250 sandbox creations during one agent rollout.

- **The one-release gap.** A veth without the alias (created by a pre-alias CNI)
  cannot be rebuilt; after an ABI break such pods need a restart, and the agent
  logs each one. On a compatible restart they are unaffected — state lives in the
  maps, which are reused.
- **The walk also heals mis-masked veth addresses.** An early CNI wrote
  `fe80::1/0` (an 8-byte CIDRMask on the 16-byte address), whose on-link ::/0
  route — `default dev <veth>`, metric 256 — outranks a host's RA default and
  hijacks node v6 egress. The rebuild replaces it with the intended /64.
- **Stale entries are pruned, not just re-put.** A pod that dies uncleanly (its
  netns vanished, no CNI DEL) leaves `ports`/`locals`/`bridges` entries behind;
  a stale `locals` entry is not just a leak — once its VPC IP is reallocated to
  a pod on another node, the dead local entry shadows the remote route and
  blackholes same-node senders. The rebuild prunes any entry whose veth+alias
  witness is gone, checked per entry against the kernel at decision time — and
  because the CNI writes the alias *before* the map entries, a concurrently
  ADDed pod can never be falsely pruned.
- `snat_fwd`/`snat_rev` and `bridge_fwd`/`bridge_rev` across an ABI break are recreated empty: established
  bridge/floating flows reset once, like a conntrack flush. Acceptable.

Net effect: **an upgrade across a map-ABI change is a rolling DaemonSet update** —
no node reboots ([#7](../../issues/7) acceptance).

### Controller

`VPCReconciler` lists VPCs cluster-wide, assigns the lowest free VNI ≥ 100 to any
VPC without one, and sets `status.phase = Ready`. The allocation list goes to the
**API server directly (`APIReader`), never the informer cache**: the cache lags
the reconciler's own status writes, so back-to-back reconciles of two fresh VPCs
could both see a VNI as free and assign it twice — a **cross-tenant isolation
break** (two VPCs sharing a network id are one delivery domain, and a peering
whose CIDRs collide then overwrites the victim's own `networks` entry). Caught
live in the e2e once the map-recreation phase re-tested a VPC late enough.
Reconciles are serial (default MaxConcurrentReconciles=1), so live-list +
assign-before-return is race-free. The reconciler also **repairs duplicates**
(pre-fix clusters): if another VPC holds the same VNI, the deterministic loser —
younger by creationTimestamp, then namespace/name — clears its VNI and
reallocates; the winner keeps it. A conflicting status update just requeues.

`VPCBindingReconciler` holds each `VPCBinding` with a reap finalizer. On deletion
it deletes the `Port`s for `(consumer-namespace, vpcRef)` — unless another live
binding in that namespace still authorizes the same VPC — then removes the
finalizer. Deleting the Ports is what drives the agents' sever above (and the
remote-route cleanup on other nodes). (`*_controller_test.go` lock the VNI
selection, the finalizer lifecycle, the reap, and the another-binding-keeps-alive
rule.)

`VPCPeeringReconciler` is status-only (the agents program the datapath from the
halves' specs): it marks a half `Ready` when a reciprocal half exists and both
VPCs are Ready, surfaces `PeerMatched`/`VPCReady`/`PeerVPCReady` conditions and
the peer's VNI, and reverts to `Pending` when either input goes away. It watches
VPCPeerings (each half re-enqueues its reciprocal) and VPCs (each VPC re-enqueues
the halves referencing it). No finalizer — deleting a half has nothing to reap.

`PortGCReconciler` handles the two abandoned-Port cases the normal lifecycle
misses:

- it releases the sever finalizer from *terminating* Ports whose node no longer
  exists — the agent that would acknowledge is never coming back, and the
  workload died with its node;
- it **deletes live Ports whose claimant pod is gone** (the pod recorded in the
  Port's pod labels no longer exists, or its UID differs — the name was reused
  by a new pod). A pod that dies uncleanly (node reboot, forced eviction) never
  runs CNI DEL, so its Port leaks; for an ordinary pod that leaks an address,
  but for a **gateway pod it wedges the replacement forever** — the fixed `.1`
  claim fails `AlreadyExists` and the pod stays ContainerCreating. GC frees the
  name; the kubelet's next ADD retry claims it fresh. Claimed Ports
  (`claim-uid` label) are exempt — their PortClaim owns their lifetime, and a
  pod's absence must *not* release the pinned IP+MAC. Deletion still passes through the sever finalizer, so the owning node
  drains first (or PortGC's node-gone path releases it). Before deleting, the
  claimant's absence is confirmed against the API server directly — the
  informer cache could lag a *just-created* pod and GC would otherwise kill a
  newborn Port.

`GatewayReconciler` realizes a `VPCGateway` family with `nat.enabled` but **no
NAT address** as a per-VPC gateway Deployment (`cozyplane-gateway-<vni>`) in the
system namespace. A family with an address is realized in eBPF instead, through the
`NATGateway` the VPCGateway owns (docs/vpc-egress.md §7), so the reconciler
**deletes** the Deployment once `status.natAddress` is set.

`NATGatewayReconciler` allocates a NAT gateway's id, owns the LoadBalancer Services
that obtain its addresses (one per claim, or one per VPC family without claims),
and counts its `NATPortBlock` leases. `RouteTableReconciler` allocates table ids and
picks each VPC's default table; `RouteReconciler` sets each Route's state
(`Active` / `Unresolved` / `Conflict`); `NATPortBlockGCReconciler` deletes the
leases of deleted NAT gateways and of nodes gone for the grace period. On the agent,
`watchEgress` programs `vpc_routes`, `port_rt`, `nat_gw`, `nat_addrs` and
`nat_blk_owner`, claims, acks and releases leases, and sweeps expired flows out of
`nat_rev`/`nat_fwd` every 30 s. In the datapath, `from_pod` tail-calls `vpc_egress`
(lb_prog slot 4) for every off-VPC or peered packet of a VPC Port; `vpc_egress`
SNATs, rewrites to the FloatingIP or drops, or hands the packet back to `from_pod`
(slot 5) marked `RT_DONE`. Replies and ICMP errors to a NAT gateway address go from
`from_uplink`/`from_overlay` to `nat_reverse` (slot 6). The pod path is: a privileged
pod running `cozyplane-gateway` with the `gateway-for` annotation, Recreate
strategy (the `.1` Port claim cannot roll). Deletion (egress disabled or VPC
gone) finds Deployments by VPC labels — the VNI-derived name is unknowable
after the VPC is deleted, and a cross-namespace ownerRef is not an option.
Deployment events map back to their VPC, so a manually deleted gateway
self-heals.

### Why the plugin needs a kubeconfig

The plugin runs in the host mount namespace and can't read the agent pod's
service-account files, so the agent materializes a self-contained kubeconfig
(embedding its SA token + CA) at `/run/cozyplane/kubeconfig`
(`datapath.WritePluginKubeconfig`). The plugin uses it for the VPC lookup and
Port claims. The kubeconfig references a **tokenFile** (`/run/cozyplane/token`)
rather than embedding the token: bound SA tokens expire (~1h) and kubelet
refreshes the projected file, so the agent re-syncs the host-visible copy every
minute and the short-lived plugin reads it fresh per invocation.

## 5. Code structure (package by package)

```
bpf/overlay.c              the eBPF datapath (one tc program + four maps)
bpf/vmlinux.h              CO-RE kernel types (generated by bpftool; gitignored)

datapath/                  Go wrapper around the eBPF datapath
  bpf.go                   //go:generate bpf2go directive
  overlay_bpfel.{go,o}     generated bindings + compiled object (committed)
  datapath.go              Manager: Load/pin, Geneve device, remotes/networks
                           maps, uplink attach, LPM key/byte-order helpers
  attach.go                tcx link attach/detach (ingress/egress), pinned
  ports.go                 plugin-side access to the pinned `ports` map
  locals.go                plugin-side access to the pinned `locals` map
  peers.go                 agent-side access to the pinned `peers` map
  gateways.go              agent-side `gateways` map + from_overlay attach
  bridge.go                fabric /32 route + the pinned `bridges` map
  firewall.go              FORWARD ACCEPT + node masquerade (go-iptables)
  bpffs.go                 mount bpffs if absent (kind nodes)
  state.go                 AgentState published for the plugin (agent.json)
  kubeconfig.go            write the plugin kubeconfig from the SA token
  paths.go                 pin paths, device name, OverlayMAC, constants

cmd/cni/main.go            CNI plugin (ADD/DEL/CHECK), default/VPC/gateway paths
cmd/agent/main.go          node agent: datapath bring-up + sdn API watches
cmd/gateway/main.go        per-VPC egress gateway (forward + filter + SNAT)
cmd/sdn-controller/main.go controller-runtime manager
cmd/apiserver/main.go      aggregated API server entrypoint (scaffolded)

internal/controller/sdn/   VPCReconciler (VNI assignment), VPCBindingReconciler
                           (revocation reap), VPCPeeringReconciler (status),
                           GatewayReconciler (egress gateway Deployments)
internal/retry/            retry a startup step (first API call) with backoff
internal/cmd/server/       aggregated apiserver options/wiring (start.go)
internal/setup/            apiserver group registration + openapi merge

api/sdn/                    internal types + register + install
api/sdn/v1alpha1/           versioned VPC/Port types (kubebuilder markers)
pkg/apiserver/              apiserver framework (scheme, codecs, JSON codec)
pkg/registry/               REST storage (vpc, vpcbinding, vpcpeering, port)
pkg/generated/sdn/          generated clientset/informers/listers/openapi

config/crd/                 generated CRDs (how VPC/Port are served today)
deploy/                     agent DaemonSet, controller Deployment, RBAC
hack/                       codegen scripts; Makefile drives generate/build
```

### The two code lineages

- **Datapath / CNI** (`bpf/`, `datapath/`, `cmd/{cni,agent}`,
  `internal/controller`) is the working prototype.
- **Aggregated API server** (`pkg/apiserver`, `pkg/registry`, `internal/cmd`,
  `internal/setup`, `cmd/apiserver`) is the design-target serving path: the CNI
  chart ships the group as bootstrap CRDs, and the separate cozyplane-apiserver
  chart takes serving over via its APIService (control-plane.md).

## 6. Build & codegen

- **eBPF:** `go generate ./datapath` runs `bpf2go` (needs `clang`); `bpf/vmlinux.h`
  is produced by `bpftool`. The compiled `overlay_bpfel.o` is committed and
  embedded via `go:embed`, so plain `go build` needs no clang.
- **Kubernetes codegen:** `hack/update-codegen.sh` (deepcopy/conversion/defaults
  for the aggregated apiserver, plus clientset/informers/listers/openapi). The
  CRDs come from `controller-gen` over the kubebuilder markers.
- `make generate` runs the codegen; `make build` builds the binaries into `bin/`;
  the multi-stage `Dockerfile` builds all four binaries and bundles the upstream
  `host-local`/`loopback` plugins and `iptables`.

## 6a. The agent's memory is mostly eBPF maps, not heap

**Read this before you touch a map's `max_entries`, and before you believe a
memory graph.**

Since Linux 5.11 a BPF map's memory is charged to the **memory cgroup of the
process that created it** — so every pinned map cozyplane loads is charged to the
*agent's* container, for as long as the agent lives. And most of them are
**preallocated at load**: a `BPF_MAP_TYPE_HASH` or `LRU_HASH` without
`BPF_F_NO_PREALLOC` allocates all `max_entries` up front, whether or not a single
entry is ever written.

The footprint is dominated by a handful of maps:

| map | entries | preallocated? |
|-----|---------|---------------|
| `ct_fwd`, `ct_rev` | 262,144 each | yes (LRU) |
| `snat_fwd`, `snat_rev` | 524,288 each | no |
| `bridge_fwd`, `bridge_rev`, `snat_use` | 262,144 each | no |
| `svc_fwd`, `svc_rev` | 262,144 each | yes (LRU) |
| `np_ct` | 131,072 | yes (LRU) |
| `float_ct` | 65,536 | yes (LRU) |
| `np_allow`, `remotes` | 524,288 / 131,072 | no (LPM, on demand) |

That is ~100MB+ of kernel memory before a single packet is forwarded. **PERCPU**
maps are the sharp edge: a preallocated entry costs `value_size × nr_cpus`, so
growing a PERCPU value silently multiplies by the machine's core count.

### The failure mode, and why it is so hard to debug

The agent gets **OOM-killed while its RSS is ~10% of the limit**. Both numbers are
true at once:

- `container_memory_rss` counts **anonymous pages** — the Go heap. It looked fine
  (28MB against a 256Mi limit) right up to the kill.
- `container_memory_working_set_bytes` is what the **OOM killer** measures, and it
  **includes the kernel charge** — i.e. the maps. That was at the limit.

So the metric everyone habitually graphs is exactly the one that cannot see this.
The `dmesg` line says it plainly if you look — `anon-rss:28032kB` next to a
cgroup OOM — but nothing on a dashboard does.

**The signal:** `working_set_bytes` near the limit while `rss` (and
`container_memory_cache`) stay small. The difference is kernel/slab memory.

**The specific answer:** the agent publishes
`cozyplane_bpf_map_memlock_bytes{map=...}` (and `..._total`), read from the
kernel's own accounting in `/proc/self/fdinfo/<map fd>`. It names the map, so you
do not have to infer it. If the agent is being OOM-killed, look there first.

### Rules of thumb

- Do not preallocate a map that will hold tens of entries. Add
  `BPF_F_NO_PREALLOC` and size `max_entries` for the ceiling, not the budget.
  (Maps written only from userspace — `float_announce`, `vpc_counters` — cost
  nothing on demand.)
- Treat a PERCPU value-size increase as a per-core multiplication.
- The agent's memory **limit** must be sized for the map footprint, not for the
  Go heap. `256Mi` was marginal for years-worth of maps and finally broke when ~8MB
  of new ones landed.
- A map without preallocation counts at its full size too: `snat_*` and `bridge_*`
  are small until something opens many flows, and running out of memory then stops
  the sweep that would free them. `TestSweepFullTables` measures that case: about
  550 MiB with every table full, about 700 at the peak of a sweep. The limit is
  `1Gi`.

## 7. Known limitations / divergence from the design

Most of the design has since been built (all three policy layers, the north-south
boundary, Services, live migration, multi-tenancy). What remains divergent or
rough, as built:

- Overlapping VPC CIDRs are supported (net-scoped delivery, above); only
  *peering* overlapping VPCs is refused.
- The north-south bridge is eBPF NAT (its own `bridge_fwd`/`bridge_rev` table): TCP, UDP,
  ICMP echo (ping), and — for IPv4 — **ICMP errors** (dest-unreachable incl.
  frag-needed, time-exceeded, parameter-problem), for both fabric IPs and
  floating IPs. An error's *embedded* IP+L4 header is rewritten through the same
  NAT as the flow it describes (masq bridge: ct-keyed on the embedded `gw_port`;
  floating: stateless address swap), with every changed byte folded into the
  outer ICMP checksum — a receiver verifies that checksum, so a bad rewrite
  self-detects as a drop. Outward errors give clients port-unreachable and
  working UDP traceroute; inward errors deliver frag-needed to the pod, so
  IPv4 PMTU discovery through the bridge works (#3). Embedded *TCP* checksums
  beyond the 8 guaranteed L4 bytes are left untouched (Linux correlates errors
  by addresses+ports, not embedded checksums). **ICMPv6 errors** (dest-unreach,
  packet-too-big — the v6 PMTU signal, vital since v6 never fragments in
  flight, time-exceeded) traverse the v6 bridge the same way: outer address
  rewrites ride the ICMPv6 pseudo-header via `nat_addr6`, the embedded v6
  header has no checksum of its own, and the embedded (mandatory) UDP checksum
  is recomputed over its pseudo-header. Errors about echo flows and embedded
  packets behind extension headers are not translated.
- **Netfilter is now conditional** ([#10](../../issues/10), closed). The tenant
  datapath is netfilter-free; the cluster-egress masquerade moved to eBPF
  (`--masquerade=bpf`, the default), and the FORWARD-ACCEPT pair installs only where
  kube-proxy's `KUBE-FORWARD` chain exists — so cozyplane touches netfilter only if
  the cluster's kube-proxy does. It cannot be removed *entirely* under an iptables
  kube-proxy: ClusterIP replies must traverse the client node's conntrack. The
  pool-less gateway pod's internal filter still runs in its own netns.
- VPC egress is opt-in via a `VPCGateway` (`nat.enabled`), and coarse: it opens the
  internet, with no per-destination policy beyond SecurityGroups and no metadata
  endpoint yet. LoadBalancer ingress into a VPC is default-deny until the gateway
  admits it. A metadata endpoint is still missing (docs/vm-provisioning.md).
- The tenant API (`sdn.cozystack.io`) is served **only** by the aggregated
  apiserver — there is no CRD mode and no `apiserver.enabled` switch. Only
  `local.sdn.cozystack.io` (`FabricIP`) is a CRD (docs/api-groups.md).
- VNI allocation and Port IP selection are list-then-pick (atomic at the claim, but
  not high-concurrency optimized). (The plugin's kubeconfig token *is* refreshed
  now — it references a host-visible tokenFile the agent rewrites as kubelet
  rotates the projected SA token.)
- **A pool-less `VPCGateway` still launders.** `poolRef` is optional, so a
  `nat.enabled` gateway without one has no address to wear: it falls back to a
  gateway pod whose egress is SNATed to its fabric IP and then again to the
  *node's*, making the tenant indistinguishable from the platform on the wire —
  the one thing the eBPF VPC NAT exists to prevent. Requiring `poolRef` would
  delete `cmd/gateway` outright; open (docs/north-south.md).
