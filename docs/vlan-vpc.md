# VLAN-backed VPCs: a tenant network on a physical VLAN

Status: **DESIGN 2026-12-01; increments 1 to 5 built (§11).** Where building
it showed the design wrong, the text below was corrected and says so. A VPC whose transport is a
physical VLAN on the node uplink instead of the Geneve overlay. A VM attached
through a cozyplane `Port` gets an address in an external network (an external
VLAN, with the network's own router as its gateway), is reachable from that
network without NAT, and keeps its IP and MAC across live migration. This
document changes the design in writing where the overlay model does not fit, and
says so at each place (§3.3).

---

## 1. The problem

Workloads migrated from VMware arrive with an address in a network the platform
does not own: VLAN 139, subnet `10.139.0.0/24`, gateway `10.139.0.1` (the
external network's router), other hosts on the same VLAN that are not in the cluster. The
VM must stay in that VLAN, with that address, reachable by those hosts directly,
and the VLAN should be its only (primary) interface.

A cozyplane VPC today cannot do this, by construction:

- A VPC pod's interface is a `/32` with a link-local default route via
  `169.254.1.1`, answered by the host veth's `proxy_arp`
  (`cmd/cni/main.go:1047`, `cmd/cni/main.go:1096`). The guest is never on-link
  with anything.
- Off-VPC traffic is NATed or dropped: `from_pod` hands it to `vpc_egress` or the
  gateway, or drops it (`docs/internals.md:176`, `bpf/overlay.c:5474`). Nothing
  puts a tenant frame on a physical segment with its own source.
- East-west between nodes is Geneve-encapsulated (`bpf/overlay.c:5547`). A
  external host on the VLAN has no VTEP.
- Non-IP frames from a pod (ARP, RARP) end in the host stack
  (`bpf/overlay.c:5238`); they never reach a wire.
- IPAM allocates from network+2 and reserves `.1` for a future gateway
  (`cmd/cni/main.go:755`). In a external subnet `.1` is usually the external network's
  router and most other addresses belong to hosts cozyplane does not know.

What the overlay model gets right and must be kept for this case:

- the Port model: a pinned `{IP, MAC}` declared up front, bound by pods, kept
  across restarts and live migration (`docs/live-migration.md`, CLAUDE.md
  invariant 6). On a VLAN this matters more than on the overlay: the external network's
  router and hosts cache the VM's MAC, and only a preserved MAC lets a migration
  complete without anyone else noticing;
- policy at the two universal hooks, `from_pod` and `to_pod`, whatever the
  placement (`docs/design.md:135`);
- the dual-address bridge: the system fabric reaches the VM on its fabric IP
  (`status.podIP`), and the VM never sees the fabric (`docs/design.md:75`,
  `docs/internals.md:314`).

## 2. Summary of the design

| concern | overlay VPC (today) | VLAN VPC (this design) |
|---|---|---|
| transport between nodes | Geneve, VNI per VPC | the external VLAN, tagged on a node link |
| guest's view of the subnet | `/32`, gateway `169.254.1.1` | the real prefix, gateway = the external router |
| ARP / ND | the host veth answers for the link-local gateway | the guest's own ARP/ND goes to the VLAN; cozyplane answers nothing on the VLAN |
| north-south | `VPCGateway`, `NATGateway`, `FloatingIP` | the external router; no NAT; those objects are refused |
| addressing authority | cozyplane | the operator's `ProviderNetwork` (subnet, gateway, ranges); cozyplane allocates only inside declared ranges |
| who may create | a tenant, in its namespace | the operator declares the VLAN; a tenant's VPC binds to it only if the operator named that VPC (two halves) |
| pod attach | `VPCBinding` | `VPCBinding`, unchanged |
| identity, IP+MAC pinning | `Port` / `PortClaim` | unchanged |
| kubelet probes, Services | fabric bridge, masquerade to `169.254.1.1` | unchanged |
| live migration | guest announcement flips `spec.node`; maps re-pointed | the same flip; the physical switch relearns the MAC from the guest's GARP / QEMU's RARP |
| policy | `from_pod` / `to_pod`, Geneve TLV for identity | `from_pod` / `to_pod`; no TLV on a VLAN, so cross-node identity is inference only (§5.9) |

## 3. The model

### 3.1 L2 pass-through, with policy at the veth

A VLAN VPC is a set of Ports that are **switch ports on the external VLAN**,
with cozyplane's two hooks in front of each one. The guest is an ordinary L2
host: it ARPs for its neighbours and its router, and the frames it sends go to
the VLAN unchanged (its own source MAC and IP). Frames from the VLAN for a local
Port's MAC go to that Port's veth. The `Port` is still the unit of identity, of
policy and of migration; only the transport between Ports changes.

Cozyplane forwards by destination MAC on the VLAN side and keeps every IP-level
duty it already has (RPF, the fabric bridge, DNS steering, metering, security
groups) in the same hooks.

### 3.2 Rejected alternatives

- **Proxy ARP / L3 routing onto the VLAN.** The node would answer ARP on the
  VLAN for every local VM and route to it, and answer the VM's ARP for the
  router. It is an L2 claim on a network cozyplane does not own, which
  north-south tenet 3 rejects (`docs/north-south.md:73`), and it needs one node
  per address to win that claim, which is the announcer election that was built
  and deleted (`docs/floating-ha.md` §5). It also changes what the external network's
  router sees (the node's MAC instead of the VM's), so every migration becomes an
  ARP update on equipment cozyplane does not control. Pass-through makes the
  workload attract its own address, the way a physical host does.
- **A Linux bridge (or OVS) per VLAN with the veths enslaved.** The hooks would
  still run (`to_pod` is on the veth's egress), but delivery would move out of
  the hooks into a kernel FDB that learns MACs on its own: a staged migration
  target would be learned from its first frame, flooding would ignore isolation
  state, and the bridge would put the node on the external network's segment. CLAUDE.md
  invariant 1 asks for forwarding in eBPF; the forwarding needed here is small
  (§5.2 to §5.5).
- **macvlan or SR-IOV VFs for the VM.** Frames would bypass the host veth and
  with it `from_pod`/`to_pod`: no anti-spoofing, no security groups, no fabric
  bridge for probes. Placement independence is lost the same way.
- **Geneve to a VTEP gateway that bridges onto the VLAN.** Keeps the overlay
  untouched, but sends every VLAN frame through one box (north-south tenet 1
  rejects the hop, `docs/north-south.md:60`) and needs the gateway to answer ARP
  for the VMs on the VLAN, which is the proxy-ARP case again.

### 3.3 Where this changes the written design

- **`docs/design.md:181`** says cutover needs no gratuitous-ARP storm "because
  *we* own the overlay's forwarding tables". On a VLAN we do not own the
  forwarding tables; the physical switch does, and it learns from the guest's
  own announcement (§6). Cozyplane still emits nothing.
- **North-south tenet 7, "nothing crosses by default"**
  (`docs/north-south.md:96`). A VLAN VPC is on the external network's network from its
  first frame; there is no `VPCGateway` to declare the door. The door is declared
  by the operator instead: the `ProviderNetwork` names exactly one VPC (§4.2).
  Tenet 6 (every crossing counted) holds: both VLAN arms count per VPC (§5.11).
- **The VPC is no longer the only owner of its address plan.** Today
  `VPC.spec.cidrs` is the tenant's choice (`api/sdn/v1alpha1/vpc_types.go:35`).
  For a VLAN VPC the subnet, the gateway and the allocatable ranges belong to the
  external network and are declared by the operator.
- **Tenet "identity, not addresses"** (`docs/design.md:30`) holds inside the
  cluster: maps stay keyed by `{net, addr}` and VLAN VPCs may overlap other VPCs.
  On the wire, the VLAN's addresses are the external network's identity, and security
  groups against hosts that are not cozyplane Ports can only be expressed as
  CIDRs (§5.9).

## 4. API

### 4.1 `ProviderNetwork`: the operator's declaration of a VLAN

A new kind in `sdn.cozystack.io` (aggregated, cluster-scoped, operator-only like
`HostFirewall`, `docs/multitenancy.md` R9). It says what exists on the wire; no
tenant can write it.

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: ProviderNetwork
metadata: {name: vlan139}
spec:
  link:
    interface: bond0            # the parent link on each selected node
    vlanID: 139                 # 1..4094; omitted = untagged on the interface
    nodeSelector:               # nodes that carry the VLAN
      matchLabels: {topology.example/rack: r1}
  mtu: 1500                     # at most the parent's MTU
  subnet:
    cidrs: ["10.139.0.0/24"]
    gateway: 10.139.0.1         # the external router; never allocated
    allocationRanges:           # cozyplane's automatic allocation; empty = none
      - {start: 10.139.0.200, end: 10.139.0.239}
    excludeIPs: [10.139.0.2, 10.139.0.3]
  vpcRef: {namespace: tenant-acme, name: legacy}   # the one VPC this VLAN backs
status:
  vpcVNI: 1042
  nodes: {ready: 3, selected: 3}
  conditions:
    - {type: Bound, status: "True"}     # the named VPC references this network
    - {type: Realized, status: "True"}  # every selected node has the link up
```

Why a separate object and not fields on `VPC`: a VLAN ID on a tenant-owned VPC
is a field that selects a privileged thing, and RBAC cannot gate a field
(`docs/multitenancy.md:174`, R10). Writing `vlanID: 139` must not be how a tenant
joins someone else's network. The pod case was solved by moving the grant to an
object (`VPCBinding`); this is the same move.

Why the VLAN and the subnet live together: the subnet's gateway and its free
ranges are facts about that VLAN, owned by whoever owns the VLAN, and they must
not drift apart between two objects.

### 4.2 Binding a VPC to it: two halves

The tenant side is one field on `VPC`:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata: {name: legacy, namespace: tenant-acme}
spec:
  providerNetworkRef: {name: vlan139}   # immutable; absent = overlay VPC
  cidrs: ["10.139.0.0/24"]              # must equal the network's subnet.cidrs
  mtu: 1500                             # at most the network's mtu
```

The binding is live only while both halves agree: the `ProviderNetwork` names the
VPC (`spec.vpcRef`) and the VPC names the network (`spec.providerNetworkRef`).
This is the shape of `VPCPeering` (`docs/control-plane.md:427`): consent is
reciprocity, an unmatched half sits `Pending`, revocation is unilateral, agents
key the datapath on the two specs and not on status. It gives three properties
with no new verb:

- **The operator decides which tenant gets which VLAN** (only it can write
  `ProviderNetwork`).
- **The tenant decides that its VPC is VLAN-backed** (only it can write its VPC),
  so an operator cannot silently move a running overlay VPC onto a external network
  segment.
- **One VLAN backs one VPC.** A VLAN is one broadcast domain; two VPCs on it
  would be one network with two isolation stories. Exclusivity falls out of the
  single `vpcRef`.

`VPC.spec.cidrs` stays the field every consumer already reads (the `networks`
map, IPAM); the VPC is not `Ready` until it equals the network's `subnet.cidrs`
and the halves match. Immutability of `providerNetworkRef` is enforced in the
VPC update strategy, like peering refs: changing the transport of a VPC with live
Ports is not supported; a new VPC is.

Attach is unchanged: a pod still needs a `VPCBinding` in its namespace naming the
VPC (`api/sdn/v1alpha1/vpcbinding_types.go:25`, `docs/control-plane.md:390`).

Revocation: the operator clears `vpcRef` (or deletes the network); agents remove
the VLAN link programming for that net and every Port of the VPC is isolated
(frames dropped at both hooks), Ports and addresses kept. The Ports are not
reaped, matching how peering revocation drops traffic without deleting objects.

### 4.3 IPAM

Three sources, in order, all producing an ordinary `Port` named
`v<vni>.<ip>` (`api/sdn/v1alpha1/port_types.go:34`), so the atomic name claim and
everything downstream are unchanged:

1. **A requested address** (`PortClaim.spec.ip`,
   `api/sdn/v1alpha1/portclaim_types.go:35`). This is the main case: a VM
   migrated from VMware keeps the address it already has. Any address in
   `subnet.cidrs` is accepted except the network and broadcast addresses, the
   `gateway` and `excludeIPs`. It does **not** have to be inside
   `allocationRanges`: the ranges say where cozyplane may pick on its own, not
   which addresses the external network may assign.
2. **Automatic allocation** from `allocationRanges` only, lowest free first. No
   ranges declared means no automatic allocation: a Port without a requested
   address fails ADD with a clear error. That is the safe default on a subnet
   cozyplane does not own.
3. **External DHCP: not supported.** The Port model needs the address before the
   first frame (it is the Port's name, the RPF key and the probe DNAT target),
   and a lease can change behind it. With KubeVirt's bridge binding the guest's
   DHCP request is answered inside the launcher pod by KubeVirt's own server, with
   the address cozyplane put on the pod interface (`docs/vm-provisioning.md:34`),
   so a DHCP-configured guest still gets its pinned address; it just never talks
   to the external network's DHCP server. A guest that must hold a lease from the
   external network's server is an open question (§10, Q3).

`cmd/cni/main.go:940` (`claimIP`) gains the ranges and exclusions; the
network+2 start (`cmd/cni/main.go:755`) applies to overlay VPCs only.

### 4.4 What a VLAN VPC refuses

The external network's router is the VPC's boundary, so cozyplane's north-south objects
have nothing to do there. The registry rejects, for a VPC with
`providerNetworkRef`:

- `VPCGateway`, `NATGateway`, `RouteTable` targets other than local, and
  `FloatingIP` targets in it (there is no cozyplane egress to attach them to);
- `VPCPeering` halves (peered traffic is routed natively between nets, and for a
  VLAN VPC "natively" would mean putting overlay-VPC sources on the external network's
  VLAN; open question Q6);
- `ServiceVIP`s (`docs/services-in-vpc.md`): a VIP is drawn from the VPC's CIDR,
  which here is the external network's address space; open question Q7.
- `SecurityGroup`s, until §5.9 is built (Q4).

As built, a `RouteTable` naming a VLAN VPC is refused whole (a table with only
local routes has nothing to do), and the check runs when the referring object
is created or re-pointed. It is one-directional: a VPC created VLAN-backed
after a gateway or a peering half already names it is not refused. That is
safe because the VLAN arm takes a VLAN Port's frames before any of the overlay
north-south paths and never reads their maps; the objects are inert.

### 4.5 Pod and VM wiring

The CNI configures a VLAN VPC pod interface differently from an overlay one
(`cmd/cni/main.go:1019`, `cmd/cni/main.go:1047`):

- address with the subnet's real prefix (`10.139.0.42/24`), not `/32`;
- default route via `subnet.gateway`, on-link;
- a `/32` on-link route to `169.254.1.1` (the fabric bridge's masquerade source,
  §5.7), answered by the host veth's `proxy_arp` as today;
- MTU from the VPC.

KubeVirt's bridge binding hands the guest what is on the pod interface, so a
DHCP-configured guest gets the right prefix and the external router. A guest
with static configuration (the usual VMware case) keeps its own.

The VM must land on a node that carries the VLAN. Cozyplane does not schedule.
The agent labels each node on which it realized a network
(`providernetwork.sdn.cozystack.io/<name>: ""`), and the platform that renders
the VM (in Cozystack, the `vm-instance` chart) adds a matching node affinity. A
pod scheduled elsewhere fails CNI ADD with a reason naming the network. This also
keeps live-migration targets on VLAN-capable nodes, because KubeVirt reuses the
VM's affinity for the target.

## 5. Datapath

### 5.1 Realizing the VLAN on a node

The agent, for each `ProviderNetwork` that is bound and selects its node:

- creates `<interface>.<vlanID>` (an 8021q subinterface; the parent itself when
  untagged) with no addresses;
- sets `disable_ipv6=1`, `arp_ignore=8`, `accept_ra=0` on it, so the node never
  joins the external network's network: no DAD, no router solicitation, no ARP reply.
  The management network stays invisible from the VLAN, the same promise
  `docs/design.md:198` makes inside a pod;
- attaches `from_uplink` at its tcx ingress and records it in a new map
  `vlan_links` (`ifindex -> {net}`) and `vlan_nets` (`net -> {ifindex, mtu}`);
- adds each local VLAN Port's MAC to the subinterface's unicast filter (the
  mechanism macvlan uses; the kernel syncs it to the parent and falls back to
  promiscuous mode when the NIC's filter is full), and removes it when the Port
  leaves the node;
- sets the node label of §4.5 once the above holds.

**Correction (built):** the sysctls apply to a *dedicated* link only: a
subinterface the agent created and that carries no address. An untagged
network (`vlanID` omitted) uses the parent itself, and the parent is usually a
link the node already uses for its own traffic (on OCI, a VLAN attaches as a
secondary VNIC that also holds the node's address on that VLAN). Disabling IPv6
or ARP there would cut the node off. Such a link is **shared**: the agent
leaves its sysctls alone, records it as shared in `vlan_links`, and
`from_uplink` hands a frame the VLAN arm does not claim to the ordinary uplink
logic instead of ending it in the kernel (§5.3). On a shared link the node is
on the external segment by the operator's own configuration, not by
cozyplane's. The agent marks a subinterface it created (link alias), deletes
only such links, and never deletes a link it did not create.

Why a subinterface rather than `bpf_skb_vlan_push` on the parent: the kernel does
the tagging and the VLAN hardware filter, the link is visible to `tcpdump` and
`ip -s link`, its MTU is explicit, and the VLAN-side hook has its own ifindex to
key on. The cost is one netdev per VLAN per node, bounded by 4094.

### 5.2 Egress: the `from_pod` VLAN arm

For a packet from a VLAN VPC veth (`vlan_nets[srcnet]` hits), `from_pod` keeps
its existing order up to and including the fabric-bridge reply check
(`bpf/overlay.c:5447`): RPF (§5.8), the reply to `169.254.1.1`, the ServiceVIP
hairpin loopback, and DNS steering for the cluster DNS address. Then, instead of
`vpc_egress`, isolation and Geneve (`bpf/overlay.c:5474` onward), it tail-calls a
new `vlan_egress` program in a free `lb_prog` slot (fresh stack and verifier
budget; `from_pod`'s frame is already at 496 bytes,
`docs/security-groups.md:579`):

1. destination in `169.254.0.0/16`, `fe80::1` as an L3 destination, or any other
   cozyplane-internal address with no translation state: **drop**. A stale
   bridge reply must never leak to the external router.
2. destination MAC is a local VLAN Port of the same net (`vlan_fdb[{net, dmac}]`)
   and that Port is not staged: rewrite nothing, `bpf_redirect` into its veth.
   Same-node delivery goes through the destination's `to_pod`, exactly like
   `bpf/overlay.c:5532`.
3. broadcast or multicast: §5.5.
4. anything else: count (§5.11) and `bpf_redirect` to the VLAN link. No MAC
   rewrite, no NAT. The guest already addressed the frame to the right next hop
   (a neighbour's MAC, or the router's for off-subnet destinations).

Non-IP frames from a VLAN Port (ARP, RARP) take the same arm after ARP
inspection (§5.4, §5.8) instead of falling to the host stack at
`bpf/overlay.c:5238`.

### 5.3 Ingress: the `from_uplink` VLAN arm

`from_uplink` attached to a VLAN link (`vlan_links[skb->ifindex]` hits) runs a
separate arm before anything else in the hook:

1. **`PACKET_OTHERHOST` is the normal case here**, the opposite of the default
   uplink's first test (`bpf/overlay.c:6006`): frames for a VM's MAC are addressed
   to another host by definition.
2. source IP in `169.254.0.0/16` or source MAC equal to a local Port's MAC:
   drop. Nothing on the wire may pose as the bridge or as a VM that lives here.
3. unicast: `vlan_fdb[{net, dmac}]` hit → set `VLAN_MARK` on the skb and
   redirect into the veth, **staged entries included** (§6 is right and the
   earlier "not staged" here was not: a frame for a migration target reaches
   the node only once the switch learned the MAC there). Miss: the frame is
   not for a Port here (the switch flooded an unknown unicast).
4. broadcast and multicast: §5.4, §5.5.

**Correction (built): a frame the arm does not claim is passed, not dropped.**
On a dedicated link it ends in the kernel, which has no address there and
answers nothing (`arp_ignore=8`, IPv6 off), so the effect is the drop this
section meant. On a shared link (§5.1) it continues into the ordinary uplink
logic, because it may be the node's own traffic; dropping it would cut the
node off its own network.

`VLAN_MARK` is a new mark bit next to `GW_MARK` (`bpf/overlay.c:154`), set only
here and only in-kernel, so it is unforgeable from a pod in the same way the
gateway mark is (`docs/internals.md:222`).

None of the default uplink's logic (`masq_reverse`, `nat_addrs`, `floating`,
LB tail calls, the host firewall) runs for VLAN frames: those maps are not
net-scoped, and a external network address that happens to equal a floating IP, a NAT
address or a node address must not be captured.

### 5.4 ARP and ND: pass-through, with targeted delivery

Cozyplane answers nothing on the VLAN. It forwards the guest's ARP/ND and
delivers the VLAN's ARP/ND to the right Port.

From a VLAN Port (after the inspection in §5.8):

- ARP request for `169.254.1.1`: to the host stack, where the veth's `proxy_arp`
  answers, as today.
- ARP request whose target is a local Port of the same net: redirect to that
  Port only. The switch never hairpins a frame back out the port it came in on,
  so two VMs on one node could not resolve each other otherwise.
- any other ARP (requests for the router or remote hosts, replies, GARP) and
  RARP: to the VLAN link.
- IPv6: NS for `fe80::1` to the host stack (the bridge's v6 masquerade
  address); NS whose target is a local Port, redirect to it; RS, NA, other NS
  and DHCPv6 to the VLAN. The agent's RA responder and DHCPv6 server
  (`cmd/agent/main.go:374`, `docs/vm-provisioning.md:66`) skip VLAN veths: the
  external network's router advertises.

From the VLAN:

- ARP request (broadcast): if the target IP is a local Port of the net
  (`locals[{net, tip}]`), redirect to it only; otherwise pass it on as §5.3
  says (the kernel answers nothing on a dedicated link; on a shared one the
  request may be for the node itself).
- ARP reply or GARP: unicast replies follow §5.3; broadcast GARP from other
  hosts is delivered to every local Port of the net (§5.5) so guests can refresh
  their caches.
- NS to a solicited-node multicast: delivered to the local Port whose address
  matches the target; other NDP multicast follows §5.5.

### 5.5 Broadcast, unknown unicast, multicast

- **Unknown unicast from the VLAN**: dropped (§5.3). The switch floods it to
  every port; only the node that hosts the MAC has a `vlan_fdb` entry.
- **Broadcast and multicast from the VLAN**, other than ARP/ND above: cloned to
  every local Port of that net with `bpf_clone_redirect` in a bounded loop over a
  per-net array (`vlan_flood[net] -> {n, ifindex[64]}`), each copy through the
  destination's `to_pod`. No IGMP/MLD snooping in the first increment.
- **Broadcast and multicast from a VLAN Port**: to the VLAN link, and cloned to
  the other local Ports of the net (the switch will not send it back to this
  node).
- The bound of 64 Ports per VLAN per node is a verifier-friendly constant and an
  operational limit (§8).

As built: the copies are made by a `vlan_flood` program (`lb_prog` slot 8)
that both arms tail-call. From the wire, every broadcast or multicast frame
other than an ARP request for a local Port is copied, ARP requests for other
hosts included (guests ignore them; telling them apart is not worth the
verifier budget). The original then goes on as `from_uplink` would have sent
it: to the kernel on a dedicated link, and on a shared link back into
`from_uplink` (slot 9, marked so it skips the VLAN arm) because it may be for
the node itself. The CNI keeps the copy list as Ports come and go, under a
file lock shared with the agent, whose periodic pass rewrites it from the veth
records; the CNI refuses the 65th Port of a net on a node.

### 5.6 East-west and placement independence

| path | transport | egress policy | ingress policy |
|---|---|---|---|
| VM A → VM B, same node | `bpf_redirect` veth to veth | `from_pod` on A | `to_pod` on B |
| VM A → VM B, different nodes | tagged frame through the physical switch | `from_pod` on A | `to_pod` on B (after `from_uplink` on B's node) |
| external host → VM | the switch, then `from_uplink` | n/a | `to_pod` |
| VM → external host / router | `from_pod`, then the switch | `from_pod` | n/a |

Every packet into or out of a VLAN Port crosses `from_pod` and `to_pod`; locality
picks only between a redirect and the switch, which is invariant 3 restated for a
VLAN. There is no Geneve leg for VLAN VPC traffic: the agent does not program
`remotes` for VLAN Ports (`docs/internals.md:768`), and `migrate_fwd` is not
used (§6).

### 5.7 The fabric bridge when the gateway is the external router

Kubelet probes, Services backed by the VM, `virtctl` and anything else from the
system fabric reach the VM through the existing bridge
(`docs/internals.md:314`): `to_pod` DNATs `fabricIP -> vpcIP` and masquerades the
client to `169.254.1.1:gw_port` (`bpf/overlay.c:5634`). Nothing changes on the
forward half.

The question is which address the VM replies to, and the answer stays
`169.254.1.1`:

- An address inside the external subnet (the overlay VPC's `.1`) is not
  available: `.1` is the external router here, and any other address would have
  to be reserved from the external network and answered for on the VLAN, which is the L2
  claim §3.2 rejects.
- `169.254.1.1` never exists on the VLAN. The reply is caught in `from_pod` by
  destination IP (`bpf/overlay.c:5447`) whatever the destination MAC is, before
  the VLAN arm, and delivered on the default network as today.

Two guest behaviours to name:

- **Guest with the `169.254.1.1/32` route** (a container pod, or a VM configured
  by KubeVirt's DHCP, which passes the pod's routes): it ARPs `169.254.1.1`, the
  host veth answers, the reply never depends on the external network's network.
- **Guest with static configuration and no such route** (most VMware imports):
  it sends the reply to its default gateway's MAC. `from_pod` still catches it by
  IP, but the guest must first have resolved the external network router's MAC. With the
  router down and its ARP entry expired, probe replies stop. VMs rarely carry
  kubelet probes, but a Service backed by such a VM degrades with the external network's
  router. Recorded in §8.

**Correction (built):** for the static guest the reply reaches the host veth
addressed to the router's MAC, so the kernel classifies it `PACKET_OTHERHOST`,
and when the bridge's reverse half hands it up the host stack (the client is
the node itself: kubelet), `ip_rcv` drops it. The VLAN arm marks the frame
`PACKET_HOST` (`bpf_skb_change_type`) before the reverse half; the same holds
for a query steered to the node-local resolver, which a guest configured by
KubeVirt's DHCP (cluster DNS, router as gateway) sends to the router's MAC too.

`to_pod` must take a short path for frames carrying `VLAN_MARK`: skip
`dns_return`, `bridge_of`, `float_of`, `svc_return` and the `169.254.1.1` source
exemption (`bpf/overlay.c:5634`, `bpf/overlay.c:5645`). A external host may hold
an address that equals a fabric IP or a floating address (the external network's plan is
not ours), and a frame from the wire must never be DNATed by the bridge or
admitted by the bridge's exemption.

### 5.8 Anti-spoofing

On the overlay, a forged source only misleads cozyplane. On a VLAN it misleads
the external network's switch and router, so the check widens from IP to L2:

- **IP RPF**, unchanged: `locals[{srcnet, p.src}]` must be this veth
  (`bpf/overlay.c:5290`, `docs/security-groups.md:544`).
- **Source MAC** must equal the Port's pinned MAC (stored in `locals` already,
  `bpf/overlay.c:248`), for every frame including non-IP. A forged MAC would
  move the switch's FDB entry for another host, the external router included.
- **ARP inspection**: the sender hardware and protocol addresses must be the
  Port's `{MAC, IP}` (or `0.0.0.0` for an ARP probe). A VM claiming the router's
  IP in a GARP is dropped.
- **ND inspection**: source/target link-layer options must carry the Port's MAC,
  an NA's target must be one of the Port's addresses, and RA from a Port is
  dropped (a VM must not become the VLAN's router).
- **RARP**: the sender hardware address must be the Port's MAC.
- **Staged migration targets** pass these checks: they own the pinned identity,
  and the guest's announcement from the target must reach the switch (§6).

All drops count against `sg_drops[net]` as RPF does today.

**Correction (built):** the Port's identity for these checks is read from its
`vlan_fdb` entry, which carries the pinned address as well as the MAC, and not
from `locals`. A staged migration target has no `locals` entry, yet its
announcement must pass inspection. `locals` still serves targeted ARP.

### 5.9 Security groups

Membership, rules and the hooks are unchanged; what a VLAN lacks is the Geneve
identity TLV (`docs/security-groups.md:257`). So:

- **Same node**: as today. `from_pod` RPF authenticates the source, `to_pod`
  infers its groups from `sg_members[{net, src}]`.
- **Cross-node, between two Ports of the VPC**: stage-A inference
  (`docs/security-groups.md:246`), strengthened by the L2 binding: the source is
  given a Port's groups only if the frame's source MAC equals that Port's pinned
  MAC (a new `{net, ip} -> mac` map programmed for every VLAN Port in the
  cluster). Otherwise it is treated as a non-Port source.
- **From non-Port sources** (the router, external hosts, anything forged on the
  wire): `to_pod` applies the `from: {cidr}` rules (`sg_cidr`), keyed for these
  frames by `VLAN_MARK` instead of by the bridge/floating DNAT points that apply
  them today (`docs/internals.md:139`).
- **Egress** to non-Port destinations: the existing `to: {cidr}` source-side
  check in `from_pod`.

The honest limit: group identity across nodes on a VLAN is as strong as the
VLAN's own L2 security. Anyone with a port on that VLAN can send a frame carrying
a Port's `{IP, MAC}`. For VMs moved from a VMware port group that is the trust
model they already had; for rules between groups it is weaker than the overlay,
and the doc for security groups must say so.

### 5.10 New and changed maps

| map | key → value | written by |
|---|---|---|
| `vlan_nets` (new) | net → `{link ifindex, mtu}` | agent |
| `vlan_links` (new) | link ifindex → net | agent |
| `vlan_fdb` (new) | `{net, MAC}` → `{veth ifindex, flags (staged), pinned addr128}` | CNI at ADD, agent at cutover and rebuild |
| `vlan_vids` (new) | `{parent ifindex, VID}` → net, the guard of §5.12 | agent |
| `ports` | value gains `PORT_F_VLAN` (bit 30): a VLAN Port's veth, so `from_pod` hands it to the VLAN arm even after a revocation removed `vlan_nets[net]` (the Port is then isolated, never sent down the overlay path) | CNI |
| `vlan_flood` (new) | net → bounded array of local veth ifindexes | agent |
| `vlan_port_mac` (new) | `{net, addr128}` → MAC, every VLAN Port in the cluster | agent (Ports) |
| `locals` | unchanged; also used for targeted ARP/NS delivery | CNI |
| `remotes`, `migrate_fwd` | not programmed for VLAN Ports | agent |

All keys that carry an address are `addr128` (invariant 2).

### 5.11 Metering

`count_dir` counts in `to_pod` (`docs/internals.md:101`), so east-west between
two Ports is counted as today. VM-to-VLAN frames never reach a `to_pod`, so
`vlan_egress` counts them with the north-south counter as a new mechanism
`vlan` (the `count_ns` shape, `bpf/overlay.c:1051`).

**Correction (built):** VLAN-to-VM frames are counted as the same door's
inbound crossing (`ns[vlan][in]`, in `to_pod`'s `VLAN_MARK` path), not as
east-west `rx`: the external network is the VPC's outside, and counting its
frames east-west would also have charged the source's `tx` to the VPC itself.
Both directions of the door are then counted at the door, which is what
tenet 6 of `docs/north-south.md` asks.

### 5.12 Guards on the existing attachments

A VLAN frame passes programs that were not written for it, and each needs an
early exit for a tagged frame of a VLAN VPC:

- **`from_uplink` on the parent link.** On receive the kernel runs the parent's
  tc ingress before it hands the frame to the 8021q device, with the tag already
  in `skb->vlan_tci`. If the parent is also the node uplink, `from_uplink` would
  see external network frames first. Exit on `skb->vlan_present` with a VID in a
  `vlan_vids` set.
- **`from_pod` at the uplink egress** (`docs/internals.md:171`). A frame
  redirected to the subinterface is transmitted through the parent, where
  `from_pod` runs again: the masquerade (`masq_srcs` is the pod CIDR, which a
  external subnet can overlap) and `node_remotes` encapsulation must not touch
  it. **Correction (built):** the exit keys on `VLAN_MARK`, which `vlan_egress`
  sets on every frame it sends to the wire, not on the tag: a frame sent
  untagged on a shared parent carries no tag, and the mark survives the
  redirect and the 8021q transmit alike.
- **`to_pod`**: the `VLAN_MARK` short path (§5.7).

## 6. Live migration

The `Port`/`PortClaim` model is unchanged: the target launcher pod binds the
same Port, gets the same IP and MAC on its interface, and is staged until cutover
(`docs/live-migration.md:137`). What differs is who must learn the new location.

On the overlay, cozyplane re-points its own maps. On a VLAN, the physical switch
must move the VM's MAC from the source node's switch port to the target's.
Nothing else has to change: the router's and the external hosts' ARP entries map
the VM's IP to its MAC, and the MAC did not change. This is the reason IP and MAC
preservation matters more here than on the overlay.

The sequence:

1. KubeVirt resumes the VM on the target. QEMU sends RARP frames from the VM's
   MAC (its self-announce after incoming migration), and a guest with virtio
   guest-announce support sends a GARP or unsolicited NA itself.
2. The target's `from_pod` forwards those frames to the VLAN even though the
   Port is staged (§5.8). The switch relearns the MAC on the target's port. This
   is the cutover for every peer that reaches the VM through the switch; its
   latency is the switch's, not the control plane's.
3. The target agent's announcement listener (`datapath/garp_listen.go:80`) sees
   the same frame and patches `spec.node` (`docs/live-migration.md:100`). It
   matches GARP and unsolicited NA today (`datapath/garp_listen.go:119`); it
   should also accept a RARP whose source MAC is the pinned MAC, because QEMU's
   RARP carries no IP. That change helps overlay VPCs too.
4. On the flip, the target programs `vlan_fdb` (unstaged), `locals` and its
   unicast filter entry; the source removes them. Same-node peers on either node
   follow at watch latency.

**Corrections (built):**

- The source does not remove its `vlan_fdb` entry, it marks it staged. A guest
  that resumes on the source after a failed migration must announce itself
  through the anti-spoofing checks, which read the Port's identity from that
  entry; the CNI removes it with the source's veth. `locals` goes, as on the
  overlay, so same-node peers send to the switch.
- `from_uplink`'s "posing as a local Port" drop ignores staged entries: their
  guest lives elsewhere, so a frame from the wire with that MAC is the real
  one (the source's peers would otherwise lose the migrated guest's ARP).
- The listener receives every ethertype on the veth and **ignores frames the
  host transmits into it**. With the bounded flood (§5.5) the migrated guest's
  GARP reaches the source node from the wire and is copied into the source
  veth; a listener reading both directions would flip the Port straight back.

Choices that differ from the overlay:

- **`vlan_fdb` for a staged target is programmed at ADD but marked staged**, and
  the VLAN arm delivers to a staged entry only for frames from the wire. Frames
  for the VM's MAC reach the target node only after the switch learned it there,
  which happens only after the guest announced from there. Until then the target
  receives at most flooded copies, and the paused domain drops them. This makes
  the wire-side cutover independent of the API round trip.
- **Same-node peers keep the overlay's gap.** A VM on the target node talking to
  the migrated VM sends to the VLAN until `locals` flips, and the switch will not
  hairpin the frame back. The gap is the informer latency, sub-second on the dev
  cluster for the overlay (`docs/roadmap.md`, §5).
- **No `migrate_fwd` window.** The source node stops receiving the VM's frames
  as soon as the switch relearns; frames that still arrive there miss `vlan_fdb`
  after the flip and are dropped. Forwarding them to the target would need a
  transport between nodes for a VLAN VPC, which this design deliberately does
  not have.
- **A guest that never announces and a QEMU that does not RARP** leave the
  switch pointing at the source until the entry ages out or the VM sends its
  first frame (any frame from the VM teaches the switch). Most guests send
  something within seconds; a silent server is reached once it answers ARP for
  the next client. Listed in §8.

## 7. Who does what

| component | change |
|---|---|
| API (`api/sdn`) | new `ProviderNetwork` (cluster-scoped); `VPC.spec.providerNetworkRef` |
| aggregated registry | `ProviderNetwork` strategy (operator-only, VID 1..4094, subnet validation, one `vpcRef`); VPC update strategy keeps `providerNetworkRef` immutable; refusal of the kinds in §4.4 for a VLAN VPC |
| controller | `ProviderNetwork` status (`Bound`, `Realized`, ready nodes); VPC `Ready` only when halves match and CIDRs agree; same VNI allocation as any VPC (the VNI is the internal net id and never reaches the wire) |
| agent | realize the link (§5.1); node label; program `vlan_nets`, `vlan_links`, `vlan_flood`, `vlan_port_mac`; unicast filter per local Port; skip RA/DHCPv6 on VLAN veths; announcement listener accepts RARP; cutover programs `vlan_fdb`; local-state rebuild covers the new maps |
| CNI | VLAN pod interface (§4.5); IPAM with ranges and exclusions (§4.3); `vlan_fdb` at ADD (staged when the Port is elsewhere); refuse ADD on a node without the link |
| bpf | `from_pod` VLAN arm and `vlan_egress` (tail call); `from_uplink` VLAN arm; `to_pod` `VLAN_MARK` path; ARP/ND/RARP inspection; bounded flood; guards (§5.12) |

**What does not change:** overlay VPCs and their datapath; the default network;
`Port`, `PortClaim`, `VPCBinding`, `FabricIP`; Port naming and the atomic claim;
the fabric bridge and its masquerade address; the cutover controller and the
claim lifecycle; the four-hook model and the placement invariant; no netfilter,
fwmark or policy routing is added.

## 8. Failure modes and limits

| failure / limit | effect |
|---|---|
| the fabric drops frames from MACs or IPs it does not know (reported for OCI VLANs; field note 5 records the IP case for OCI VNICs, `docs/bringup-field-notes.md:135`) | VM traffic is black-holed with no error on the node. On OCI every Port MAC would have to be registered with the fabric; testing there needs that registration or a lab with a plain switch |
| switch port security / MAC limits | a node hosting many VMs exceeds the per-port MAC limit; new MACs are dropped |
| switch MAC-move protection | frequent migrations look like MAC flapping and can err-disable a port |
| the NIC's unicast filter is full | the kernel turns on promiscuous mode on the parent; correctness holds, CPU cost grows with the segment's traffic |
| more than 64 Ports of one VLAN on one node | broadcast/multicast beyond the bound is not delivered to the excess Ports; the CNI should refuse the 65th ADD instead |
| node without the VLAN | CNI ADD fails, the pod stays `ContainerCreating` with the reason; affinity (§4.5) prevents it |
| external network router down, guest without the `169.254.1.1` route | kubelet probes and Services reaching the VM through the fabric bridge fail once the router's ARP entry expires (§5.7) |
| the VMware original still running with the same IP | duplicate address on the external network's network; cozyplane cannot tell. An ARP probe (RFC 5227) by the agent at first bind would detect it (Q5) |
| operator clears `vpcRef` | every Port of the VPC is isolated at both hooks; addresses kept |
| agent restart | maps are pinned; `vlan_fdb` and the unicast filter are rebuilt from Ports and alias records, as `locals` is today (`docs/internals.md:827`) |
| MTU | no Geneve overhead: the VPC MTU can be the VLAN's MTU (1500 for most VMware imports). The fabric-bridge path between nodes still rides Geneve on the default network and is unaffected |
| several VLANs on one node | one subinterface and one net each; overlapping subnets across VLANs are fine (net-scoped maps). Bounded by 4094 VIDs and the NIC's VLAN filter |
| IPv6 | the design covers it (ND inspection, RA from the external router, `addr128` keys) but the first increment is v4 only; a dual-stack Port needs one requested address per family |
| underlay IPv4-only (#78) | irrelevant to VLAN VPC traffic, which has no tunnel |

## 9. Test plan

### 9.1 What kind and docker networks can prove

A new `test/vlan-e2e.sh`, in the shape of `test/two-link-e2e.sh` (kind nodes are
docker containers, so a second link is a docker network away). Two or three
nodes, all attached to one extra docker network that plays the switch. A Linux
bridge without VLAN filtering forwards tagged frames unchanged, so tags work
across it. A plain container on the same docker network with an `eth0.139`
subinterface is the external network router (`10.139.0.1`, forwarding to a second docker
network), and another is a external host (`10.139.0.10`).

Checks, each asserting behaviour and not text:

1. the subinterface exists on selected nodes only, with no addresses, IPv6
   disabled, and nothing from the node on a capture on the external host (no
   DAD, no RS, no ARP reply for node addresses);
2. a pod with a requested address reaches the external host and the router, and
   the external host sees the pod's real IP (no NAT) and its pinned MAC;
3. off-subnet: the pod reaches a host behind the external network router;
4. two pods of the VPC on the same node and on different nodes reach each other
   and resolve each other's MACs; a capture on the shared network shows the
   cross-node frames tagged 139 and the same-node ones absent;
5. kubelet probes pass on a pod whose default gateway is the external network router;
   with the router container stopped, a pod with the `169.254.1.1` route still
   passes;
6. anti-spoofing: from inside the pod, a forged source IP, a forged source MAC, a
   GARP claiming `10.139.0.1` and an RA are all absent on the external host's
   capture and counted in `sg_drops`;
7. isolation: frames on another VID do not reach the pod; an overlay VPC pod
   cannot reach the VLAN VPC; a external network frame whose destination IP equals a
   fabric IP is not DNATed;
8. broadcast from the external host reaches every VLAN Port on every node and no
   pod of another VPC;
9. migration emulated as `test/e2e.sh` does (two pods sharing a `PortClaim`,
   node change): after `arping -U` from the new pod (and a RARP frame), the
   external host reaches it on the new node, and the docker bridge FDB moved;
10. IPAM: no ranges and no requested address fails ADD; a request equal to the
    gateway or an excluded address fails; automatic allocation stays inside the
    ranges;
11. two-halves binding: a VPC naming a network that does not name it stays
    `Pending` and its pods fail ADD; clearing `vpcRef` isolates a running pod.

### 9.2 What needs real hardware

- KubeVirt live migration with real QEMU RARP and guest GARP timing, measured
  from a external host (packet loss during cutover);
- a physical switch: MAC move, port security, MAC-flap protection, flooding
  behaviour, VLAN trunk with many VIDs;
- NIC unicast filter limits and the promiscuous fallback under load;
- a VMware-imported guest with static configuration, Windows included (link-local
  replies, firewall profiles);
- the OCI VLAN behaviour of §8 with registered MACs, if OCI stays the lab.

## 10. Open questions

Decisions taken to build increments 1 to 3, each the option this section
proposed: Q1 two halves; Q2 `interface` + `nodeSelector`, no per-node
override; Q3 no external DHCP; Q4 SecurityGroups refused on a VLAN VPC for
now; Q6 peering with an overlay VPC refused; Q7 no ServiceVIPs in a VLAN VPC
(DNS steering for the cluster DNS address kept); Q9 `PortClaim.spec.mac` kept
as given; Q10 node affinity added by the platform's VM chart, the agent only
labels. Q5 (duplicate address detection) and Q8 (multicast beyond the bounded
flood, the 64-Port bound) remain open.

1. **Grant shape.** Two halves (`ProviderNetwork.spec.vpcRef` +
   `VPC.spec.providerNetworkRef`) as proposed, or a `use` virtual verb on the
   `ProviderNetwork` checked by SAR in the VPC create strategy (the
   `export`/`peer` shape)? The verb allows several tenants per network, which a
   VLAN should not have, and needs a ClusterRoleBinding per tenant.
2. **Per-node link names.** Is `interface` + `nodeSelector` enough, or do nodes
   name the trunk differently (bond0 vs eno1) and need a per-node override (an
   agent flag, a node annotation)?
3. **External DHCP.** Is there a real case for a guest holding a lease from the
   external network's DHCP server? Supporting it means learning the address from DHCP
   snooping and creating the Port after the fact, which breaks "declared up
   front" (invariant 6).
4. **Security groups on VLAN Ports.** Ship VLAN VPCs first without SG support
   (refuse a grouped Port in a VLAN VPC), or block on §5.9?
5. **Duplicate address detection** against the VMware original: an ARP probe by
   the agent at first bind, refusing ADD on a reply? It is the one moment two
   copies of the VM can coexist.
6. **Peering** between a VLAN VPC and an overlay VPC: refuse (proposed), or route
   overlay sources onto the VLAN, which means the external network's network sees
   addresses it does not route back?
7. **ServiceVIPs and cluster DNS** inside a VLAN VPC: VIPs from a reserved range
   in the provider network, or nothing? Should DNS steering run for a guest that
   uses the external network's resolvers anyway?
8. **Multicast** beyond flooding (IGMP snooping), and the per-node bound of 64
   Ports per VLAN.
9. **Pinned MAC source.** A VMware VM has a MAC already (often `00:50:56:...`).
   Keep it through `PortClaim.spec.mac` (no guest change, but a universally
   administered MAC moves to a new owner) or assign a new locally administered
   one (guest netplan and licences keyed to the MAC break once)?
10. **Who adds node affinity** for VLAN-capable nodes: the platform's VM chart
    (proposed), or a cozyplane mutating webhook on launcher pods?

## 11. Increments, in dependency order

Increments 1 to 5 are built; 6 and 7 are not, and the hardware half of check
9 (KubeVirt, a physical switch) has not been run.

1. **API and registry**: `ProviderNetwork`, `VPC.spec.providerNetworkRef`, the
   two-halves status, refusals of §4.4.
2. **Link realization in the agent**: subinterface, sysctls, node label,
   `vlan_nets`/`vlan_links`; no datapath yet.
3. **Unicast datapath, v4**: CNI interface and IPAM; `from_pod` VLAN arm and
   `vlan_egress`; `from_uplink` VLAN arm; `to_pod` `VLAN_MARK` path; the guards of
   §5.12; IP, MAC and ARP anti-spoofing; targeted ARP; metering. `test/vlan-e2e.sh`
   checks 1 to 7, 10, 11.
4. **BUM**: bounded flood both ways. Check 8.
5. **Migration**: staged `vlan_fdb`, RARP forwarding, the listener accepting
   RARP, cutover programming. Check 9, then KubeVirt on real hardware.
6. **Security groups** on VLAN Ports (§5.9).
7. **IPv6**: ND inspection and delivery, RA/DHCPv6 skipped on VLAN veths.
