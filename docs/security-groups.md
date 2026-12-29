# Security groups — intra-VPC policy

> One of three policy layers; which layer owns which flow (and why a
> SecurityGroup can never break kubelet probes) is recorded in
> [policy-layers.md](policy-layers.md).

**Status: v1 implemented and dev-cluster-validated (2026-07-06).** East-west
(intra-VPC, group-to-group) ingress enforcement is built and validated on a real
cluster. This is the first increment of `design.md` §7 ("Network identity &
security groups"). The remaining §7 surface (egress, peered-group references,
FQDN and specific-CIDR sources, the Geneve identity TLV) is v2 — the v1 shape is
chosen so those are additive, never a reshape. What is not built yet is called
out inline.

## Admission

The apiserver rejects a SecurityGroup whose:

- `vpcRef.name`, a rule's `group` or a peer `vpc.name` is not a DNS subdomain
  name (at most 253 bytes), or whose peer `vpc.namespace` is not a DNS label
  (at most 63 bytes);
- rule port is outside 0..65535 (0 means any port) or uses a protocol other
  than TCP and UDP. The agent narrows a port to 16 bits, so 65536 would
  otherwise become 0 and admit every port;
- `cidr` does not parse, or is longer than 64 bytes.

Lengths are checked before a value is parsed, and an oversized value is
reported without being echoed.

An object stored before these checks may hold a name they reject. An update
that leaves its spec alone (a label, a finalizer) is still accepted, so it can
be cleaned up; changing the spec requires valid names. For such an object the
controller clears the id and leaves the group `Pending`, and the agent compiles
none of its rules and skips rule ports outside the range.

## What §7 commits us to

- A **security identity** per port, derived from workload metadata, **scoped to
  its VPC** — identities never collide or leak across tenants.
- A port is attached to **`SecurityGroup`s** by name; rules reference *other
  groups* or CIDRs.
- Enforcement in eBPF at both universal hooks; placement-independent.
- Cilium compatibility is a non-goal; k8s `NetworkPolicy` stays honored on the
  default/system network only.

## The model (first increment)

A `SecurityGroup` is a **namespaced object in the VPC owner's namespace**, like
the VPC itself — groups are part of a VPC's own design, not something a
consumer namespace defines (contrast `VPCBinding`, which lives with the
consumer). One group belongs to exactly one VPC.

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: SecurityGroup
metadata: {name: web, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}            # local VPC, like VPCPeering
  ingress:
    - from: {group: lb}             # another group in the same VPC
      ports: [{protocol: TCP, port: 8080}]
    - from: {cidr: 0.0.0.0/0}       # any address, inside the VPC or outside
      ports: [{protocol: TCP, port: 443}]
```

Semantics, deliberately AWS-shaped:

- **A pod attached to no group ⇒ today's behavior** (allow-all intra-VPC,
  default-deny at the VPC boundary). Nothing changes for existing users.
- **A pod attached to any group ⇒ that pod's ingress becomes default-deny**, opened
  only by matching ingress rules of the groups it belongs to. Membership in
  multiple groups unions their rules.
- Rules are **ingress-only in v1**. §7 wants egress too; ingress is where the
  tenant-facing value is, and egress doubles the datapath work. The `ingress`
  field name leaves room for an additive `egress` in v2.
- **Stateful-shaped without a conntrack.** Enforcement gates TCP only on a *new*
  connection (SYN set, ACK clear); the reply direction of an admitted flow
  carries ACK and passes untouched. So a rule that admits `client -> web:80`
  lets `web` answer `client` even though `web`'s own group has no rule for
  `client` — AWS-stateful semantics for TCP with no per-flow state. UDP is
  gated statelessly (both directions), so intra-VPC UDP between grouped pods
  needs symmetric rules; most UDP (cluster DNS) takes the resolver/gateway path
  and never reaches this check. Non-TCP/UDP (ICMP) is not gated in v1, so PMTU
  and ping keep working to a grouped pod (a deliberate v1 gap).
- `from.group` references a group in the **same VPC**. Peered-VPC references are
  v2 (identity has to cross a trust boundary — the Geneve TLV). A peered source
  is in a disjoint CIDR (peering requires it), so it matches no group in the
  destination's VPC and is **dropped once the destination is grouped** — the
  AWS-shaped default-deny (chosen 2026-07-06). Until a v2 peer-group rule admits
  it, grouping a pod closes it to peered VPCs.
- `from.cidr` and `to.cidr` match a peer by address, wherever it is — see
  "CIDR rules" below.

## Membership: how a pod lands in a group

A Port is **attached** to groups by name. A group does not select its members.

- **A Port bound to a PortClaim** takes the claim's `spec.securityGroups`. It is
  the one part of a claim's spec that can change, so a running VM is moved
  between groups by editing its claim.
- **A Port without a claim** takes its pod's
  `sdn.cozystack.io/security-groups` annotation, a comma-separated list. The
  annotation speaks for the pod's primary interface only, and is ignored when
  that interface is bound to a claim.
- **A secondary address** (a claim with `parentRef`) takes its parent's groups.

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: vm-1, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}
  securityGroups: [web, monitored]
---
apiVersion: v1
kind: Pod
metadata:
  name: worker
  namespace: team-a
  annotations:
    sdn.cozystack.io/vpc: vpc-a
    sdn.cozystack.io/security-groups: web,monitored
```

The names are SecurityGroups of the Port's VPC, in the VPC's namespace. The
controller resolves them to ids in `Port.status.groups` and re-resolves when
the claim, the pod's annotation or a group of the VPC changes; a change takes
effect on the next new flow.

**A Port is attached to at most 16 groups** (`MaxSecurityGroupsPerPort`), and
the limit is refused where the list is written:

- the apiserver rejects a PortClaim that names more than 16 groups, a name
  twice, or a name that cannot be a SecurityGroup's;
- the CNI refuses to attach a pod whose annotation does, so the pod does not
  start unfiltered.

**A name that resolves to nothing closes the Port.** A Port attached to no group
is not filtered, so a misspelt name must not leave the Port with no groups. For
each name with no SecurityGroup in the VPC, or one that has no id yet, the
Port's `status.groups` carries the id 65535, which no group can hold and no rule
admits: the Port is default-deny, and stays reachable only through the groups
that did resolve. The Port's `GroupsResolved` condition is `False`
(`GroupNotFound`) and names the missing groups. The same holds for a pod whose
annotation is edited into an invalid list while it runs (`InvalidAnnotation`):
the Port is closed until the annotation is valid again.

**Who may attach.** Whoever writes the claim or the pod chooses its groups, as
they choose its VPC. A namespace admitted to a VPC by a `VPCBinding` can
therefore put its Ports into any group of that VPC. This is no wider than
before: with selectors the same namespace chose its pods' labels.

### Why not a selector

Until 2026-12 a group selected its members with a `podSelector`. Two things
made that unworkable:

- **The limit is the Port's, and nobody wrote to the Port.** Each group was
  valid on its own; the seventeenth match on a Port came from an unrelated
  object or a relabelled pod. No write could be refused, so the overflow could
  only be a condition on an object the user had not touched.
- **One pod, several interfaces.** A pod's labels selected every interface it
  had in a group's VPC, so two interfaces of one VM in one VPC's groups could
  not be told apart, and an interface in a newly attached VPC was unfiltered
  until some group there happened to select the pod.

RouteTables made the same choice for the same reason
([vpc-egress.md](vpc-egress.md) §2.4).

## Group ids

- The **numeric group id** is allocated by the controller per VPC, from 1 to
  65534, in `SecurityGroup.status.id`, assigned like VNIs (live-read allocator
  with deterministic duplicate repair). ids are per-VPC, since the datapath
  keys them by net, so distinct VPCs reuse the low ids freely.
- The limit of 16 groups is per Port, not per VPC: the datapath holds a Port's
  membership as a list of group ids, and a verdict walks the destination's list
  against the source's.

## Datapath (as built)

| Map | Key | Value |
|-----|-----|-------|
| `sg_members` | {net, VPC IP} (like `locals`) | the Port's group ids: up to 16, ascending, zero-terminated |
| `sg_rules` | {net, src net, group, src group, proto, port} | presence admits `src group` to `group` (`port` 0 = any port) |
| `sg_egress` | {src net, dst net, group, dst group, proto, port} | presence lets `group` send to `dst group` |
| `sg_cidr` | LPM {net, group, proto, port, address prefix} | presence admits the addresses to `group` |
| `sg_egress_cidr` | LPM {net, group, proto, port, address prefix} | presence lets `group` send to the addresses |
| `sg_drops` | {net} (PERCPU) | `u64` policy-drop counter |

A v4 range is stored in the NAT64 form, so its `/N` is `/(96+N)` behind the
key's 96 fixed bits.

Traffic between VPC pods is checked **at the destination**: in `to_pod`, the
hook every east-west delivery traverses, and in `from_overlay` when the source
node stamped its net (see the TLV below). Gateway-forwarded ingress (`GW_MARK`)
is left alone. `sg_l4` decides whether to check at all (TCP new-connection
only; UDP always) and reads the destination port. Then two verdicts, both of
which must admit:

- **`sg_admit`** (ingress). `sg_members[{dst net, dst}]` absent ⇒ admit: the
  destination is in no group. Otherwise, for each of the destination's groups:
  an `sg_cidr` entry covering the source address admits; else, for each of the
  source's groups, an `sg_rules` entry for the pair admits. Each probe is made
  for the exact port and for port 0.
- **`sg_egress_admit`** (egress). `sg_members[{src net, src}]` absent ⇒ admit.
  Otherwise, for each of the source's groups: an `sg_egress_cidr` entry
  covering the destination address admits; else, for each of the destination's
  groups, an `sg_egress` entry for the pair admits.

A denied packet is dropped and counted in `sg_drops[net]`.

Traffic across the VPC boundary has one group-less side. Inbound (the fabric
bridge, a floating IP, a LoadBalancer backend, a Port that a route targets) calls `sg_admit` with the
client marked as outside the VPC, so only `sg_cidr` can admit it. Outbound
(the NAT gateway, a floating IP, the gateway pod, a Port that a route targets) is
checked on the source's node by `ns_egress_ok`, which walks the source's groups over
`sg_egress_cidr`.

**Cost.** A verdict runs once per new TCP connection or per UDP packet. With
`d` groups on the destination and `s` on the source it makes at most
`2·d·(1+s)` lookups for ingress and `2·s·(1+d)` for egress, stopping at the
first that admits; a Port in two or three groups costs a dozen or two.

`sg_admit` and `sg_egress_admit` are `noinline` subprograms taking one
`sg_query` pointer, the shape `count_dir` has for the same combined-call-stack
reason; `ns_egress_ok` is inlined and makes no call, because `from_pod` cannot
host one. Two verifier lessons from the 6.12 kernel (which CI's 6.8 didn't
catch): several scalar arguments to a BPF-to-BPF call tripped a
register-liveness check (hence the single struct argument), and a `__u16` temp
kept in a caller-saved register across a `bpf_skb_load_bytes` call was
clobbered (hence loading the port straight into the out-pointer).

The agent syncs the maps: `sg_members` from Ports (`status.groups`), the rule
maps from SecurityGroups (resolving group names to per-VPC ids), and it seeds
`sg_drops` per VPC — the same diff-against-pinned-map pattern as ServiceVIPs.
The drop counter is exposed as `cozyplane_sg_drops_total` on the `:9411`
metrics endpoint.

### Why a list of ids, and not a bitmap

Until 2026-12-22 a Port's membership was a `u64` bitmap, one bit per group of
the VPC, and a rule's value was the bitmap of groups it admitted. That capped a
**VPC** at 62 groups (bit 0 unused, bit 63 a pseudo-group for "any outside
address"), and the 63rd group got no id and was silently not enforced. A cloud
network outgrows that quickly: one group per VM is a common pattern, and the
platform adds groups of its own.

The limit now sits where AWS puts it, on the interface. A rule is one map
entry per (group, peer group, port), so the maps grow with the rules written
and not with the groups in the VPC.

## CIDR rules

A `cidr` peer matches by address **wherever the peer is**:

- a pod of the VPC, or of a peered VPC, by its VPC address;
- anything else by the address it arrives with: the pre-masquerade client
  address for inbound traffic, the destination address for outbound.

So `from: {cidr: 0.0.0.0/0}` admits the pod's neighbours as well as the
internet, and `to: {cidr: 10.0.0.0/24}` covering part of the VPC's own range
lets a grouped pod reach the pods there, grouped or not. Either all-addresses
CIDR on ingress admits both families; on egress `0.0.0.0/0` covers v4
destinations and `::/0` covers both.

Until 2026-12-22 a CIDR matched only traffic across the VPC boundary, and
design.md §7 said rules never name internal ranges. That made `0.0.0.0/0` mean
"everything but my neighbours", which no other cloud's security groups mean by
it, and a rule naming a subnet of the VPC silently admitted nothing there.

Two things to know:

- **A VPC's range may equal a range outside it** — another tenant's, or the
  cluster's pod range. A prefix then names hosts in both address spaces. That
  was already true of a rule naming such a range before it matched in-VPC
  peers; a tenant that wants only its own pods names a group.
- **The address is as trustworthy as the group.** A pod's source address is
  checked against its own veth at `from_pod` (see the RPF section), and group
  membership is itself looked up by that address.

Within one group, covering prefixes need no union: an entry is presence, and
the longest match being present is enough. Across groups there is nothing to
shadow, because the group is in the key. That retires the compiler-side union
[#11](../../issues/11) needed.

## Control plane (as built)

- `SecurityGroup` — namespaced (VPC owner's namespace), aggregated-apiserver
  storage + CRD (both modes). Port gains a `/status` subresource for
  `status.groups`.
- **`SecurityGroupReconciler`**: per-VPC id allocation (live-read, ids
  1..65534, deterministic duplicate repair) → `status.id`/`phase`.
- **`PortMembershipReconciler`**: resolves the names a Port is attached to (its
  PortClaim's `spec.securityGroups`, else its pod's annotation, else the copy
  of that annotation the CNI left on the Port) → `Port.status.groups` and the
  `GroupsResolved` condition. Re-runs when the Port, a SecurityGroup of its VPC,
  its pod or a PortClaim of its namespace changes. The agent folds any
  `status.groups` edit into `sg_members` on its next resync.
- The **agent** compiles SecurityGroups directly into `sg_rules` (it does not
  read a controller-compiled form).
- **AuthZ**: the VPC owner manages groups — the object is namespaced in the VPC
  owner's namespace and its `vpcRef` is same-namespace (like VPCPeering), so
  owning the namespace *is* owning the VPC's policy. No new virtual verb.

## Validated on the dev cluster (2026-07-06)

Two groups in `vpc-a` (`client`, `web`; `web` admits `client` on TCP 80). With
pods `sgcli` (in `client`), `sgweb` (in `web`) and `sgnone` (in neither),
membership then being by label:
ids allocated 1/2, membership resolved, and enforcement
matched intent on all four cases — `sgcli→sgweb:80` open, `sgcli→sgweb:81`
dropped, `sgnone→sgweb:80` dropped (ungrouped source, default-deny),
`sgweb→sgcli:*` dropped (`client` has no ingress). Baseline (no groups) was
allow-all. `cozyplane_sg_drops_total` incremented per drop.

## Decisions (were review questions)

1. **Ingress-only v1** — accepted; `egress` is additive.
2. **Peered-VPC** — v1 **drops** peered traffic once the destination is grouped
   (AWS-shaped default-deny). Peer-group *rules* are v2 (need the identity TLV).
3. **Membership** — by `podSelector` at first; by attachment since 2026-12
   (see "Why not a selector").
4. **AuthZ** — owner-namespace-implies-policy-authority; no `policy` verb.
5. **Naming** — `SecurityGroup` (AWS familiarity).

## v2: peered-group references + the Geneve identity TLV (built + dev-cluster-validated)

**Goal:** a group in one VPC can admit a group in a *peered* VPC —
`from: {group: web, vpc: {namespace: team-b, name: vpc-b}}` — enforced
correctly and safely across the tenant trust boundary. Both stages are built and
validated on the dev cluster (2026-07-06).

### Why v1 can't do this, and why the TLV

v1 keyed everything by one net: a destination inferred the source's groups
from `sg_members[{dst net, src ip}]`. Two problems for a peered source (a
different net, disjoint CIDR):

1. **Id-space collision.** Group id 3 in vpc-a and id 3 in vpc-b are different
   groups. A rule that admits a peer group must name *which VPC's* id space.
2. **Spoofable identity.** Among mutually-peered tenants (a peers b and c), a
   pod in c can put a source IP from b's CIDR on its packet. At a's destination,
   `net_of(src_ip)` resolves it to b, and the inference reads *b's* membership —
   c impersonates b's groups. The source net must be **authoritative**, not
   inferred from a tenant-controlled field.

The **Geneve identity TLV** solves (2): the source *node* (trusted
infrastructure) stamps the real source net — taken from the source pod's own
veth, not the packet — into a Geneve option on encap. The destination reads it
instead of guessing. (1) is solved by keying rules on the source net too.

### Rule model (both stages)

The `sg_rules` key carries **`src_net`**: `{net, src_net, group, src_group,
proto, port}`. A same-VPC rule has `src_net == net`; a peer rule has `src_net`
= the peer VPC's VNI and `src_group` = the peer group's id there. The agent
compiles a peer rule by resolving the peer VPC's VNI (VPC lister) and the peer
group's id (it already lists SecurityGroups cluster-wide).

API: `SecurityGroupPeer` gains `VPC *VPCRef` (namespace+name). When set, `group`
names a group in that peer VPC. The apiserver validates the ref has both a
namespace and name and pairs with a group; verifying the VPC is actually a
declared peer is a later controller-condition check.

### Stage A — destination-side inference (functional, non-adversarial)

`to_pod` already computes `srcnet = net_of(src)` for both same-node and
overlay-delivered traffic. Change the membership lookup from
`sg_members[{dst_net, src}]` to `sg_members[{srcnet, src}]` (the source's *own*
net) and pass `srcnet` into `sg_admit`, which now looks up
`sg_rules[{dst_net, group, srcnet, proto, port}]`. This makes peer-group rules
match with **no TLV, no `from_overlay`/`from_pod` change** — correct whenever
source IPs aren't spoofed. It is the functional increment; it does not yet close
the cross-peer spoofing hole.

### Stage B — the TLV (authoritative, anti-spoof)

The tunnel metadata is only readable in `from_overlay` (the geneve device
ingress); once `deliver_local` redirects into the pod, `to_pod` sees a bare
inner packet. So enforcement splits by path:

- **Encap (`from_pod`)**: for a *grouped* source pod (the common ungrouped
  case stamps nothing, so no hot-path cost), stamp a Geneve option carrying the
  source net (`u32`) — 4 bytes of option data — alongside the existing tunnel
  key. It comes from the source node's own `ports` map (the pod's veth), so it
  is authoritative.
- **`from_overlay` (cross-node)**: read the option
  (`bpf_skb_get_tunnel_opt`). If present, look the source's groups up under
  *its* net, `sg_members[{option's net, src ip}]`, and enforce with `sg_admit`
  and `sg_egress_admit` *before* `deliver_local`; on admit set an `SG_OK` mark
  bit; on deny drop + count. If absent (an ungrouped source), fall through to
  `to_pod`'s inference.
- **`to_pod`**: if the `SG_OK` bit is set, skip (already enforced upstream —
  `skb->mark` survives the redirect, the same mechanism `GW_MARK` relies on).
  Otherwise enforce with the inferred source net (same-node traffic, and the
  no-TLV fall-through). Same-node has no over-the-wire spoofing surface, so
  inference is safe there.

The option carries no groups. Until 2026-12-22 it carried the source's group
bitmap, which the source node had looked up by the packet's source address —
the same lookup the destination node can make in its own `sg_members`, which
every agent fills from the same Ports. The option's type changed with its
layout (1 → 3). A node still accepts type 1 and reads only its net, so a
cluster mid-upgrade enforces in both directions: an old node ignores the new,
shorter option and falls back to inference.

This keeps `sg_admit` a single shared subprogram, and the `from_pod` stamping
is one `sg_members` lookup and a `bpf_skb_set_tunnel_opt` with an 8-byte opt.

**Trust result and its limit.** The TLV's **`src_net` is authoritative**: it
comes from the source pod's veth (`ports` map) on the source node, not from the
packet. So a mutually-peered tenant c cannot wear b's *net* — a rule keyed
`src_net = b` never matches c's traffic (its TLV says c). That closes the
cross-tenant impersonation the peering trust boundary is about. The source's
*groups* are looked up by the packet's source IP, so a pod could impersonate a
**co-VPC** peer's group by spoofing that peer's IP; `from_pod` source-IP RPF
(below) closes that.

Same-node and no-TLV traffic keep inference (`to_pod`); same-node has no
over-the-wire spoofing surface.

**Not yet:** the apiserver validation only checks a peer ref names a group with
a namespace+name; it does **not** yet verify a `VPCPeering` exists (an
unpeered ref simply never matches — a footgun, a cheap controller-condition
follow-up). A `migrate_fwd` re-encap during VM migration does not re-stamp the
TLV, so a migrated grouped VM's cross-node traffic falls back to inference for
the brief migration window.

### Validated on the dev cluster (2026-07-06)

vpc-a peered vpc-b (disjoint CIDRs, VNIs 101/102). vpc-a's `web` admits vpc-b's
`bclient`. Stage A (inference, same-node) and stage B (TLV, cross-node) both
correct: a cross-node vpc-b `bclient` pod reaches `web:80` (its TLV admitted in
`from_overlay`); a cross-node vpc-b pod in a *different* group (`bother`, id 2 —
colliding with vpc-a `web`'s own id 2) is dropped (the `src_net` key keeps the
id spaces distinct); an ungrouped vpc-b pod is dropped; same-VPC rules keep
working alongside.

## v2: north-south `from.cidr` (built + dev-cluster-validated)

**Goal:** a security group can admit *north-south* callers by source CIDR —
`from: {cidr: 0.0.0.0/0, ports: [{protocol: TCP, port: 443}]}` — so a grouped
pod can be exposed to (or restricted from) external / cluster-external clients.

**Semantics (decided 2026-07-06): AWS-strict default-deny.** Grouping closes a
pod's north-south ingress just as it closes east-west — once it is attached to *any* group
it, north-south is default-deny, opened only by matching `from: {cidr}` rules.
So a grouped pod that should stay world-reachable adds `from: {cidr: 0.0.0.0/0}`.
Ungrouped pods are unaffected (today's open behavior).

**The one thing that stays exempt: Kubernetes plumbing.** Invariant #7 —
"probes reach a pod on `status.podIP`" — is non-negotiable. Kubelet health
probes, the split-horizon DNS resolver's replies, and node-originated traffic
must never be subject to tenant SG policy.

The exemption is by **path, not source IP**. A first cut that exempted "source ==
the node IP" was tried on the dev cluster and **broke** — a grouped pod with a TCP readiness
probe went NotReady, because kubelet's probe to a pod's fabric IP does not carry
the node's own address as source (the `/32` route to the veth has no host IP to
borrow). What *is* reliable: kubelet reaches `bridge_forward` via the **kernel
`/32` route**, never passing a cozyplane source hook, whereas pod-originated
north-south is **eBPF-redirected** through `from_pod`/`from_overlay`. So those
redirect points stamp an `NS_MARK` bit, and `bridge_forward` gates only marked
traffic — host-originated kubelet probes arrive unmarked and are never checked.
`skb->mark` survives the redirect (the mechanism `GW_MARK` already relies on).
Floating IPs are gated unconditionally (external clients are never
node-originated — the fabric IP carries kubelet). The DNS-return path already
returns before any ingress check (reserved resolver port).

### What gets gated, and where

North-south to a VPC pod arrives at `to_pod` as traffic to a **fabric IP**
(`bridge_forward`, the `/32`/redirect path) or a **floating IP**
(`floating_forward`) — both currently return *before* the SG check, which is why
north-south is open today. Enforcement moves *into* those functions (v4 and v6),
right after the client address is known and **before** the `ct_fwd` gateway-port
allocation (so a denied packet leaks no connection state):

1. For the bridge path: gate only if `skb->mark & NS_MARK` (pod-originated);
   unmarked kubelet traffic is delivered untouched. Floating IPs gate always.
2. `sg_admit` with the destination pod, the packet's L4 port and the client
   address, marked as outside the VPC: the client has no groups, so only an
   `sg_cidr` entry of one of the pod's groups admits it. An ungrouped pod
   short-circuits to allow. No rule ⇒ drop (+ `sg_drops`).
3. On the bridge path every packet of a flow goes to the pod's port and decides
   the same way — no SYN-gate. A floating IP is SYN-gated for TCP, as east-west
   is: it is the pod's own address outbound too, so it also receives the replies
   to connections the pod opened, on an ephemeral port no rule names. UDP has no
   SYN, so a datagram a grouped pod sends from its floating IP leaves a
   reply-pin in `float_ct`: for 180 seconds after the pod last sent, datagrams
   from that address and port to the port it sent from pass without a rule.
   Every datagram the pod sends renews the pin, one it receives does not. A
   datagram that answers nothing needs a `from: {cidr}` rule. A pod leaves no
   pin for a peer that an ingress rule already admits to that port, so removing
   the rule cuts the peer off.

   Limits of the reply-pin:

   - A datagram the pod sends to a peer after its rule was removed is a pin like
     any other: a pod that goes on sending keeps the peer's answers coming.
   - `float_ct` is one LRU table of 65,536 entries per node, with no limit per
     VPC. A pod that sends to very many addresses and ports pushes out the pins
     of other pods on the node; a flow recovers when its pod sends again.
   - The table is local to the node. After a live migration answers are dropped
     until the pod sends from the new node.

   The SYN-gate is the same trade as east-west, but here the sender can be
   anyone on the internet: a grouped pod's floating IP receives TCP packets
   that are not a new connection (a bare ACK, SYN-ACK, RST, FIN or no flags at
   all) from any source and on any port. IPv4 fragments to a grouped pod's
   floating IP are dropped, because their ports and flags cannot be checked.

The east-west `to_pod` check is unchanged (it runs only for non-bridge,
non-floating traffic — those paths return earlier).

### Stages

- **Stage 1 — all addresses + kubelet exemption (built, dev-cluster-validated).**
  `from: {cidr: 0.0.0.0/0}` / `::/0`; enforcement in
  `bridge_forward`/`floating_forward` (+ v6) with the `NS_MARK` path exemption.
  Validated: a grouped pod with a TCP readiness probe stays Ready (kubelet
  exempt); a default-network pod is dropped reaching it (N-S default-deny);
  adding `from: {cidr: 0.0.0.0/0}` reopens it; an ungrouped pod is unaffected.
- **Stage 2 — specific ranges (built, dev-cluster-validated).** The `sg_cidr`
  LPM map (see "Datapath"). Validated: an exact `/32`, a covering `/24`, and
  non-matching ranges all resolve correctly.

Both stages now share one path: the all-addresses CIDR is a `/0` entry in
`sg_cidr`, and the pseudo-group it used to compile to is gone.

## v2: egress rules (built + dev-cluster-validated)

**Goal:** a group controls where its members may *send*, the mirror of ingress —
`egress: [{to: {group: db}, ports: [{protocol: TCP, port: 5432}]}]`.

**Semantics (decided 2026-07-06): symmetric default-deny.** Any group selecting a
pod closes its east-west egress just as it closes ingress: a grouped pod may
reach another VPC pod only if one of its groups' egress rules admits that pod's
group. A flow A→B is delivered only when **both** B's ingress admits A **and**
A's egress admits B (AWS ANDs the two directions). The peer form
`to: {group, vpc: {...}}` reaches a peered VPC's group, exactly like ingress.

A grouped pod reaches an **ungrouped** pod of its VPC only through a
`to: {cidr}` rule covering it: there is no group to name.

### Datapath

`sg_egress` mirrors `sg_rules`, keyed from the **source** side (see
"Datapath"). Enforcement stays at the destination — it has both identities —
right beside the ingress check and under the same TCP SYN-gate (only new
connections are checked; replies pass). A flow is delivered only if both
`sg_admit` and `sg_egress_admit` pass.

The source net is the one ingress already uses (inferred, or the authoritative
Geneve TLV for a cross-node source), so egress inherits the peered-group
anti-spoof for free.

**Off-VPC transit is exempt from the egress check.** *(This is about the legacy
**gateway-pod** path — the fallback for a pool-less `VPCGateway`. On the primary
eBPF VPC-NAT path the packet is SNATed and redirected out the uplink from inside
`from_pod` and never reaches `to_pod` at all, so the bug below structurally cannot
arise there; that path's own SG gate is its direct `ns_egress_ok` call.)*

A grouped pod's off-VPC
egress transits its VPC gateway: the packet is delivered onto the *gateway pod's*
veth, so `to_pod` sees `dstnet` = the gateway's net (the gateway is a VPC pod)
but the packet's destination is *not* a VPC address (it is the internet/cluster
IP). A naive east-west egress check treats this as `grouped source → ungrouped
destination` and drops it — silently breaking **all** TCP/UDP north-south egress
(ICMP is never gated, so it kept working, which is what made this subtle). The
fix: `to_pod` skips the SG block when the packet's destination is off-VPC
(`net_of(dstnet, p.dst) == 0`) — that is north-south transit, gated at the true
source's `from_pod` by `ns_egress_ok` (below), never a genuine east-west
delivery (which always targets an in-VPC address). The cross-node gateway path is
delivered through `from_overlay`'s gateway branch (the destination is not a local
VPC pod, so `local_of` misses and the TLV egress check is never reached), so it
needs no equivalent guard.

**A VPC endpoint is off-VPC egress.** Its address lies in the VPC's CIDR, but
the traffic leaves the VPC ([vpc-endpoints.md](vpc-endpoints.md)), so
`cozyplane_endpoint` gates it with the same `ns_egress_ok`: a grouped pod needs
a `to: {cidr}` rule covering the endpoint address.

### Control plane

`SecurityGroupSpec` gains `egress []{to: SecurityGroupPeer, ports}`. The apiserver
validates a `to.group` is set (and, for v1, rejects `to.cidr`). The agent
compiles each egress rule into `sg_egress` by resolving the destination group's
id and VNI (same lister walk as a peered ingress ref). Membership and id
allocation are unchanged.

**Validated on the dev cluster (2026-07-06).** A grouped `client` pod with no egress rule
can't reach `web` even though `web`'s ingress admits `client` (egress
default-deny); adding `client` `egress: {to: web, TCP 80}` opens `:80` (both
directions now allow) while `:81` stays closed; both same-node (inference) and
cross-node (the Geneve TLV carries the source's groups to `from_overlay`, which
now runs the egress check too) confirmed; removing the egress rule closes it
again. Loads clean on the 6.12 verifier with the second group-loop.

**Note on adopting egress:** because grouping now closes east-west egress,
existing ingress-only configs must add egress rules on the *source* groups for
their flows to keep working (a `client` group that reaches `web` needs
`egress: {to: web}`). This is the deliberate consequence of symmetric
default-deny.

## v2: north-south / external egress (`to: {cidr}`) (built + dev-cluster-validated)

**Goal:** a group controls where its members may reach *off-VPC* — the internet
and cluster, via the VPC's NAT gateway — by destination CIDR:
`egress: [{to: {cidr: 8.8.8.8/32}, ports: [{protocol: UDP, port: 53}]}]`.

**Semantics.** Consistent with east-west egress (symmetric default-deny): a
grouped pod's off-VPC egress is default-deny; a `to: {cidr}` rule opens specific
external destinations (`0.0.0.0/0` for "any"). Ungrouped pods are unaffected.

**Where it's enforced — and why source-side.** Unlike east-west egress, the
destination is not a cozyplane pod, so there is no `to_pod` to check at. The one
point every off-VPC flow passes is the source pod's `from_pod`, specifically the
**gateway path**: a VPC pod's off-net (`dstnet == 0`) traffic routes to the VPC's
NAT gateway, and the check sits right before that routing. Two things stay
exempt because they return *earlier* in `from_pod`:

- **Cluster DNS** — `dns_steer` redirects it to the node-local resolver before
  this point (plumbing, like kubelet ingress).
- **A grouped pod's replies** — the SYN-gate: only a new outbound TCP connection
  (SYN, no ACK) is gated; established/reply packets pass. UDP is gated per
  packet (stateless in the destination, so consistent).

`from_pod` is the tightest hook (it cannot host a BPF-to-BPF call), so the check
is **inlined**: `ns_egress_ok` does one `sg_members` lookup for the source's
groups, then for each of them up to two `sg_egress_cidr` LPM lookups (exact
port + any-port) on the destination address. `0.0.0.0/0` is just a `/0` entry.

**Coverage — all THREE north-south egress paths.** Every way a VPC pod can leave
calls `ns_egress_ok`, and each is an independent enforcement point:

1. **The eBPF VPC NAT** (`vpc_nat_snat`) — the *primary* path since
   [north-south.md](north-south.md) increment 2: a `VPCGateway` with a pool SNATs
   at the pod's own veth, with no gateway pod anywhere. It applies the same gate.
2. **The legacy gateway-pod path** (in the isolation block) — the fallback for a
   `nat.enabled` gateway with no pool.
3. **The floating path** — `floating_egress_snat`/`_snat6` call `ns_egress_ok`
   right after confirming the pod is floating and the destination external, before
   the SNAT.

A grouped floating pod is gated by its `to: {cidr}` rules exactly like a gateway'd
one; ungrouped pods, replies (SYN-gated) and ICMP pass. And the source-spoofing gap —
a co-VPC pod forging a same-VPC IP to borrow egress groups — is closed by
**`from_pod` RPF** (§ anti-spoof, above): the forged packet is dropped at its
origin veth before either egress gate ever sees it.

**Validated on the dev cluster (2026-07-07).** A grouped `client` pod's off-VPC egress to a
node IP (`10.4.100.13:6443`, reached through the vpc-a NAT gateway) is
default-denied with no egress rule; `egress: {to: {cidr: 0.0.0.0/0}, TCP 6443}`
opens it, as do a covering `10.4.100.0/24` and an exact `10.4.100.13/32`, while an
unrelated `10.99.0.0/16` stays closed; removing the rule re-closes it; an
ungrouped pod is unaffected throughout. **The off-VPC-transit fix was essential**
(see the egress-rules section): before it, the pod→gateway hop was dropped by the
east-west egress check — grouped TCP/UDP north-south egress was fully broken (only
ICMP, never gated, worked). East-west enforcement is unchanged by the fix (an
in-VPC destination is still gated: `client`→`web` needs both directions).

## v2: `from_pod` source-IP RPF (anti-spoof) — BUILT

The load-bearing gap. SecurityGroup **membership is keyed on the source
address**: `sg_members[{net, src_ip}] -> groups`. So a pod that forges a
co-VPC neighbour's IP inherits that neighbour's groups — every ingress rule that
admits them, and (via `sg_egress`) every north-south `to: {cidr}` allowance they
hold. The address *is* the credential, and it was unauthenticated.

The Geneve TLV does **not** close this: it vouches for the source's *net*,
and the groups are looked up by the packet's source address on every path. RPF
at `from_pod` is the one fix for all of them.

**The check.** Every local pod's veth registers its `{net, VPC IP}` in `locals`
(dual-stack: one entry per family), all pointing at that veth's ifindex. So the
source's honesty is a single lookup: `local_of(srcnet, p.src)` must return an
endpoint whose `ifindex` is the veth the packet actually arrived on. A forged
co-VPC address resolves to a *different* veth (or, for a remote/nonexistent
address, to nothing) — ifindex mismatch, drop. Placement-independent by
construction: the same-node path is now exactly as trustworthy as the wire,
because a forged packet never reaches delivery or the encap.

Scope and exemptions:
- **VPC pods only** (`srcnet != 0`). Gateway legs (`is_gw`) are exempt: they
  legitimately forward off-VPC traffic whose source is not a local pod. The
  default network (net 0) has the identical mechanism for NetworkPolicy
  (`np_ident` keyed on the address); RPF there is a follow-up, tracked
  separately — it is the same one-lookup shape.
- **A Port that a Route targets** may also send from the route's destination
  (docs/vpc-egress.md §3.4). It cannot send from an address of its VPC other than its
  own, so it gains no neighbour's groups.
- Runs before DNS steering / isolation / the encap, so a spoofed packet is
  dropped at its origin veth and never influences any downstream identity
  decision.
- **Stack:** `from_pod` hosts no BPF-to-BPF callee (496-byte frame, the 544
  lesson). The `local_of` probe is inline (its `local_key` shares the frame slot
  the hook's other `local_of`/`sg_members` keys already use), and the drop is
  counted inline against `sg_drops[srcnet]` — the existing per-VPC counter,
  since a spoof is a security-group drop. A dedicated metric can split later.

## v2 backlog (remaining)

FQDN sources (rejected — a DNS-snooping engine is out of scope); ICMP rules; a
real conntrack to replace the TCP SYN-gate (shared with NetworkPolicy and the
host firewall — solve once, not three times); peer-existence validation for peer
refs; net-0 RPF for NetworkPolicy identity (same shape as above).
