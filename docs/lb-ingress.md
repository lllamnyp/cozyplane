# LoadBalancer ingress — delivery for LB IPs, eBPF-native

**Status: IMPLEMENTED** — increments 1 and 2 (both families, net-0 and
VPC-pod backends), `loadBalancerSourceRanges`, external NodePort, and
`externalTrafficPolicy: Cluster` (forwarded through the receiving node by
default, DSR as an opt-in), source preserved in every mode.
Tracks [#13](../../issues/13). As-built notes are inline below.

## Scope: delivery, not provisioning

Allocating a public address, provisioning a load balancer, and attracting
traffic to a node are **wildly implementation-dependent** — a cloud CCM, a
MetalLB install, an appliance, or a human with a console can each own them,
and none of that is cluster networking. The CNI's responsibility begins when
a packet addressed to a Service's LB IP **arrives at a node** and ends when
the reply leaves it.

The acceptance thought-experiment (review, 2026-07-10): manually create a
cloud load balancer in destination-preserving mode (OCI's NLB has exactly
this), point it at the node hosting the backend pod, create a
`type: LoadBalancer` Service, and hand-fill `status.loadBalancer.ingress`
with the LB's address. **That must work.** Today it doesn't — the packet
arrives with `dst = lbIP:port` and dies: socket-LB never sees it (no local
socket syscall), the floating map misses, the kernel owns no such address.
The missing per-packet DNAT is the entire feature.

So cozyplane consumes `status.loadBalancer.ingress` — *whoever* wrote it —
and implements the dataplane half of the Service contract:

1. **The API is the Kubernetes Service, read-only.** cozyplane allocates
   nothing, announces nothing, and writes nothing to the Service. The
   upstream `ipMode` field models exactly this boundary:
   `ingress[].ipMode: VIP` (default) means "dataplane, intercept this IP";
   `ipMode: Proxy` means "the LB proxies — hands off". cozyplane honours it.
2. **No NodePort in the path** (MetalLB precedent; external NodePort stays a
   separate, low-priority item).
3. **`externalTrafficPolicy: Local` is the supported mode and preserves the
   client source**: deliver only to node-local ready backends, no second
   hop, no masquerade.

Who attracts the traffic composes freely underneath:

- **Cloud LB** in destination-preserving mode, pointed at backend-hosting
  nodes (manually or by a CCM).
- **MetalLB** on-prem — controller does IPAM + status, speaker does the L2
  answer; cozyplane replaces only the kube-proxy *delivery* MetalLB assumes.
  (Earlier drafts had cozyplane "replacing MetalLB"; wrong boundary — it
  composes with it.)
- **Static routing** of the LB prefix at the ToR to the right nodes.

## What already exists

- **`cozyplane-kpr`**: per-node DaemonSet, watches Services + EndpointSlices
  with plain client-go, already writes this node's pinned `svc_vips` map at
  net 0 (ownership partitioned by net) — the natural owner of "which LB rows
  does *this node* program".
- **`svc_fwd`/`svc_rev`**: per-node flow pinning with the avalanched
  multiply-shift backend selection.
- **`from_uplink` / the floating exit**: uplink ingress hook and the
  `bpf_redirect_neigh` reply path out the uplink.
- **The bridge**: fabric→VPC translation for VPC-pod backends
  (services-in-vpc.md § Composition).

## Design

### Control plane: read the Service, program local rows

Each node's kpr derives its rows from objects as written:

- For every Service with `status.loadBalancer.ingress[].ip` set and
  `ipMode` VIP (or unset): for each ingress IP × service port, a
  `svc_vips[{net 0, lbIP, proto, port}]` entry whose backend set is
  **this node's ready endpoints only** (from EndpointSlices'
  `nodeName` + readiness). `externalTrafficPolicy: Local` is thereby a
  per-node table filter, not a datapath mode — and a node with no local
  ready backend has **no row**, so traffic mis-attracted to it falls
  through and is not served, which is `Local`'s contract.
- No allocator, no announcer, no election, no leader: kpr's existing
  event-scoped reconciler gains one more input field. Multiple ingress IPs,
  IP changes, and Service deletion are ordinary row diffs.

### Datapath: `from_uplink` in, `from_pod` out, all state node-local

- **Inbound** (`from_uplink`): dst = `lbIP:port` probes net-0 `svc_vips`
  (a miss falls through to today's floating/pod path unchanged). Select a
  backend (all local by construction), pin the flow in `svc_fwd`/`svc_rev`,
  DNAT `lbIP:port → podIP:targetPort`, **keep the client source**, deliver
  by identity to the local veth.
- **Reply** (`from_pod`): the `svc_rev` hit un-NATs
  `podIP:targetPort → lbIP:port` and `bpf_redirect_neigh`s out the uplink —
  the floating egress exit. All NAT state lives on the one node both
  directions traverse.
- **VPC-pod backends**: the DNAT target is the pod's *fabric* IP; the bridge
  translates fabric → VPC as for any north-south flow, but its client
  masquerade is **suppressed for pinned LB flows** — source preservation is
  the point, and the masquerade's only guarantee (reply returns through the
  same node) already holds. `to_pod` sanctions the flow by its `svc_rev` entry.
  **Two gates run at the DNAT point, in this order:** first `vpc_ingress[net]` —
  LoadBalancer ingress into a VPC is **default-deny**, opened only by that VPC's
  `VPCGateway` setting `ingress.loadBalancer` — and only past it does
  `ns_sg_admit` apply the SecurityGroups. A VPC with no admitting gateway is
  refused before SGs are consulted at all, and the refusal is counted in
  `ns_denied[loadbalancer]`. Naming a VPC pod as a Service backend is no longer
  enough to reach it: the tenant must have opened its own door
  ([north-south.md](north-south.md) tenet 7).
  **Both gates run on the node the pod is on.** `bridges` is node-local, so the
  node that received the packet cannot tell that a remote backend is a VPC pod:
  under `etp: Cluster` it forwards, and `lb_dsr` on the backend's node
  applies the same two gates and counts the crossing. The packet still carries
  the client's address there, so a `from.cidr` rule matches the client and
  never a node. While agents are being
  upgraded, a backend node that still runs a version without the check in
  `lb_dsr` admits DSR'd traffic regardless of the switch.
  **A VPC backend that has left the node is dropped.** After a live migration's
  cutover the row can still name the source pod until whoever writes the
  EndpointSlice catches up; the source node then has the pod's `bridges` entry
  but no `locals` entry. `lb_ingress` and `lb_dsr` drop such a packet, before
  any rewrite or flow state. They do not forward it to the target: the reply
  would have to leave the target node as the frontend, which needs the state
  DSR pins there and the underlay permission DSR needs
  ([live-migration.md](live-migration.md) § LoadBalancer traffic).
- **v6**: same composition; both families in scope (increment 2).

### `externalTrafficPolicy: Cluster` — any node, any ready backend

`Cluster` means the node that receives the traffic delivers it to any ready
backend in the cluster. The textbook implementation adds a client SNAT at the
receiving node so the reply returns through it — kube-proxy's shape, which
forfeits the client source and needs a port range carved against the egress
masquerade. cozyplane keeps the client source in both of its modes, which
differ only in where the reply leaves the cluster:

| | reply leaves from | needs from the underlay |
|---|---|---|
| **forwarding** (default) | the node that received the request | nothing beyond what `Local` needs |
| **DSR** (`CLUSTER_DSR=true` on kpr) | the backend's node | every backend-hosting node may source the frontend address |

Common to both:

- **kpr** writes `Cluster` rows with the cluster-wide ready backend set (`Local`
  keeps the node-local set). NodePort's upstream default is `Cluster`, and a
  plain ClusterIP Service carrying `spec.externalIPs` has no policy and is
  treated as `Cluster` too.
- **`lb_ingress`** selects among all of them (sourceRanges and the `svc_fwd`
  flow pin at the receiving node are unchanged, so one connection stays on one
  backend). A backend that resolves locally takes the existing path. A remote
  one is DNAT'd (client source untouched) and encapsulated to its node —
  `remotes` at net 0 already maps pod addresses to nodes — with a Geneve option
  carrying `{lbIP, port}`, the identity the reply must assume.
- **`from_overlay`** (net-0 branch), on seeing the LB option, tail calls
  `cozyplane_lb_dsr` (`lb_prog` slot 1): resolve the inner destination — a
  `bridges` hit is a VPC-pod backend (the VPC's `vpc_ingress` switch and its
  SecurityGroups are checked here, where the pod is local, against the client's
  own address, and the crossing is counted here; DNAT fabric → VPC IP) — pin
  `svc_rev` with the option's identity, and deliver locally.

**Forwarding, the default.** kpr sets `SVC_F_LB_VIA` on the row; `lb_ingress`
passes it on as `LB_OPT_F_VIA` in the option and pins the flow's arrival link
on the receiving node (`svc_rev`, `lb=3`, keyed by the frontend). On the
backend's node `lb_dsr` pins `lb=2` and records the node the packet came from
in `lb_via`. The reply meets that pin in `lb_return` at the backend's
`from_pod`: the source is restored to the frontend there, and the packet is
encapsulated back to the recorded node with the gateway bit set on the
default network's VNI, which marks nothing else on that net. `from_overlay`
on the receiving node tail calls slot 1 on that bit, and `lb_reply_exit`
sends the packet out by the link the request arrived on. The frontend address
is therefore sourced only by the node that attracted it, exactly as under
`Local`.

- **State.** No address or port is translated beyond the DNAT every mode does,
  so there is no port pool to exhaust. Per flow: `svc_fwd` and one `svc_rev`
  entry on the receiving node, one `svc_rev` and one `lb_via` entry on the
  backend's node, all LRU. A reply whose `lb_via` entry was evicted is dropped
  until the next packet from the client rewrites it; a reply whose arrival-link
  entry was evicted leaves by the frontend address's own link.
- **Per packet.** Client to backend: the `svc_vips` and `svc_fwd` lookups of
  every mode, one encapsulation, and on the backend's node the option read plus
  the `svc_rev` and `lb_via` lookups. Backend to client: the `svc_rev` lookup
  every pod packet to an off-cluster address already pays, one `lb_via` lookup,
  one encapsulation, and on the receiving node one `svc_rev` lookup.
- **MTU.** The extra hop is the ordinary overlay. A reply carries the plain
  50-byte Geneve overhead the pod MTU already allows for. A request carries 24
  bytes more, the option, so a full-size segment would exceed the underlay MTU
  and be fragmented between the nodes (the outer header does not set DF).
  `lb_reply_exit` therefore lowers the MSS in a forwarded flow's SYN-ACK by 24,
  and TCP requests fit. A UDP datagram within 24 bytes of the pod MTU is
  fragmented on that hop. ICMP errors addressed to a frontend are not relayed
  to the backend in any mode, so Path MTU Discovery toward the backend does not
  work; the pod MTU and the clamp are what keep TCP inside the path.
- **A backend that goes away.** New connections pick from the current set. A
  connection is pinned to its backend's address (`svc_fwd`). Once that address
  has no home on any node, the packet that finds this out is dropped and takes
  the pin with it, and the next one selects from the current set. This holds
  in every mode, for a local backend too.
- **A client port used again.** The entries of a closed connection stay until
  the LRU evicts them, and a client behind NAT returns to the same port soon.
  By then the backend may have left the Service, the arrival link may have
  been recreated under another index, and the `svc_rev` entry may belong to
  another frontend of the same backend. A SYN therefore writes the arrival
  link (`lb_ingress`) and the frontend (`lb_dsr`) again, and keeps the pinned
  backend only if the current set still has it. A SYN with the ports of an
  open connection, such as a retransmission, looks the same, so it moves
  nothing whose backend is still offered; with ClientIP affinity it follows
  the client's current backend, so there it can still move the open
  connection. A Service with more backends than a row holds may drop a live
  one from the row, and a SYN then selects another. Limits: a SYN with the
  ports of an open connection which arrives on another link moves its replies
  to that link; one client port talking to one pod through two frontends at
  once keeps only the later one, as the `svc_rev` key does not name the
  frontend; UDP keeps its pin and its arrival link for as long as packets
  come.
- **A receiving node that changes** (the announcer fails over): the new node
  has no pin and selects again. `lb_dsr` rewrites `lb_via` when a flow arrives
  from a different node, so replies follow.
- **A VM that migrates.** Its frontend names the launcher pod's fabric address,
  which changes ([live-migration.md](live-migration.md) § LoadBalancer
  traffic). New connections reach the target pod once the EndpointSlice names
  it. An established connection stays pinned to the source pod's address and is
  dropped on the source node while that pod exists; when the pod is gone the
  pin is dropped as above and the connection selects again. It continues if
  that selection is the same VM, which is certain only when the VM is the
  frontend's one backend.
- **Upgrades.** A node's agent sets the annotation `cozyplane.io/lb-forward`
  on its Node once its datapath is loaded. kpr puts a remote backend in a
  `Cluster` row only when both its own node and the backend's node carry it,
  and sets `SVC_F_LB_VIA` only when its own does. Until then a node keeps the
  rows it had before: its local backends. No existing map changes layout, so
  established connections keep their state across the agent restart. The
  annotation is not removed on a downgrade; remove it by hand before running
  an older agent.
- **IPv6.** The forwarding path handles both families, over the IPv4 underlay.
  IPv6 frontends are not reached at all today, in any mode
  ([#107](../../issues/107)).

**DSR, the opt-in.** With `CLUSTER_DSR=true`, the reply exits the backend's
own node: `lb_dsr` pins `lb=1`, `lb_return` answers *as the LB IP* out the
local uplink, and the reply never returns to the receiving node. That saves
the return hop, and needs the fleet-wide spoof permission of caveat 1 below —
an underlay property cozyplane cannot detect, whose denial fails as a silent
black hole. Enable it only where every node may source the LB range on the
wire (e.g. the dev cluster's floating VLAN). (On a cluster still running
kube-proxy, un-intercepted LB traffic simply falls through to its iptables —
served cluster-wide, masqueraded: kube-proxy's own `Cluster` semantics.)

**As built.** kpr's `pick` between the node-local and cluster-wide bucket is
the control-plane delta. `encap_lb` stamps the option (class shared
with the SG TLV, types discriminate); `from_overlay`'s net-0 branch pays one
`get_tunnel_opt` per decap and tail calls `cozyplane_lb_dsr` (slot 1) on a
match — VPC east-west never pays it. Two things found live: **(a)** spelling
the remote test `!be && !l` lets clang fuse two pointer null-tests into a
pointer OR (`r1 |= r0`), which the verifier prohibits — a scalar
`remote = (l == NULL)` inside one branch is the fix; **(b)** the frontend's
link was only configured where a local FloatingIP existed, so a
MetalLB-announced LB IP black-holed on backend-less nodes — the agent now
ensures the attach (and the DSR reply's exit config) on **every node for the
link carrying every `status.loadBalancer.ingress` address** (a Services watch;
[external-addresses.md](external-addresses.md) §9 — `ExternalPool` CIDRs
carried this before the kind was deleted). Consequence for operators: the LB
range must be on-link on some node interface (or routed via the default-route
link).
Validated on the dev cluster as a fully asymmetric triangle — client on one
node, MetalLB announcing from a second (backend-less) node, backend on a
third: raw SYNs (an in-cluster client's socket-LB bypass) came back as
SYN-ACKs sourced from the LB IP, emitted by the backend's own node across
the OCI VLAN. e2e: the backend-less-node `Cluster` delivery with the client
source asserted, and the default-policy (Cluster) NodePort served from a
backend-less node.

Three DSR caveats, best read as three grades of spoof permission the
underlay must grant:

1. **`Cluster` LB DSR needs *every* backend-hosting node allowed to source
   the LB IP on the wire.** This is strictly stronger than what MetalLB-L2
   itself proves: L2 announcement only requires the *announcer* to source
   the IP, and under `Local` the announcer is also the replying node — so
   `Local` works wherever MetalLB-L2 works, but `Cluster` does not follow.
   A per-VNIC anti-spoof underlay (default OCI VNICs, AWS/GCP source/dest
   checks) can grant the announcer and deny the fleet; the failure is a
   silent black hole (DNAT and encap succeed, the fabric eats the reply).
   The dev cluster works because the floating VLAN carries the exemption on
   every node. On a strict fabric, leave DSR off: the default forwarding
   mode returns the reply through the announcer.
2. Strictly symmetric middleboxes between client and cluster won't like the
   asymmetric return.
3. Sharper still, and NodePort-specific: a cross-node `Cluster` NodePort
   reply assumes the *ingress node's own address* as its source, emitted
   from the backend's node. A node address is not a shareable address — no
   anti-spoof exemption class exists for it anywhere — and this is the
   reason kube-proxy SNATs this path. Cross-node NodePort under `Cluster`
   is the most provider-dependent piece; LB IPs at least have the
   floating-IP exemption class to lean on.

## Increments

1. **Delivery, default-net backends, v4** — kpr status-driven rows
   (ipMode-gated, local-only backends), `from_uplink` DNAT + pin, `from_pod`
   reply un-NAT. e2e is the thought-experiment verbatim: create a Service,
   patch `status.loadBalancer.ingress` by hand (simulating any provider),
   steer packets for the LB IP at a node, assert delivery, stickiness, and
   the **client source seen by the backend**; assert a backend-less node
   does NOT serve.

   **Implemented** — kpr's reconciler derives LB rows beside the ClusterIP
   rows (one pass over the EndpointSlices buckets cluster-wide and node-local
   sets in parallel; `NODE_NAME` downward API scopes the node); the datapath
   forward is `lb_ingress` at `from_uplink`'s tail and the reply is
   `lb_return` inlined in `from_pod`, exiting by the floating uplink.
   e2e-covered (kind, both assertions above), and validated on the real
   cluster **as the full composition**: MetalLB allocated + L2-advertised the
   address, cozyplane delivered. (A validation footnote: an *in-cluster*
   host-netns test client is socket-LB'd at connect() — the wire never
   carries the LB IP, so the backend sees the client node's own address.
   The genuinely-external wire path, source preservation included, is what
   the kind e2e asserts with an off-cluster client.) Verifier war stories, for the next
   datapath increment: inlining the svc machinery into `from_uplink` blew the
   1M-insn verification budget (fixed: noinline BPF-to-BPF subprogram);
   building the conntrack keys on the stack blew the 512-byte combined
   call-stack limit — `from_pod` is 496 bytes by itself and can host no
   callee (fixed: per-CPU scratch map for `lb_ingress`, `lb_return` stays
   inline); and clang folded a memset-then-overwrite sequence on the per-CPU
   scratch into dropping the overwrites, shipping conntrack keys with zeroed
   fields (fixed: explicit per-field stores, no memset, and compiler barriers
   before each map call that reads the scratch).
2. **VPC-pod backends + v6** — bridge masquerade suppression for pinned LB
   flows, SG gating verified; overlapping-CIDR two-tenant exposure in e2e.

   **Implemented** — `lb_ingress` went family-agnostic and became a **tail
   call** out of `from_uplink` (`lb_prog`, slot repopulated on every agent
   load): its own program, fresh 512-byte stack, own 1M-insn budget — the
   structural end of the combined-stack fights (`from_pod` is 496 bytes and
   `to_pod` 432; neither can host a BPF-to-BPF callee, and the SG gate alone
   overflowed the callee budget behind `from_uplink`). A VPC-pod backend is
   one `bridges` hop inside `lb_ingress`: the row carries the pod's fabric
   address, the DNAT goes straight to the VPC IP (never the bridge's client
   masquerade — the reply exits this same node), the `vpc_ingress` default-deny
   gate runs first and SecurityGroups (`ns_sg_admit`, the floating rule) second
   — see above; that gate was added later, with `VPCGateway`, and it is what
   makes LB ingress into a VPC a crossing the tenant *declared* rather than a
   free ride. Metered and refused-counted per VPC by the `loadbalancer` door
   (`ns_bytes`/`ns_packets`/`ns_denied`, in `lb_ingress` and `lb_return`). The
   `to_pod` isolation check admits the flow by its `svc_rev` pin (a lookup
   paid only by packets that would otherwise drop), and the pinned reply
   identity is the VPC IP so `lb_return` catches the tenant pod's answer
   before the floating/gateway paths could rewrite it. `lb_return` handles
   both families; the v6 exit resolves via the FIB like the floating v6 half.
   e2e: v6 LB IP end-to-end with the client's v6 source asserted, and an LB
   IP fronting a VPC pod with the real external caller seen inside the
   tenant. Dev-cluster validation rode NodePort (the only wire path an
   in-cluster client exercises — see the socket-LB note above): node-to-node
   traffic served with no kube-proxy on the cluster, source preserved,
   through the VPC bridge hop. `loadBalancerSourceRanges` (lb_src LPM, flag-gated, drop before
   any flow state) and NodePort (node addresses as frontends; the kube-proxy
   KUBE-NODEPORTS counter stays flat while cozyplane serves, proving who
   answered) landed in the same increment, per the sections above.

### `loadBalancerSourceRanges`

Part of the Service dataplane contract (kube-proxy enforces it as a firewall
on the LB IP). Enforced at the DNAT point: a `SVC_F_SRC_RANGES` flag on the
LB row sends the client through an `lb_src` LPM keyed `{prefixlen, lbIP,
client}` — the same composite-LPM shape as `sg_cidr` (the frontend address
fully specified ahead of the client prefix; a v4 range is its NAT64 form, so
a `/24` is prefixlen 128+96+24). Flag set with no match → drop, before any
flow state is created. LB rows only, matching upstream semantics (NodePort
traffic is not range-filtered by kube-proxy either).

### External NodePort — the same rows, node addresses as frontends

NodePort needs nothing the LB path doesn't already have: kpr writes the same
net-0 rows keyed by **this node's addresses** (InternalIP/ExternalIP, both
families) × `spec.ports[].nodePort`, for `type: NodePort` and `LoadBalancer`
Services under `externalTrafficPolicy: Local` — node-local ready backends,
client source preserved, same `lb_ingress`/`lb_return` datapath, zero new
maps or hooks. A node without local backends has no row (`Local`'s drop
contract). Under `Cluster` (NodePort's default) the row carries the cluster-wide
set, as for an LB address. The masquerade
port range (16384–29999, #10) is disjoint from the NodePort range by
construction, so `masq_reverse` (checked first) never shadows a NodePort row.
`healthCheckNodePort` is not served — it is kube-proxy's healthz; providers
that health-check (MetalLB, CCMs) derive readiness from the API as MetalLB
already does.

## Resolved questions

- **In-cluster clients dialling the LB IP** — confirmed live on the dev
  cluster: the imported lbcell feeds LB ingress IPs as socket-LB frontends,
  so an in-cluster client's connect() is rewritten straight to a backend
  (kube-proxy's short-circuit, at the socket layer). Consequence: in-cluster
  clients bypass the per-packet path — `loadBalancerSourceRanges` and the
  `Local`-only gate apply to *wire* traffic, exactly as with Cilium KPR.
- **Health-check integration for cloud LBs**: the upstream mechanism for
  "does this node have local backends" is `healthCheckNodePort` — which is
  a NodePort. Out of scope here (the provider owns attraction), but worth a
  documented answer for CCM users: target backend-hosting nodes, or accept
  that mis-attracted traffic is dropped by `Local` semantics (as upstream).

## `NODE_NAME` is required for every external frontend

A frontend's row carries *this node's* ready backends, so kpr must know which
node it is on. `NODE_NAME` (downward API) is the only source. Without it no
endpoint matches and **no** external frontend gets a row — LoadBalancer ingress,
NodePort and `spec.externalIPs` alike — while ClusterIP rows, built from the
cluster-wide set, are written normally. A kpr in that state looks healthy from
inside the cluster and serves nothing from the wire; see
[bringup-field-notes.md](bringup-field-notes.md) §11.

## `spec.externalIPs`

A Service may carry `spec.externalIPs`: addresses the cluster does not allocate
but that route to a node. kube-proxy and Cilium both program them, so kpr — which
replaces them — must too, or those addresses answer nothing. This is not an edge
case: it is Cozystack's stock host-ingress publishing (`publishing.externalIPs`,
a plain **ClusterIP** Service carrying the addresses) on clouds where the node's
routable address is not a Kubernetes node address.

They are handled exactly like LB-ingress IPs, with three differences, all
matching upstream:

- **any Service type** may carry them — the ClusterIP case above is the common one;
- the frontend port is the **service port**, not a NodePort;
- `loadBalancerSourceRanges` does **not** apply.

The backend selection is the same as for an LB address.

### Node-owned external addresses

An external address is often the node's **own** address. Clouds that NAT a public
address onto the instance's primary private address — OCI, GCP, AWS — produce
exactly this, and it is what `publishing.externalIPs` names. Serving it needs no
new datapath behaviour, but it does need the right question asked.

The FIB answers *"how would I send to this address"*. For an address the node
owns, that answer is "deliver it locally":

```
$ ip route get 10.20.0.16
local 10.20.0.16 dev lo table local src 10.20.0.16
```

`lo` is not where the address lives — it is where *delivery* goes. The address is
configured on a real NIC, and packets for it still arrive there. Reading the route
answer as "the link that carries this address" bound the floating machinery to the
loopback, which has no MAC and no covering subnet, and the agent refused with
`floating uplink lo has no MAC` — so nothing intercepted the traffic, it fell
through to the host stack, and every public hostname answered `connection refused`
on 443 while the same node served 6443 fine.

So two questions are kept apart (`floatFacts.bindLink`):

1. **Which link does the address arrive on?** For an attracted address, the FIB's
   egress link. For an owned address, the link it is **configured** on — found by
   an address lookup, because the FIB cannot answer it.
2. **Can the kernel resolve an off-subnet reply out of that link?** Only a default
   route can. Any other link needs the agent-supplied virtual router
   (`CFG_FLOAT_NH` + `float_net`), because `bpf_redirect_neigh` with no next-hop
   would return the *default* link's gateway — the wrong neighbour for that NIC.

Which gives the whole taxonomy:

| FIB answer | Arrives on | Action |
|---|---|---|
| via a gateway on the default uplink | default uplink | nothing — already hooked |
| via a gateway on another NIC | that NIC | bind; the gateway is the next-hop |
| on-link, default uplink | default uplink | nothing — already hooked |
| on-link, other NIC | that NIC | bind: attach + subnet + next-hop |
| `RTN_LOCAL`, owner is the default uplink | default uplink | **nothing** — already hooked, default route resolves the reply |
| `RTN_LOCAL`, owner is another NIC | that NIC | bind, as above |
| `RTN_LOCAL`, owner is lo, a dummy, an L3 device or administratively down | nowhere | refuse — no Ethernet frame arrives there |

The egress link is what the FIB names in both attracted cases, on-link or behind
a gateway: a router forwards the address to the node over the segment it reaches
it on, so that is where the packet arrives. Leaving a gateway'd address unbound
is not harmless — with `CFG_FLOAT_IFINDEX` unset the reply falls back to the
default uplink and leaves a spoof-guarded NIC with a foreign source.

A bind needs a covering subnet on the link: `float_net` separates on-subnet
destinations (their own neighbour) from off-subnet ones (via `CFG_FLOAT_NH`).
For an on-link address that subnet is the one the address sits in; for a
gateway'd one the address is off-link, so the **gateway** anchors the lookup and
is itself the next-hop. A host prefix (`/32`) is not a subnet — its "first host"
is the neighbouring address, not a router — so a link carrying only a `/32` is
refused rather than bound with a next-hop that goes nowhere.

The common cloud case is the fourth row, and it needs nothing programmed: the
address arrives where `from_uplink` already is, and the default route resolves
off-subnet replies. Note also that the reply's source is then the instance's own
address, so the anti-spoof filtering that motivates the whole floating-uplink
split is a non-issue for it. ARP is likewise not cozyplane's problem here — the
kernel already answers for an address the node owns, and the datapath does not
craft ARP at all.

### The reply leaves by the link the request arrived on

A node can carry external addresses on two links at once — an L2 VLAN with a
MetalLB pool on one, cloud-NAT'd node addresses on the other. `CFG_FLOAT_IFINDEX`
holds **one** link for the whole node, so using it to pick the reply's egress
sent replies for flows that arrived on the other link out the wrong segment,
sourced from an address that link cannot source; the fabric drops them and the
client sees a hang, not a refusal. Measured on a stand: `CFG_UPLINK_IFINDEX=eth0`
carrying the published addresses, `CFG_FLOAT_IFINDEX=eth1` (the MetalLB VLAN).

So the arrival link is recorded per flow, in `svc_rev_val.ifindex`, at the moment
`lb_ingress` DNATs — `skb->ingress_ifindex` is ground truth there — and
`lb_return` egresses by it. `CFG_FLOAT_NH` is consulted only when the reply is
actually leaving the floating link; on any other link the FIB resolves the
neighbour, and forcing the floating router would name a next-hop unreachable
from it.

The DSR path is the exception: it arrives over the overlay, so its
`ingress_ifindex` is the geneve device and says nothing about egress. Those flows
store 0 and keep the node-wide slot.

### The egress link is a property of the address

Whenever the node emits a packet sourced from an **external** address — a
floating IP, a VPC's NAT identity, an LB frontend on a reply — it cannot hand the
packet to the kernel: the source belongs to a pod, not the node, and the reply has
to return to the same place. So the datapath selects an interface itself. Which
interface is a property of the address: *which of this node's links can
legitimately source it*. A node carrying external addresses on two links — an L2
VLAN with an announced pool on one, cloud-NAT'd node addresses on the other — has
two different answers at once, so no single node-wide value can be correct.

`ext_links` is that mapping. It is an LPM trie over the repo's `lpm_key`
(`scope_net` 0, addresses in the usual 128-bit form, so one map serves both
families), keyed by **the address**, with two keys written per external address:

| key | covers |
|---|---|
| the address, as a host prefix | that address, wherever it sits |
| the link's subnet | every other address the link carries |

Both carry the same value: `{ifindex, nh, base, mask}` — the link, its router,
and its subnet. The entry count therefore follows the number of external
addresses, not the number of links.

A lookup on the address about to be stamped returns the link to leave by and the
router to reach an off-subnet client through; `base`/`mask` answer whether a given
destination is on that link's segment (resolve it directly) or beyond it (via the
router).

Two keys go in per address, because the address is not always inside the link's
subnet. A **routed pool** is delivered by a router *on* the link, so the pool sits
outside it: the subnet key alone would miss and egress would fall back to the
default uplink — the wrong segment, and the same silent drop this map exists to
prevent. So the address itself is keyed as a host prefix, and the link's subnet
alongside it, covering addresses the pool grows into before the agent sees them.

A **miss** then means no link on this node claims the address at all, and the
default uplink with a plain FIB lookup is the answer.

Selection order at the two v4 egress sites (`floating_egress_snat`,
`vpc_nat_snat`):

1. the address's own link, from `ext_links`;
2. the default uplink (`CFG_UPLINK_IFINDEX`), FIB-resolved.

**v6 is not there yet.** `EnsureFloatingUplink` returns early for a v6 address, so
nothing writes a v6 entry and the lookup always misses. The v6 twins therefore
keep the node-wide cell as their second step, ahead of the default uplink —
dropping straight to the default would move v6 egress off a secondary link that
currently carries it. Making v6 per-address means v6 floating-uplink selection
first, which does not exist.

`lb_return` keeps one step in front of that: the arrival interface recorded per
flow is more exact than anything derived from the address, because it is also
right for an address no link's subnet covers. It falls back to `ext_links` on the
frontend address — which is what gives v4 DSR flows, arriving over the overlay
with no usable arrival interface, a correct answer for the first time — then to
the node-wide cell, and only then to the default uplink. That middle rung is not
vestigial: `lb_return` serves both families, and a **v6** reply reaches it with no
`ext_links` entry to find.

**Superseded, still written.** `CFG_FLOAT_IFINDEX`, `CFG_FLOAT_NH` and `float_net`
held the single node-wide answer. No v4 path reads them once `ext_links` is in
place; `CFG_FLOAT_IFINDEX` survives only as the v6 fallback above. They are still
written, because dropping a `PIN_BY_NAME` map strands a pin on every upgraded node;
removing them is its own change, on the same terms as `uplink_mac`.

**Stale entries, and the one that is not pruned.** An LPM entry is not inert when
it goes stale — it outranks the default-uplink fallback, so a renumbered link
would keep claiming its old prefix. Each bind drops the *subnet* keys pointing at
the link it just wrote that are no longer that link's, and any entry naming a link
that has gone. Host keys are left alone, because several addresses share a link
and a bind only knows its own — deleting them there had two addresses on one link
taking turns removing each other's entry.

What that leaves open: an address that is simply **removed** keeps its host key,
because nothing binds on its way out. Harmless until that address is re-homed onto
a different link, when the stale key would win the lookup and pin egress to the
old one. Closing it needs a recompute-and-diff reconciler owning the whole desired
set, which is a larger change than this one — see [roadmap.md](roadmap.md).

`float_uplink_mac` and `uplink_mac` are **vestigial** — no program has read them
since the in-datapath ARP/NDP responder was removed, and the kernel answers v4
ARP for addresses the node owns. They are still written so the pinned maps keep
their shape; deleting a `PIN_BY_NAME` map strands a pin on every upgraded node,
so that removal is its own change.

## Testing the two-link case

`test/two-link-e2e.sh` reproduces it without a cloud: `test/kind.yaml` nodes are
docker containers, so a second link is a `docker network connect` away. The script
attaches one, publishes an external address on **each** link, and requires both to
be served at once.

The pair is what makes it a test rather than a demonstration. The node-wide cell
can only name one link, so against the **arrival-link** selection the second
link's address still works while the default uplink's times out — one of two,
which reads as "partly working" and is why the field diagnosis went to the inbound
path.

Be precise about what each check covers. The two HTTP checks discriminate for the
*arrival-link* change: once a flow records its arrival interface, `lb_return` uses
that and never consults `ext_links`, so they pass with or without the per-address
selection. What covers the per-address map is the map-content check — that the
secondary link's address, and a second address on the same link, each get a host
key naming that link. That is also the shape the write path got wrong twice.

What it does not cover: the floating-IP and VPC-NAT egress sites, which are
pod-originated and would need a FloatingIP and a VPC in the fixture.

## Non-goals

- **Address allocation / IPAM, LB provisioning, and traffic attraction**
  (ARP/NDP announcement, BGP, cloud LB config) — the LB implementation's
  job: CCM, MetalLB, appliance, or operator. cozyplane never writes *foreign*
  Service status (it owns the Services it mints for FloatingIP/NAT identities —
  [external-addresses.md](external-addresses.md)).
- Anything tenant-facing beyond the standard Service object.
