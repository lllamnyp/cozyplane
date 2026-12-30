# cozyplane — design

A multi-tenant, eBPF-based CNI for Cozystack. Cloud-style tenancy is the
backbone; the Kubernetes networking contract is satisfied as an internal
substrate, not exposed to tenants.

## 1. Why, and what we keep

Today Cozystack does VPCs with kube-ovn and policy with Cilium. The pain:

- It's effectively VM-only and fiddly to wire up.
- The **management network (the host cluster's pod CIDR) is visible inside
  tenant pods**. The moment you try to hide it, kubelet's health probes break,
  because kubelet probes a pod on its pod-CIDR IP and expects a reply on the
  flat pod network.
- Tenant isolation, identity, and policy are bolted on rather than fundamental.

What kube-ovn gets *right* and we must keep:

- **Pinned MAC + IP per port, declared up front.** This is non-negotiable for
  VM live migration: the VM's NIC identity must survive a move between nodes.

### Design tenets

1. **Tenancy first.** Every decision starts from "this is a cloud with mutually
   distrusting tenants," not "this is a cluster with a flat network we then
   carve up."
2. **The K8s contract is plumbing, not a user surface.** We satisfy it so
   Kubernetes keeps working; we do not let tenants stand in it.
3. **Identity, not addresses.** Membership, policy, and selection are by
   metadata/identity. IP ranges are an implementation detail and may overlap
   between tenants.
4. **Don't fight the kernel.** eBPF in the datapath, standard veth/netns, no
   exotic userspace forwarding on the pod fast path.
5. **One CNI, many postures.** System workloads get flat reachability; tenant
   workloads get isolated VPCs. Same CNI, selected per workload.
6. **Placement independence.** Enforcement never depends on whether two pods
   share a node. No same-node fast path that skips the policy hooks; locality
   affects transport only. (See §4 — the invariant.)

## 2. The three planes

We separate three things that kube-ovn/Cilium blur together:

- **System fabric (underlay).** The flat Kubernetes pod network: node IPs plus
  a non-overlapping cluster pod CIDR. This is where `status.podIP` lives, where
  Services/Endpoints resolve, where kubelet probes land, where system pods talk.
  It satisfies the Kubernetes contract. **Tenant pods never see it inside their
  netns.**
- **Tenant overlay.** Per-VPC encapsulated networks (Geneve), with AWS's VPC as
  prior art for much of the model. CIDRs may overlap
  across tenants. Carries the **stable identity** (MAC/IP) and is the only thing
  a tenant pod's processes can observe.
- **The bridge.** A per-pod eBPF NAT/forwarding shim on the node that connects
  the two so that the control plane can reach tenant pods *without* exposing the
  system fabric to them.

The user-facing network carries identity (as you wanted). The system fabric is
anonymous plumbing.

```
            ┌──────────────────────── node ───────────────────────┐
 kubelet ──▶│ system fabric (pod CIDR, unique cluster-wide)       │
 apiserver  │       │                                             │
 sys pods ─▶│  [eBPF bridge: DNAT podIP→vpcIP, SNAT src→gw]       │
            │       │                                             │
            │  ┌────┴─────┐        ┌──────────┐                   │
            │  │ tenant   │        │ system   │  veth (flat)      │
            │  │ pod netns│        │ pod netns│───────────────────┼─▶ fabric
            │  │  vpcIF   │        └──────────┘                   │
            │  └────┬─────┘                                       │
            │    Geneve VNI ──────────────────────────────────────┼─▶ other nodes
            └─────────────────────────────────────────────────────┘
```

## 3. Per-pod addressing — the core mechanism

Every tenant pod has **two identities**:

| | scope | overlaps? | who sees it | stable across migration |
|---|---|---|---|---|
| `status.podIP` (system-fabric addr) | cluster-wide | no | K8s API, kubelet, Services, system pods | no (new pod ⇒ new addr) |
| VPC IP/MAC (the port) | per-VPC | yes | only the tenant pod / VM | **yes** (PortBinding) |

Crucially, **the system-fabric address is never configured inside the pod's
netns.** It is a node-side handle. Inside the pod there is exactly one interface
with the VPC IP/MAC, a default route to a VPC gateway address, and nothing else.

### The kubelet-probe walkthrough (the thing that breaks today)

1. kubelet probes `status.podIP:port` (a system-fabric address, routable on the
   flat network — contract satisfied).
2. The packet reaches the node hosting the pod. eBPF **DNATs** the destination
   from the system-fabric address to the pod's **VPC IP**, and **SNATs** the
   source to the **VPC gateway address** (a reserved address inside the tenant's
   own subnet, e.g. the `.1`).
3. The packet is delivered to the pod's veth. The app (bound to its VPC IP or
   `0.0.0.0`) sees a connection **from the VPC gateway to itself**. It learns
   nothing about kubelet, the node, or the management CIDR.
4. The reply retraces the path; eBPF reverses the translation.

The same bridge serves any legitimate north→south flow: a system operator
dialing a tenant Postgres on its `status.podIP`, a Service backed by a tenant
pod, etc. From inside the pod, all such traffic appears to originate from the
VPC gateway.

### Why two addresses instead of one

- Tenant CIDRs **overlap** (every tenant gets `10.0.0.0/8` if they want), so the
  VPC IP cannot be `status.podIP` — the API/Services need cluster-unique IPs.
- The stable identity (what the VM keeps) must be the *VPC* address, not the
  fabric address — migration changes the pod (and thus the fabric address) but
  must not change the VM's NIC.

### A default-network pod has one address

A pod outside every VPC has only the fabric address: it is both `status.podIP`
and the address on the pod's interface. An ordinary pod gets a new one per pod.
A pod naming a `PortClaim` with no VPC keeps the claim's fabric address and MAC
instead, so a VM on the default network survives a restart and a live migration
the way a VPC VM does ([live-migration.md](live-migration.md) § "The default
network"). The address is still cluster-unique, with one exception: during a
migration the source and target pods of the claim both report it as
`status.podIP`, and the network delivers it to the one node the claim's
`FabricIP` names.

This is exactly the cloud model: the hypervisor host injects itself into the
tenant network as a hidden gateway; the tenant's "IP" is VPC-scoped and stable;
the control plane reaches the guest through the host, never the reverse.

### VPC address ranges

A VPC's owner chooses its CIDRs. They may overlap another VPC's and the cluster's
own ranges, because delivery is by network and address (tenet 3). A few ranges are
reserved, and a VPC whose CIDR overlaps one of them is refused:

| Range | Use |
|---|---|
| `169.254.0.0/16`, `fe80::/10` | Link-local. cozyplane uses it inside pods: the gateways `169.254.1.1` and `fe80::1`, the hairpin loopbacks `169.254.42.1` and `fe80::2a01`, and its IPv4 service addresses |
| `fd43:5a50:4c4e::/48` | cozyplane's IPv6 service addresses |
| `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `ff00::/8` | "This network", loopback, multicast: not usable as pod addresses |
| `::/8` | Reserved by the IETF. Contains `64:ff9b::/96`, the form in which the datapath stores IPv4 addresses, so a VPC there would collide with IPv4 ones |

A CIDR that contains a reserved range, such as `0.0.0.0/0`, is refused too. A VPC
stored before the check existed keeps working, and can be edited as long as its
CIDRs do not change.

**Service addresses** are where cozyplane offers something to a pod inside its VPC,
such as DNS. They are the same in every VPC and take nothing from the tenant's
range. IPv4 ones are link-local. IPv6 ones come from `fd43:5a50:4c4e::/48`: `fd`,
the prefix of self-assigned unique local addresses, then ASCII `CZPLN`, as in the
gateway MAC `02:43:5a:50:4c:4e`.[^ula] They are not link-local because such an
address needs a zone (`fe80::1%eth0`), which many clients and Kubernetes' own
`dnsConfig` do not accept.

[^ula]: RFC 4193 asks for a random global ID so that networks which later merge do
    not collide. This one is a constant, identical in every cluster and never routed
    between them, so randomness would gain nothing.

## 4. Datapath

**Kernel eBPF for the fast path; userspace for control.** This is the
recommendation for both open questions about implementation.

- **Per-packet work in eBPF** (tc/`cls_bpf`, XDP where it helps, and
  socket/`cgroup` hooks): forwarding, the NAT bridge, encap/decap, policy
  enforcement, Service load-balancing. Proven by Cilium; keeps us in-kernel and
  out of Multus territory.
- **Userspace agent (per-node DaemonSet)** programs eBPF maps, runs local IPAM,
  handles CNI `ADD`/`DEL`, and reconciles CRDs into datapath state.
- **Userspace datapath (DPDK/VPP) is deliberately avoided on the pod path.** It
  fights the kernel, complicates the CNI contract, and isn't needed. The one
  place a userspace datapath may earn its keep is **dedicated gateway nodes**
  (VPC↔internet, heavy SNAT/NAT64, IPsec/WireGuard termination) — an optional,
  isolated role, not the common case.

### Placement independence (invariant)

**Every packet is policy-enforced at two hooks it always traverses regardless of
pod placement, and pod locality determines only transport — never whether a
packet is inspected.** Concretely:

- **Egress hook** — `from_pod`, at the source pod's host-veth ingress. Every
  packet a pod emits crosses it *before* any locality decision.
- **Ingress hook** — `to_pod`, at the destination pod's host-veth egress. Every
  delivery path leaves via the destination veth — same-node redirect, cross-node
  decap-then-route, and the node→pod bridge alike — so this hook sees all of it.

Same-node traffic is therefore **not** special-cased: it is delivered by an eBPF
redirect *through* the destination's ingress hook, not by a kernel-routing
shortcut that would skip enforcement. Co-located pods cannot bypass isolation or
(future) network policy; behaviour does not depend on the scheduler. This is a
deliberate rejection of the common "same-node fast path" optimization, which
makes behaviour placement-dependent and is a well-known source of policy-bypass
bugs and placement-coupled debugging. Locality changes only the transport
(direct redirect vs Geneve), and only because a remote destination *must* be
encapsulated.

Network policy / security groups live in these two hooks: egress rules in
`from_pod`, ingress rules in `to_pod`. Because both hooks are universal, a rule is
enforced identically no matter where source and destination are scheduled.

### Encapsulation

- **Geneve** for tenant overlays. VNI selects the VPC; a Geneve **option TLV
  carries the security identity** of the source port, so the receiving node
  enforces policy and demuxes to the right VPC **without** reverse IP lookups
  and without identities leaking across tenants.
- **System fabric** can be native-routed (if the underlay routes the pod CIDR)
  or itself lightly encapsulated; system pods don't need overlay isolation.
- Encryption (WireGuard or IPsec) is a per-VPC toggle over the Geneve underlay.

## 5. Stable identity & live migration

A `PortBinding` CRD pins `{VPC, IP, MAC}` to a workload identity (a VM name or a
stable selector), independent of which pod currently realizes it.

- On VM live-migration KubeVirt spins up a **target** pod. The target claims the
  **same** `PortBinding` ⇒ same VPC IP/MAC. The target pod gets a *new*
  system-fabric `status.podIP` (K8s tolerates this), but the VM's NIC identity is
  unchanged.
- Cutover is a control-plane operation: the overlay's location map (which node
  hosts which VPC IP/MAC) is updated atomically in the eBPF maps and propagated;
  no gratuitous-ARP storm needed because *we* own the overlay's forwarding tables.
- The VM only ever has the VPC identity, so from inside it the migration is
  invisible.

## 6. Multi-tenancy & isolation — the trust model

Direction matters:

- **System → tenant: allowed** (subject to policy). Operators, probes, Services
  reach tenant pods through the bridge, masqueraded as the VPC gateway.
- **Tenant → system: denied by default.** No route to the fabric exists inside
  the pod; eBPF drops anything that tries (anti-spoof, egress filter).
- **Tenant ↔ tenant (cross-VPC): denied** unless an explicit peering object
  exists. Different VNIs, no shared addressing.
- **Within a VPC: allowed** subject to security groups.

The "exec in and nmap" threat: the tenant sees only its VPC interface, a route
to its VPC CIDR, and the gateway. Scans reveal only co-tenant VPC members
(intended). The gateway answers only on explicitly exposed ports. The management
network has no route, no ARP visibility, and never appears in the pod's conntrack
— it is genuinely invisible, not merely filtered at L3.

## 7. Network identity & security groups (first-class)

- Each port gets a **security identity**, the SecurityGroups it is attached to,
  **scoped to its VPC**, so identities never collide or leak across tenants.
- A port is **attached to `SecurityGroup`s by name**, on its PortClaim or its
  pod. A group does not select its members: a port holds a bounded number of
  groups, and only the port's owner can keep to a bound. A group defines
  ingress/egress in
  terms of *other security groups* or CIDRs. A CIDR matches a peer by its
  address wherever the peer is: a pod of the VPC or of a peer by its VPC
  address, anything else by the address it arrives with. Membership stays by
  metadata; an address range is only ever a rule's peer.
- Enforcement is in eBPF at both ends; the Geneve identity TLV lets the
  destination enforce on identity directly.
- This subsumes what we use Cilium for today. **Cilium compatibility is not a
  goal**; the identity model is native and tenant-scoped. (k8s `NetworkPolicy`
  is still honored for the system/default network for ecosystem compatibility.)

## 8. One CNI, system workloads included

A pod's posture is declarative:

- **Default/system network** (no VPC binding): the pod lives directly on the
  system fabric with flat reachability — exactly what controllers, CoreDNS,
  ingress, CSI, and operators need. The K8s contract holds in full for them.
- **Tenant network** (bound to a VPC): the isolated-overlay + bridge model above.

Because system pods are first-class on the fabric, a controller talks to the API
via the normal `kubernetes` Service, and can open a connection to a tenant
workload via its `status.podIP` through the bridge. No tenant VPC required for
the controller itself.

### The address-agreement problem (managed stateful services)

The bridge provides *connectivity*, not *address agreement* — and for clustered
workloads that distinction bites. Consider the etcd-operator (system pod) driving
etcd members (tenant pods):

- A member sees itself as its **VPC IP**: that is what it binds, advertises as
  its peer/client URL, writes into the membership list, and uses to reach peers.
- The operator knows the member only as its **`status.podIP`** (fabric).
- A health GET to `status.podIP:2379` survives the bridge fine. But the moment an
  address rides in the *payload* — `MemberList` returning peer URLs, `MemberAdd`
  taking one, the initial-cluster string the operator composes, a leader
  redirect, client endpoint auto-sync — the two sides are in different address
  spaces. The operator learns VPC IPs that are overlapping and unroutable from
  the fabric; or it writes a fabric IP into cluster state that the *members*
  cannot use to reach each other.

This is general to operators of peer-to-peer/stateful systems (Patroni, Cassandra,
Kafka advertised listeners, RabbitMQ, Redis Cluster, ClickHouse Keeper, MinIO),
so it is a first-class pattern, not an etcd corner case.

**Decision: name-based addressing is the default posture, and a packaging
requirement for every Cozystack managed service that can support it.** Cozystack
owns the managed-service catalog, so "address members by stable DNS name, never by
literal IP" is enforceable, not aspirational. The escape hatch below is reserved
for the minority of systems that gossip *resolved IPs* in their wire protocol
regardless of config — **Redis Cluster** (cluster bus) and **Cassandra/ScyllaDB**
(`system.peers`, gossip) — where names cannot help. Each managed service gets a
one-time audit of a single question: *does it ever report a resolved IP across the
operator↔member boundary?* If no → default path; if yes → escape hatch.

The default path imposes two hard requirements on the design:

- **Stable per-port names tied to the `PortBinding`**, surviving pod recreation
  and migration. The VPC IP is stable, but the system-view `status.podIP` changes
  on migration, so the **system-view A record is re-pointed as part of the
  migration cutover** — DNS is control-plane reconciliation, not a static zone.
- **TLS SANs keyed on the stable name**, not the IP (saner than IP SANs anyway).

Two layers of remedy:

1. **Default — split-horizon DNS with stable per-port names.** Every port gets a
   stable name (`<member>.<vpc>.cozyplane`) that resolves to the **VPC IP in the
   VPC view** and to the **`status.podIP` in the system view** (we already run
   both DNS views — §10). Workloads and operators address members **by name,
   never by literal IP**: member↔member resolves to VPC IPs (peer traffic stays
   in-VPC), operator→member resolves to fabric IPs (through the bridge). For etcd,
   additionally pin the operator's client to the fabric endpoints and disable
   endpoint auto-sync. Covers name-friendly systems with no operator changes.
2. **Escape hatch — the operator joins the VPC** (native multi-attach, §9) when
   names aren't enough (IP-literal gossip, deep membership surgery). Because
   tenant CIDRs overlap, one cluster-wide operator cannot sit in all VPCs at
   once, so this means a **per-tenant operator shard** attached to that single
   VPC (recommended — also the right blast-radius story) or VRF-style
   per-attachment routing tables inside one operator (heavier). Operator and
   members then share one address space and addresses-in-payload just work.

## 9. Replacing Multus

The CNI natively understands **multiple attachments per pod**
([secondary-interfaces.md](secondary-interfaces.md)):

- A pod attaches to the system network or to one VPC with its primary
  interface, and may attach to further VPCs with secondary interfaces (e.g. a
  workload needing a separate storage network).
- Secondary interfaces are declared in the pod annotation
  `k8s.v1.cni.cncf.io/networks`, each element read as a VPC reference, and
  realized by the single CNI in its one ADD — no meta-CNI, no
  `NetworkAttachmentDefinition`, no `NetworkAttachment` kind. The CNI reports
  the result in `k8s.v1.cni.cncf.io/network-status`. Multus is not a dependency
  and will not become one.
- The platform assigns each interface an address and a MAC and delivers its
  traffic. Routing between interfaces is the guest's; the fabric drops transit
  traffic, so a router or NFV workload bridging two VPCs is not served by this.

## 10. Controlled doors: Services, DNS, metadata, egress

The VPC gateway address is the single, policy-controlled door between a tenant
and anything outside its VPC:

- **DNS**: a per-node resolver answers with the tenant's own view (it resolves its
  own service names; cannot enumerate the cluster), without going through the
  gateway ([services-in-vpc.md](services-in-vpc.md)).
- **Cluster API / Services**: not exposed to tenants by default; a `VPCEndpoint`
  gives one operator-offered Service an address inside a VPC when a managed
  workload genuinely needs it ([vpc-endpoints.md](vpc-endpoints.md)).
- **Metadata**: `169.254.169.254` served at the gateway (cloud-init, instance
  identity), per-tenant.
- **Egress to internet / external networks**: via `GatewayPolicy` to gateway
  nodes (SNAT, NAT64, floating IPs).
- **Service LB for tenant pods** (ClusterIP/LB scoped to the VPC) handled in
  eBPF within the VPC scope.

### Ingress: floating IPs

Egress gives a VPC a way *out*; a **floating IP** gives one workload a way *in* —
an externally-routable address, reachable from off-cluster, bound 1:1 to a tenant
IP, with the caller's **real source address preserved**. This is the OpenStack
floating-IP model, but realized as an **extension of the eBPF north-south bridge**
rather than anything on the gateway: it is the fabric bridge (`fabricIP ↔ vpcIP`,
delivered by identity) turned outward, with an external address and the
client-masquerade removed.

- **The address rides a delegated Service.** A tenant creates a `FloatingIP`
  binding one externally-routable address 1:1 to a tenant IP in a VPC. The
  FloatingIP owns a `Service type: LoadBalancer` carrying `service-proxy-name`:
  the cluster's LB implementation (MetalLB, a CCM) allocates and attracts the
  address, every proxy skips the Service's datapath, and cozyplane consumes
  `status.loadBalancer.ingress` and delivers. Who may mint an address is Service
  RBAC + the allocator's own scoping ([external-addresses.md](external-addresses.md)).
- **eBPF, distributed, no gateway.** A `floating` map (`publicIP → {net, vpcIP}`)
  is DNAT'd inbound at a tc uplink hook and reversed on the reply in `from_pod`
  — no iptables, no gateway pod. Overlapping CIDRs isolate for free because
  delivery is by `{net, vpcIP}`, exactly like the bridge.
- **Delivered, not advertised — cozyplane attracts nothing.** Getting an external
  address *onto* a node is the platform's job (a CCM, MetalLB, a static route, or
  simply an address configured on a node); cozyplane's job begins when the packet
  arrives. Because the uplink hook runs at **tc ingress, ahead of the kernel's
  routing decision**, delivery does not care which node the address landed on: that
  node finds the pod and reaches it, locally or over the overlay, and the reply
  leaves the pod's *own* node directly (DSR). Ingress is therefore distributed (DVR)
  and the address follows the pod, without cozyplane ever making an L2 claim.
  An ARP/NDP responder and an announcer election were built here and then **deleted**
  — that was MetalLB's L2 mode reimplemented inside a CNI, and **BGP was rejected**
  outright: a CNI holds no routing sessions with the fabric
  ([north-south.md](north-south.md), [floating-ha.md](floating-ha.md)).
- **A true public IP, both directions.** Unlike the fabric bridge (which
  masquerades the caller to `169.254.1.1`), a floating IP keeps the real external
  client address inbound, and the workload also **originates** from that address
  outbound (Elastic-IP semantics) — so a VM's source IP equals the public IP it is
  reached on, which is exactly what external allow-listing needs. Both directions
  are the same stateless 1:1 map (inbound DNAT `public→vpc`, outbound SNAT
  `vpc→public`), no conntrack. Only *internet*-bound traffic takes the public IP;
  cluster-internal destinations still fall through to the VPC gateway, which denies
  them, and cluster DNS goes to the per-node resolver, so a floating workload keeps the same
  internal reachability as any tenant pod and simply *also* egresses the internet
  from its public IP.
- **Not a Service `type=LoadBalancer`.** A floating IP is 1:1 (one workload, not
  a load-balanced backend set) and source-preserving; a LoadBalancer VIP is
  1:many. They *layer* — a floating IP can later front a Service VIP — but they
  are different primitives, and floating IPs deliberately need neither the Service
  proxy nor the kube-proxy replacement.
- **Readiness follows a live target.** A floating IP's *delivery* does not route
  through the VPC's boundary — inbound and outbound are pure DNAT/SNAT at the
  bridge, no gateway pod, no hairpin. But its *address* is drawn from the VPC's
  `VPCGateway` pool, so **a VPC with no door gets no external address**: the
  `attach` verb governs every address a tenant can wear. The address is reserved
  permanently by the controller, but it is delivered only while its target IP is a
  **live Port**. No live target ⇒ the address is held but silent (clients time out
  cleanly rather than hitting a black hole). A claimed Port (a VM NIC with a
  PortClaim) makes it a stable Elastic IP that follows the VM across restarts and
  live migration.

## 11. Open questions, answered

- **Jumbo frames — one MTU per cluster.** The pod MTU is a property of the
  underlay, not of a tenant network: it is the smallest MTU of any path between
  two nodes, minus the Geneve overhead (50 B over IPv4). The operator sets it
  once for the whole installation (the chart's `mtu`, 1450 by default; 8950 on
  a 9000-byte underlay) and every pod in every VPC gets it. There is no per-VPC
  MTU. A VPC cannot carry more than the underlay does, and the overlay never
  answers an oversize packet with "packet too big": between two pods with
  different MTUs TCP adapts through the MSS, and larger UDP and ICMP packets are
  dropped silently. The same holds across nodes, so the value must be uniform:
  a VM keeps its MTU when it live-migrates.
- **IPv6 — dual-stack capable from day one.** The model is L3-agnostic; VPCs may
  be v4, v6, or dual-stack with overlapping v4 and global v6. Underlay can be v6.
  NAT64 at gateway nodes for v6-only tenants reaching v4 internet.
- **Encapsulation — yes, Geneve.** Chosen specifically for the identity-carrying
  option TLV and VNI-per-VPC. Native routing reserved for the system fabric.
- **Kernel vs userspace — kernel datapath, userspace control** (see §4).
  Userspace forwarding only on optional gateway nodes.

## 12. Components & API surface

Components:

- `cozyplane-cni` — thin CNI binary kubelet invokes; forwards ADD/DEL to the
  node agent over a socket.
- `cozyplane-agent` — per-node DaemonSet; eBPF map programming, local IPAM,
  bridge/NAT, encap/decap, policy realization.
- `cozyplane-controller` — cluster controller; central IP/identity/MAC
  allocation, `PortBinding` coordination (incl. migration cutover), policy
  compilation, fabric↔VPC mapping distribution.
- `cozyplane-gateway` (optional) — dedicated nodes for VPC↔external, NAT64,
  encryption termination; may use a userspace datapath.

CRDs (sketch):

- `VPC` / `Subnet` — tenant network(s): CIDRs, dual-stack, MTU, routing.
- `PortBinding` — pinned `{VPC, IP, MAC}` ↔ workload identity; migration-stable.
- `SecurityGroup` — rules over identities/CIDRs; ports are attached to it by name.
- ~~`NetworkAttachment`~~ — not built; secondary interfaces are declared by
  annotation (§9).
- `GatewayPolicy` / `ServiceExposure` — what crosses the VPC gateway (DNS, API,
  metadata, egress).
- `VPCPeering` — explicit cross-VPC connectivity.

## 13. Coexistence & migration from kube-ovn + Cilium

- cozyplane can run system pods on a flat network that mirrors today's pod CIDR,
  so the control plane is unaffected during cutover.
- Per-namespace/per-VPC opt-in: move tenants onto cozyplane VPCs incrementally
  while legacy stays on kube-ovn until drained.
- Cilium policy is replaced by `SecurityGroup`; k8s `NetworkPolicy` remains
  honored on the default network to avoid breaking system manifests.

### Phased roadmap

1. **Fabric + system pods**: single flat eBPF network, Services, DNS — pass CNI
   conformance and the K8s contract. (No tenancy yet.)
2. **The bridge**: per-pod dual addressing, kubelet-probe masquerade, hide the
   fabric from a pod. Validate probes/operators against an isolated pod.
3. **VPC overlay**: Geneve, overlapping CIDRs, intra-VPC connectivity, gateway
   (DNS/metadata).
4. **Identity & policy**: security identities, `SecurityGroup`, identity in
   Geneve.
5. **Stable identity & migration**: `PortBinding`, live-migration cutover with
   KubeVirt.
6. **Multi-attach (kill Multus), peering, gateway nodes, encryption, NAT64.**

## 14. Risks / decisions still open

- **`status.podIP` semantics for tenant pods**: confirm nothing in the stack
  assumes the pod can *originate* from `status.podIP` (it can't — that address is
  node-side only). Audit operators that reverse-connect. A pod connecting to
  *itself* by its hostname, which `/etc/hosts` maps to `status.podIP`, works
  ([internals.md](internals.md) § "The dual-address bridge").
- **Conntrack scale** for the per-pod bridge across many probes/connections.
- **Geneve identity TLV** interop and offload support on target NICs.
- **Gateway HA for the pool-less fallback.** Largely *closed*: a `VPCGateway` with
  a pool realizes its egress NAT **in eBPF at each pod's own veth**, with the VPC's
  own address as its identity — no pod, no hairpin, no shared conntrack failure
  domain (the port space is partitioned per node, so the state lives where the flow
  does). What remains is the fallback: a `nat.enabled` gateway with **no `poolRef`**
  has no identity to wear, so it still gets a per-VPC gateway pod — a single anchor,
  a single conntrack failure domain, and an egress that launders into the *node's*
  address rather than the tenant's. Whether to keep that path at all is open
  ([north-south.md](north-south.md)).
- **Migration cutover atomicity** under partial map-propagation failure.
