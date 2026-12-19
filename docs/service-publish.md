# Publishing a default-network Service into a VPC

Status: **DESIGN 2026-12-19.** Extends [services-in-vpc.md](services-in-vpc.md):
a `ServiceVIP` whose backends are default-network (net 0) pods, attached by a
namespaced `ServiceVIPClaim` — option (B) of that design, taken up under the
escape hatch its review left open.

## 1. The problem

A VPC reaches nothing on the default network. Its pods cannot address node or
net-0 pod IPs (policy-layers.md § trust zones), a ClusterIP is dead inside it,
and the split-horizon resolver answers every other cluster name with NXDOMAIN.
A ServiceVIP closes that gap only for Services whose backends are Ports of the
same VPC: the controller skips every other endpoint
(`resolveBackends`, "structurally not a backend").

So a database, a queue or a cache that runs on the default network, as a
platform-managed application does, cannot serve the VMs of a tenant VPC. Its
only remaining path is out through the VPC's NAT gateway and back in through a
`type: LoadBalancer` address of the same cluster. Two things go wrong with that
path. First, it needs a public address per service. Second, the backend sees the
NAT gateway's address, shared by the whole VPC, so a policy on the backend can
admit "the VPC" and nothing finer. SecurityGroups, the tenant's instrument for
who-may-reach-whom, never see the flow at all.

The goal: a net-0 Service gets an address inside a VPC. A VPC client dials that
address, and the destination's SecurityGroups decide admission exactly as they
would for a Port. Membership follows the same `podSelector` rule.

## 2. The model

**A published Service is a ServiceVIP whose backends are fabric addresses.**
Everything the VIP already has is kept:

- allocation from the VPC's own space, with cross-kind uniqueness against Ports;
- the resolver's answer;
- the flow pin and session affinity.

What changes is the far side of the DNAT. The backend is a net-0 pod, so the
packet must leave the VPC's address space. The client is therefore SNAT'd to
its own **fabric IP**, the per-Port handle the DNS steering already uses
(internals.md § VPC DNS steering). The packet is then handed to the default
network as an ordinary pod-to-pod flow. The reply comes back to that fabric IP,
is matched on the client's node, and is translated back to `vip:vport → client
VPC IP` before delivery.

```
VPC client 10.10.0.3:40000 ──▶ VIP 10.10.255.254:5432
   from_pod: svc_vips hit, flag PUBLISHED ─▶ tail call svc_publish
     SG admission: dst = {net, VIP} (the VIP's groups), src = {net, 10.10.0.3}
     pin svc_fwd, record svc_pub_rev
     SNAT 10.10.0.3 → fabric 10.42.33.7, DNAT VIP:5432 → backend 10.42.231.254:5432
   kernel: an ordinary net-0 pod-to-pod packet (same node or across the overlay)
backend replies 10.42.231.254:5432 → 10.42.33.7:40000
   to_pod (client veth): svc_pub_rev hit before the fabric bridge
     src → VIP:5432, dst → 10.10.0.3; deliver
```

### Why the fabric IP, and not the VPC IP or a fixed publication address

- **The VPC IP** cannot be the source on net 0. VPC CIDRs overlap each other
  and the cluster's, so a net-0 backend has no route back to it.
- **A fixed per-VIP address** (one SNAT address for every client) would make
  the backend's view as coarse as the NAT gateway's. It would also need a
  port-allocation table, with all of §4 of vpc-egress.md coming back with it.
- **The client's fabric IP** is unique cluster-wide and already routed to the
  client's veth by its `/32`. It is already a stable handle for the Port: the
  resolver path keys its conntrack on it. Two clients never share a source, so
  `{proto, client port, fabric IP, backend, target port}` is a complete reverse
  key and no port rewriting is needed. As a bonus, the backend side sees a
  per-client identity that a net-0 NetworkPolicy can select by pod labels.

The admission decision does not depend on what the backend sees. It is taken
on the client's node, before the SNAT, from the authoritative VPC identity
(§5).

## 3. API

### 3.1 `ServiceVIPClaim` (new, `sdn.cozystack.io`, namespaced)

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: ServiceVIPClaim
metadata:
  name: pg-into-net-a
  namespace: tenant-a          # the Service's namespace
spec:
  vpcRef: {name: net-a}        # namespace defaults to the claim's, as on PortClaim
  serviceName: postgres-x-rw   # a Service in this namespace
status:
  ip: 10.10.255.254            # the VIP, readable by the tenant
  conditions:
  - type: Attached             # True once the ServiceVIP exists
  - type: BackendsResolved     # False with a reason when no endpoint qualifies
```

The claim attaches the named Service to the VPC exactly as the
`sdn.cozystack.io/vpc` annotation does. The same controller reconciles both and
materializes the same cluster-scoped `ServiceVIP`. The `VPCBinding` in the
claim's namespace is the authorization, the same as for pods and annotated
Services. A Service attached both ways to one VPC gets one VIP. Attached to two
VPCs, it gets one VIP per VPC, which is already allowed, since `reapVIPs` only
reaps VPCs the Service no longer names.

### 3.2 `ServiceVIP` (existing), two status fields

```go
type VIPBackend struct {
    IP    string           `json:"ip"`
    Ports []VIPBackendPort `json:"ports,omitempty"`
}

type ServiceVIPStatus struct {
    // ...existing...
    // BackendNetwork is "VPC" (backends are Ports of the VIP's VPC, the
    // existing case) or "Default" (backends are default-network pods and
    // Backends[].IP are their fabric IPs).
    BackendNetwork string  `json:"backendNetwork,omitempty"`
    // Groups are the SecurityGroup ids of the VIP's VPC the VIP is a member
    // of; only set for BackendNetwork=Default (a VPC backend carries its own).
    Groups         []int32 `json:"groups,omitempty"`
}
```

Nothing else changes in the API. No field names groups explicitly: membership
follows `podSelector`, as it does for Ports (§5).

### 3.3 Why a claim now: the 2026-07-06 resolution, revisited

The review chose the annotation over an attachment object for one reason: one
idiom for tenants, "annotate the thing into the VPC". The attachment object
cost a second user-facing kind and a two-manifest UX. The review also wrote
down when a claim would come back: "if per-attachment knobs ever become real
... `ServiceVIP` can grow the same dual pattern" as PortClaim. Three things
have made that real:

1. **The attacher is not the Service's author.** A platform-managed
   application's Service is rendered by its chart and reconciled by a GitOps
   controller. The party that wants it in a VPC acts for the tenant through the
   `sdn.cozystack.io` API, not by editing a chart-owned Service:
   - an out-of-band annotation drifts from the chart's rendering;
   - an in-chart annotation makes every application chart carry VPC plumbing.

   The claim lives next to the Service and is owned by whoever asked for the
   attachment.
2. **The attachment has state the tenant must read.** The ServiceVIP is
   cluster-scoped, so its address reaches the tenant only through the
   `vpc-ip` annotation on a Service the tenant may not own. The claim's
   status carries it in the tenant's namespace, under the tenant's RBAC.
3. **Published mode is a property of the attachment's backends, not of the
   Service.** The claim's conditions say why a published Service has no
   backends (e.g. its endpoints are Ports of another VPC), which the annotation
   path has nowhere to report.

The annotation stays the idiom for a tenant annotating its own Service. Both
forms feed one reconciler and one `ServiceVIP`. The tenant still writes one
manifest in either case, and the claim's second manifest is written by the
platform. Both kinds are attached under the same `VPCBinding` rule.

## 4. Controller

`ServiceVIPReconciler` gains a second source of attachment, and the backend
resolution gains a second mode.

- **Attachment.** A Service is attached to `vpc` if it carries the annotation
  or a `ServiceVIPClaim` in its namespace names it with `vpcRef = vpc`. The
  reconcile key stays the Service, and claims map to it through a field index
  on `spec.serviceName`. A claim also gets its own small status reconcile that
  copies the VIP and conditions.
- **Backend mode.** Ready endpoints are classified by the pod they target:
  - the pod has a Port in this VPC → a VPC backend (existing);
  - the pod has no Port in any VPC → a default-network backend, IP = the
    endpoint address (the pod's fabric IP);
  - anything else (a Port of another VPC) is never a backend.

  A VIP is in one mode: VPC backends win when both kinds exist, and the
  default-network ones are dropped with a `MixedBackends` condition. A pod in
  another VPC is excluded explicitly. Otherwise publishing a Service would
  become a path into a VPC the tenant has no binding for.
- **Groups.** For `BackendNetwork=Default` the VIP's groups are the
  SecurityGroups of the VIP's VPC whose `podSelector` matches **every** ready
  backend pod, evaluated the way `PortMembershipReconciler` evaluates a Port.
  The intersection makes the VIP fail closed. A backend that a group's
  selector does not cover cannot widen what the group admits. SecurityGroup and
  Pod changes re-enqueue the Service.
- **Families.** Fabric IPs are v4. A VIP published in a VPC with no v4 CIDR is
  not allocated (`BackendsResolved=False, reason NoFamily`).

## 5. SecurityGroups at the VIP

The VIP is a group member like a Port: the agent writes
`sg_members[{net, VIP}] = bitmap(status.groups)` alongside the Ports' rows.
The rules are untouched and still say nothing about VIPs. A rule "ingress from
group `clients` on 5432" on a group the published Service is in now admits
exactly the `clients` members to the VIP.

Enforcement happens on the **client's node, at the DNAT point**, in a new
tail-called program `cozyplane_svc_publish` (lb_prog slot 7). It has a fresh
stack, which `from_pod`'s 496-byte frame cannot afford for the `sg_admit`
callees. The precedent is LB ingress, which calls `ns_sg_admit` at its DNAT
point. The checks are the same pair `to_pod` runs for east-west traffic, keyed
on the pre-NAT addresses:

- ingress: the VIP's groups must admit `{srcnet, client}`;
- egress: the client's groups must admit the VIP's groups.

Gating follows `sg_l4`: TCP SYN without ACK, and every UDP packet. A drop
counts against `sg_drops[net]`.

The identity is authoritative. The client was RPF-checked against its own veth
a few instructions earlier in `from_pod`, and the decision never crosses the
wire. The backend's node needs no Geneve option and does not re-check. A VIP
with no groups admits every VPC source, the same as an ungrouped Port.

## 6. Datapath

**Maps.**

- `svc_vips`: one new flag, `SVC_F_PUBLISHED = 4`. The layout does not change,
  so the pinned map is reused across the upgrade.
- `svc_pub_rev` (new LRU, 262144): key `{proto, cport, fabric, backend,
  tport}` → `{vip, vport}`, written by `svc_publish` only.
- `svc_fwd` is reused as-is for the flow pin. Its key is the client's VPC
  identity.

**Forward**, `from_pod`: `svc_forward` returns a new `SVC_PUBLISH` on a hit
whose flags carry `SVC_F_PUBLISHED`, and the caller tail-calls slot 7. An
unpopulated slot drops, the same as for vpc_egress. `cozyplane_svc_publish`
then:

1. re-derives `srcnet` from `ports[ifindex]`;
2. looks up the VIP and the client's `fabric_of`; with no handle it drops;
3. runs the SG checks (§5);
4. pins or reuses the backend through the same multiply-shift selection;
5. records `svc_pub_rev`;
6. SNATs the source to the fabric IP and DNATs `vip:vport → backend:tport`;
7. returns `TC_ACT_OK`.

From there the kernel delivers it like any net-0 pod packet: to a local veth,
or across the overlay. That is the path every net-0 flow takes, including the
backend's NetworkPolicy at its `to_pod`.

**Reverse**, `to_pod` on the client's veth: `svc_pub_return` runs inside the
fabric-bridge branch, before the bridge rewrites anything. Otherwise the reply,
addressed to a VPC pod's fabric IP, would be masqueraded as a new north-south
flow. Only packets to a fabric IP pay its lookup; ordinary VPC traffic does
not.

- On a `svc_pub_rev` hit it rewrites `backend:tport → vip:vport` and
  `fabric → the client's VPC IP` (`bridge_of`), then delivers.
- A cross-node reply reaches this hook the same way: through `from_overlay`'s
  bridge branch, which redirects a local VPC pod's fabric destination to its
  veth.
- Kubelet probes to the fabric IP never match, because the key requires the
  backend source and port of a recorded flow.

**Stack.** The `from_pod` change is a flag test and a tail call, with no new
locals. `svc_pub_return` is `noinline` in `to_pod`, which already hosts
callees. Its key lives in its own frame.

## 7. DNS

The resolver answers an attached non-headless Service with its VIP. A
claim-attached Service carries no annotation, so the responder takes the
ServiceVIP itself as the proof: the controller creates one only past the
VPCBinding gate. A Service with a VIP in the querier's VPC, or in a VPC
actively peered with it, resolves; the responder needs no new watch and no new
RBAC. The name inside
the VPC is the name everywhere else: `<service>.<namespace>.svc.<domain>`.
Headless Services are not published (§9).

## 8. Agent restart and upgrade

- The pinned maps survive a restart:
  - `svc_fwd` and `svc_pub_rev` are LRUs written only by the datapath, so
    established flows keep both halves;
  - `svc_vips` and `sg_members` are rebuilt by the full-state diff against the
    pinned maps.
- The upgrade adds a map and a program slot, and no existing layout changes, so
  the ABI-break path (which recreates conntrack) is not taken.
- An agent restart on the backend's node does not touch published state.

## 9. Limits (v1)

- **v4 only**, because fabric IPs are v4.
- **TCP and UDP only**: no ICMP to the VIP (as for every VIP).
- **At most 16 backends per port**, as for every VIP.
- **Headless Services are not published.** A headless answer would need one VIP
  per member, and a client that follows member addresses would still dial
  fabric IPs it cannot reach. This rules out protocols whose clients learn
  member addresses from the server rather than DNS: Kafka's advertised
  listeners, MongoDB replica-set discovery, Redis Sentinel's master lookup.
  Their ClusterIP entry points can still be published, but the follow-up dial
  fails. Documented, not worked around.
- **The backend sees the client's fabric IP.** Per-client and stable for the
  pod's life, but not the address the tenant knows the VM by. Admission does
  not depend on it.
- **No hairpin.** A published Service has no VPC backend, so a backend never
  dials its own VIP from inside the VPC.

## 10. Increments

1. API: `ServiceVIPClaim` kind and registry, the two `ServiceVIP` status
   fields, codegen.
2. Controller: claim attachment, default-network backend mode, groups,
   conditions. Unit-tested against the fake client, like the existing
   ServiceVIP tests.
3. Datapath and agent:
   - the flag, `svc_pub_rev` and slot 7;
   - `svc_publish` and `svc_pub_return`;
   - agent projection of the flag and the VIP's `sg_members` row.
4. Responder: claim-attached names.
5. e2e: publish a net-0 Service into a VPC.
   - A grouped client is admitted, an ungrouped one is refused.
   - Same-node and cross-node backends.
   - The flows survive an agent restart.

## 11. Review questions

- **Q1: claim name.** `ServiceVIPClaim` mirrors `PortClaim`. The alternative
  is a neutral `ServiceAttachment`. The name is the only thing a reviewer of
  the API sees first.
- **Q2: groups by selector or by list.** This design follows `podSelector`
  (no new API, and the same rule as Ports). An explicit `spec.securityGroups`
  on the claim would let the attacher pick groups directly, at the cost of a
  second membership rule for VPC members.
- **Q3: mixed backends.** VPC wins and default-network endpoints are dropped
  with a condition. The alternative is refusing the attachment outright.
