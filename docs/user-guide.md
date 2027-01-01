# cozyplane user guide

How to deploy cozyplane, create a VPC, attach pods to it, and verify
connectivity and isolation. This covers the prototype as it exists today; see
[internals.md](internals.md) for how it works and [design.md](design.md) for
where it's headed.

## What you get

- **Default network.** Every pod that doesn't opt into a VPC joins the
  default/system network: a normal flat pod network (its IP comes from the
  node's pod CIDR) carried over an eBPF Geneve overlay. Pods reach each other
  across nodes, the node reaches pods (so kubelet probes work), and Services
  keep working through your existing kube-proxy / Cilium-KPR.
- **VPCs.** A `VPC` is **namespaced** — its namespace is its owner. A pod
  attaches to a VPC by annotation, but attachment is **default-deny**: a
  `VPCBinding` in the pod's namespace must grant use of that VPC first (even when
  the pod and VPC share a namespace). Once attached, the pod's interface gets a
  (tenant) IP from the VPC's CIDR, while its `status.podIP` is a separate
  **fabric** IP from the node pod CIDR — so the pod is first-class to Kubernetes
  (kubelet probes work, Services/Endpoints resolve, controllers can reach it on
  `status.podIP`) without ever seeing the node/management network. Pods in the
  same VPC reach each other across nodes; the system/default network can reach a
  VPC pod via its fabric IP (north-south). A VPC pod itself cannot initiate to
  anything outside its VPC — the default network, the node, other VPCs, the
  internet are all dropped — unless the owner opens a path: a `VPCPeering` to
  another VPC, a `VPCEndpoint` to one platform Service, or a `Route` to the
  internet through a `NATGateway` or the pod's `FloatingIP`. DNS works without
  any of them.
- **Tenancy.** The VPC owner controls who may use it: a `VPCBinding` is created
  by someone holding both `create vpcbindings` in the consumer namespace and the
  `export` verb on the VPC. Deleting the binding **revokes** access and severs
  the attached pods. See [control-plane.md §6](control-plane.md) for the model.

## Requirements

- A Linux kernel with BTF (`/sys/kernel/btf/vmlinux`) — 5.10+; tested on 6.8.
- A cluster pod CIDR, passed to the agent as `--cluster-cidr`. Fabric addresses are
  drawn from that **flat, cluster-wide** pool — a node's `spec.podCIDR` is no longer
  carved up (it survives only as a fallback when `--cluster-cidr` is unset).
- A Service implementation: stock **kube-proxy**, or **`cozyplane-kpr`**
  (`deploy/kpr-daemonset.yaml`) — cozyplane can now be the cluster's only service
  proxy. See [kube-proxy-replacement.md](kube-proxy-replacement.md).
- For building the image: Docker. For regenerating code: `clang`, `bpftool`.

## Prerequisite: a cluster with no other CNI

cozyplane must be the primary CNI. On a fresh cluster, install it before any
other CNI. If replacing kube-ovn, remove kube-ovn first (and keep Cilium for
Services/policy).

### Try it on kind

```bash
kind create cluster --name cozyplane --config test/kind.yaml   # default CNI disabled
```

Nodes will be `NotReady` until cozyplane is installed.

## Install

Build and load the image, then apply the manifests in order.

**The tenant API is not CRDs.** cozyplane serves two API groups, and this trips
people up: `local.sdn.cozystack.io` (just `FabricIP`) is a CRD, but the tenant kinds
— `VPC`, `VPCBinding`, `VPCGateway`, `Port`, `FloatingIP`,
`SecurityGroup`, … — live in `sdn.cozystack.io`, which is served **only by the
aggregated apiserver**. Skip that component and every example below fails with
`no matches for kind "VPC"`. (Why the groups are disjoint: [api-groups.md](api-groups.md).)

```bash
docker build -t ghcr.io/lllamnyp/cozyplane:dev .
kind load docker-image ghcr.io/lllamnyp/cozyplane:dev --name cozyplane   # kind only

# the local CRD (FabricIP) — fabric IPAM. NOT the tenant API.
kubectl apply -f config/crd/

# the node agent (DaemonSet) — brings up the default network; nodes go Ready
kubectl apply -f deploy/agent.yaml

# the DNS resolver for VPC pods (DaemonSet)
kubectl apply -f deploy/dns.yaml

# the controller (assigns each VPC a network id)
kubectl apply -f deploy/controller.yaml

# the aggregated apiserver — REQUIRED, it serves sdn.cozystack.io
kubectl apply -f deploy/apiserver.yaml
```

Or as Helm charts — note these are **two** charts, and you need both:

```bash
helm install cozyplane ./chart/cozyplane \
  --namespace cozy-cozyplane --create-namespace
# override e.g. the CNI conf precedence and the pod MTU:
#   --set cniConfName=00-cozyplane.conflist --set mtu=8950
# mtu is the one pod MTU of the cluster, for every pod in every VPC: the
# smallest MTU between any two nodes minus 50. Pods keep the MTU they started with.
# Keep it at 1280 or more if any pod or VPC uses IPv6: the kernel refuses an
# IPv6 address on a smaller link, so such a pod fails to start. The agent warns about it at startup and runs anyway.

helm install cozyplane-apiserver ./chart/cozyplane-apiserver \
  --namespace cozy-cozyplane          # serves sdn.cozystack.io; needs cert-manager
```

See [chart/cozyplane/README.md](../chart/cozyplane/README.md) for the values.
The raw `deploy/*.yaml` above are the same objects for a quick kind loop; the
chart is the canonical packaging.

Verify the base is healthy:

```bash
kubectl get nodes                                   # all Ready
kubectl -n kube-system get pods -l app=cozyplane-agent   # one per node, Running
kubectl -n kube-system get pods -l app=cozyplane-dns     # one per node, Ready
kubectl -n kube-system get pods -l k8s-app=kube-dns      # CoreDNS Ready
```

> **Bootstrap note.** The agent is `hostNetwork` and depends only on the core
> API (Node objects) to bring up the default network — never on the VPC API — so
> it can start before everything else. Apply kube-proxy (or Cilium) **before**
> cozyplane so the agent and other components can reach the API server during
> bootstrap.

## Create a VPC

A `VPC` is **namespaced** — create it in the owner tenant's namespace. Give it a
CIDR; the controller assigns a globally-unique VNI and marks it `Ready`.

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata:
  name: tenant-a
  namespace: team-a
spec:
  cidrs: ["10.10.0.0/24"]   # IPv4; may overlap other VPCs (see Limitations)
```

A few ranges are reserved, such as link-local and multicast, and a VPC that
overlaps one is refused. The error names the range; the full list is in
[design.md](design.md) §3, "VPC address ranges".

```bash
kubectl apply -f vpc.yaml
kubectl -n team-a get vpc tenant-a -o wide
# NAME       VNI   PHASE
# tenant-a   100   Ready
```

## Authorize use with a VPCBinding

Attachment is default-deny. Create a `VPCBinding` **in the namespace whose pods
will attach** (the consumer namespace), pointing at the VPC. Even the owner
attaching its own pods needs one — the VPC's namespace expresses *ownership*; a
`VPCBinding` expresses *use*.

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCBinding
metadata:
  name: tenant-a            # any name; one per (namespace, VPC) is typical
  namespace: team-a         # the consumer namespace (here, same as the owner)
spec:
  vpcRef:
    namespace: team-a       # the VPC's owner namespace
    name: tenant-a
```

Creating it requires the **`export`** verb on the referenced VPC, so a tenant can't
bind to a VPC it doesn't own. Because `sdn.cozystack.io` is aggregated-only, that is
enforced in the apiserver's **create strategy** — admission webhooks never see
aggregated resources.

The tenant roles ship with the chart: `cozyplane-tenant-edit` and
`cozyplane-tenant-view` (`deploy/tenant-rbac.yaml`) aggregate into the built-in
`admin`/`edit`/`view` ClusterRoles, so a namespace admin gets cozyplane's tenant
surface with nothing to wire up. They grant `export` and `peer` on VPCs, and they
name **only namespaced kinds** — deliberately: a RoleBinding cannot grant
cluster-scoped access, so a tenant can never be given `list ports` (which would
expose every other tenant's pods, addresses, MACs and placement). Never add a
cluster-scoped kind to a tenant role. See [multitenancy.md](multitenancy.md).

## Attach pods to the VPC

Add the `sdn.cozystack.io/vpc` annotation. Its value is the VPC name (owner
namespace defaults to the pod's namespace) or `<owner-ns>/<vpc>` to use a VPC
owned by another namespace. A matching `VPCBinding` must exist in the pod's
namespace or the pod fails to start (default-deny).

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app-1
  namespace: team-a
  annotations:
    sdn.cozystack.io/vpc: tenant-a          # or "team-a/tenant-a"
spec:
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "3600"]
```

The pod's `status.podIP` is a fabric IP (from the node pod CIDR), while its
interface inside the netns carries the VPC IP. The `Port` shows both:

```bash
kubectl get pod app-1 -o wide    # status.podIP is the fabric IP, e.g. 10.244.2.16
kubectl exec app-1 -- ip -4 addr show eth0   # the VPC IP, e.g. 10.10.0.2/32

# A tenant reads its OWN address off its own pod — no cluster-scoped read needed:
kubectl get pod app-1 -o jsonpath='{.metadata.annotations.sdn\.cozystack\.io/vpc-ip}'

# An OPERATOR can see the Port (cluster-scoped; a tenant may not read these):
kubectl get ports -o custom-columns=NAME:.metadata.name,VPCIP:.spec.ip,NODE:.spec.node
# NAME              VPCIP       NODE
# v100.10-10-0-2    10.10.0.2   node-2
kubectl get fabricips            # the fabric address lives here, not on the Port
```

> Ports are cluster-scoped and named `v<vni>.<ip-dashed>` — keyed by the
> globally-unique VNI so the name stays unique across namespaces. The name *is*
> the IP claim: creating it is atomic via etcd name-uniqueness.

Create a second pod (`app-2`) the same way — ideally on another node — and:

```bash
kubectl exec app-1 -- ping -c2 10.10.0.3        # same VPC: works (use app-2's VPC IP)
kubectl exec <default-pod> -- wget -qO- <app-1-fabric-ip>   # north-south: works
kubectl exec app-1 -- ping -c2 <default-pod>    # isolated: 100% loss
kubectl exec app-1 -- ping -c2 8.8.8.8          # isolated: 100% loss
```

VPC pods support `httpGet`/`tcpSocket` probes (kubelet reaches them via the
fabric IP through the bridge), and a `Service` whose selector matches VPC pods
works for traffic *into* them (Endpoints use the fabric IP).

A pod can connect to itself by its own hostname, which `/etc/hosts` maps to
`status.podIP`, if the process listens on all addresses. Other pods in the VPC
reach it on its VPC IP. The one exception is a VPC whose range covers the pod's
fabric IP: there the hostname does not lead back to the pod.

Do not bind a server to the pod's hostname or `status.podIP`. Over IPv4 the bind
succeeds, but only the pod itself can connect: probes and other pods arrive on the
VPC IP. Listen on all addresses instead.

To remove a pod from the VPC, delete the pod; its `Port` (and IP) is released
automatically.

**Revoking access.** Deleting the `VPCBinding` reaps the `Port`s of the pods it
authorized (unless another binding in that namespace still grants the VPC) and
severs those pods' VPC connectivity — they keep running but are cut off, like a
deny-all NetworkPolicy. Re-granting requires recreating the pod.

## Keep an address across pods with a PortClaim

An ordinary pod's address lives and dies with the pod. A `PortClaim` holds an
IP and MAC for as long as the claim exists, and any pod in the same namespace
that names it gets that identity — a VM across stop/start, a recreated
VirtualMachineInstance or a live migration, or any workload that must keep its
address:

```bash
kubectl apply -f - <<'EOF'
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: db, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}
  # mac: "02:00:00:00:00:42"   # optional: request a MAC
  # ip: "10.0.0.42"            # optional: request an address
EOF

kubectl -n team-a run db --image=busybox:1.36 \
  --annotations=sdn.cozystack.io/port-claim=db -- sleep 3600
```

The pod needs no `sdn.cozystack.io/vpc` annotation: the claim names the VPC (if
both are set they must agree, and a `VPCBinding` is required as usual). Once a
pod has bound the claim, `kubectl -n team-a get portclaim db` shows the pinned
address and MAC, also while no pod runs. Deleting the pod keeps the address
reserved; deleting the claim releases it. For KubeVirt, put the annotation in
the VirtualMachine's `spec.template.metadata.annotations`; KubeVirt copies it to
every launcher pod ([live-migration.md](live-migration.md)).

A claim without `vpcRef` does the same on the default network: the pod keeps its
`status.podIP` and MAC. Such a claim takes its address from the cluster pool and
refuses `ip`; the pod must not name a VPC.

```bash
kubectl apply -f - <<'EOF'
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: vm1, namespace: team-a}
spec: {}
EOF
```

## Attach a pod to more than one VPC

A pod's primary interface, `eth0`, is in the VPC of its `sdn.cozystack.io/vpc`
annotation (or on the default network). List further VPCs in
`k8s.v1.cni.cncf.io/networks` and the pod gets one more interface in each:

```bash
kubectl -n team-a run two-homed --image=busybox:1.36 \
  --annotations=sdn.cozystack.io/vpc=vpc-a \
  --annotations=k8s.v1.cni.cncf.io/networks=vpc-b -- sleep 3600
kubectl -n team-a exec two-homed -- ip -4 addr show dev net1
```

Each listed VPC needs a `VPCBinding` in the pod's namespace. A secondary
interface has an address and a route to its own VPC's range, nothing else: the
default route, `status.podIP`, Services and probes stay on `eth0`, and routing
beyond that is the guest's. The pod's VPCs must be distinct and must not
overlap. To pin a secondary interface's address and MAC, list a `PortClaim` in
its VPC in `sdn.cozystack.io/port-claims`. A PortClaim whose `spec.parentRef`
names an interface's claim gives that interface a further address, which a
`FloatingIP` can target. Full contract and limits:
[secondary-interfaces.md](secondary-interfaces.md).

## Peer two VPCs

A `VPCPeering` connects two VPCs — including two owned by different tenants —
so their pods reach each other with **native addresses, no NAT** (the AWS
VPC-peering model). It is made of **two symmetric halves**, one created by each
owner in their own namespace; the peering is live only while both halves exist
and reference each other:

```yaml
# created by team-a (owner of vpc-a)
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCPeering
metadata:
  name: to-team-b
  namespace: team-a
spec:
  vpcRef:
    name: vpc-a              # the local VPC (this namespace)
  peerRef:
    namespace: team-b        # the remote VPC
    name: vpc-b
---
# created by team-b (owner of vpc-b) — its existence IS the acceptance
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCPeering
metadata:
  name: to-team-a
  namespace: team-b
spec:
  vpcRef:
    name: vpc-b
  peerRef:
    namespace: team-a
    name: vpc-a
```

There is no accept workflow: **consent is reciprocity**. A lone half sits
`Pending` — that is the visible peering request — and flips `Ready` when the
matching half appears and both VPCs are Ready:

```bash
kubectl -n team-a get vpcpeering to-team-b
# NAME        VPC     PEERNAMESPACE   PEER    PHASE
# to-team-b   vpc-a   team-b          vpc-b   Ready
kubectl exec -n team-a app-1 -- ping -c2 <vpc-b pod IP>   # works, native IPs
```

To revoke, **either** owner deletes their half — cross-VPC traffic drops
immediately, and the surviving half returns to `Pending`. Recreating the
deleted half re-activates the peering; unlike a `VPCBinding` revocation, no
pods are severed from their *own* VPC.

Notes:

- The spec is immutable — re-pointing a peering means replacing the object,
  which re-runs the two-sided handshake.
- Peering is pairwise and **non-transitive**: a↔b plus b↔c does not connect
  a and c.
- The two CIDRs must not overlap (automatic today, since VPC CIDRs are unique
  cluster-wide).
- Peering only makes traffic *admissible* between the two VPCs; it grants no
  rights on the peer VPC itself (no attach, no export).

## Open a path to the outside (the VPC's gateway)

By default a VPC is a **closed island**: no way out, and no way in. Its
north-south boundary is a separate object — a `VPCGateway`
([docs/north-south.md](north-south.md)) — not a field on a VPC the tenant could
flip on itself:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCGateway
metadata: {name: door, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}
  nat:
    enabled: true              # outbound for pods with no floating address
  ingress:
    loadBalancer: false        # may a Service type=LB land on this VPC's pods?
  # loadBalancerClass: ...    # optional; which LB implementation assigns the NAT address
```

The gateway's egress identity comes from delegated `Service type: LoadBalancer`
objects it owns, one per address family — the cluster's LB implementation (e.g.
MetalLB) allocates and attracts the address, and who may mint one is Service RBAC
plus the allocator's own scoping ([external-addresses.md](external-addresses.md)).

A VPC has **exactly one** boundary (the oldest gateway wins), and everything
that crosses it is counted per VPC and per door — `cozyplane_vpc_ns_bytes_total`.

**`nat.enabled` creates egress objects.** The controller creates a `NATGateway`
named after the VPCGateway, a default `RouteTable` if the VPC has none, and a
`0.0.0.0/0` (and `::/0`) `Route` to that NAT gateway for each family it holds an
address for (see the next section). `status.natAddress` / `natAddress6` mirror the
NAT gateway's addresses. Cluster-internal destinations are still refused; cluster
DNS still works, because the split-horizon resolver serves VPC pods directly.

Only a family with **no assigned NAT address** (no LB implementation, or one that
cannot serve that family) still spawns a per-VPC **gateway pod** (a default-network pod with a second leg on the VPC's reserved `.1`), which
forwards under a default-deny filter: internet forwarded, cluster DNS on `:53`
allowed, everything else cluster-internal dropped. That path has no address of its
own, so its egress is masqueraded to the gateway pod's fabric address and then again
to the **node's** — meaning the tenant is indistinguishable from the platform on the
wire. Run an LB implementation.

```bash
kubectl exec app-1 -- ping -c2 1.1.1.1          # works
kubectl exec app-1 -- nslookup example.com       # resolves (node-local resolver, not the gateway)
kubectl exec app-1 -- wget -qO- http://<any-cluster-pod-ip>   # still blocked
```

Setting `nat.enabled: false` (or deleting the VPCGateway, or the VPC) deletes the
objects it created and the VPC closes again.

## Reach the internet: NAT gateways and route tables

A VPC pod's traffic leaving the VPC follows its **route table**
([docs/vpc-egress.md](vpc-egress.md)). Without one it has no internet, through a
FloatingIP or otherwise.

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: NATGateway
metadata: {name: egress, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}
  # addressClaimName: c     # optional: an IPAddressClaim whose IPv4 address it wears
  # addressClaimName6: c    # optional: ... whose IPv6 address it wears (may be the same Dual claim)
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: RouteTable
metadata: {name: main, namespace: team-a}
spec: {vpcRef: {name: vpc-a}, default: true}   # the table of every pod that names none
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: Route
metadata: {name: default, namespace: team-a}
spec:
  routeTableRef: {name: main}
  destination: 0.0.0.0/0
  target: {natGateway: {name: egress}}          # or {internet: {}}, {blackhole: {}}, {portClaim: {name: router}}
```

- A pod picks a table with the annotation `sdn.cozystack.io/route-table: <name>`;
  without it, it gets the VPC's default table.
- `internet: {}` sends the pod out as its **FloatingIP**; a pod without one is
  dropped. A FloatingIP workload needs a table with `0.0.0.0/0 → internet`, or its
  replies to inbound clients leave through the NAT gateway and break.
- Longest prefix wins, over the VPC's own CIDR, its peers' CIDRs and the Routes:
  `192.0.2.0/24 → natGateway partner` in a table whose default is `internet` sends a
  FloatingIP workload to the partner as the `partner` NAT gateway's address.
- `portClaim: {name: router}` sends the traffic to a VM of the VPC that routes, a VPN
  gateway for example, and lets that VM forward the replies into the VPC. The VM
  binds the claim with the `sdn.cozystack.io/port-claim` annotation. Pods in a
  SecurityGroup need `cidr` rules for the remote range, as for any traffic across the
  VPC's boundary ([vpc-egress.md](vpc-egress.md) §3.4).
- Only the VPC's own namespace can create NAT gateways, tables and routes; a
  namespace that attaches pods through a `VPCBinding` can choose among the tables.

Each node SNATs its own pods; the NAT gateway's port space is leased to nodes in
blocks (`kubectl get natportblocks`). At most `64512 / blockSize` nodes can NAT
through one NAT gateway at once — 64 at the default block size (#66). Refusals are
counted by reason in `cozyplane_nat_drops_total` and `cozyplane_route_drops_total`.

**Ingress is closed by default too.** A `Service` of type `LoadBalancer` whose
backends are VPC pods is *refused* unless this VPC's gateway sets
`ingress.loadBalancer: true` — whoever created the Service, and in whatever
namespace. Without it the platform would attract the address, deliver it, and
hand it to a tenant's pod with the tenant's own networking never consulted.
Refusals are counted (`cozyplane_vpc_ns_denied_total`), so "my LoadBalancer
doesn't reach the VPC" has an answer. The gateway needs the chart's `egress.*` values (cluster pod/service
CIDRs, cluster DNS IP) to know what to deny — set `egress.internalCIDRs` to
also cover your node/management networks.

> **Node masquerade.** With `egress.clusterCIDR` set, the agents also install
> the classic node masquerade rule, so *default-network* pods get an internet
> return path too (pod CIDRs aren't routable outside the cluster). VPC pods
> never use it directly — their egress path is always their gateway.

## Reach a platform Service from a VPC (VPC endpoints)

A VPC pod cannot reach the default network. When a workload needs one platform
Service (the Kubernetes API, for instance), the operator offers it and the
tenant places it in a VPC ([vpc-endpoints.md](vpc-endpoints.md)).

The operator offers the Service and grants it to a namespace:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: EndpointService
metadata: {name: kube-apiserver}
spec:
  serviceRef: {namespace: default, name: kubernetes}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: connect-kube-apiserver, namespace: team-a}
rules:
  - apiGroups: ["sdn.cozystack.io"]
    resources: ["endpointservices"]
    resourceNames: ["kube-apiserver"]
    verbs: ["connect"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: connect-kube-apiserver, namespace: team-a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: connect-kube-apiserver}
subjects:
  - {apiGroup: rbac.authorization.k8s.io, kind: Group, name: team-a-admins}
```

The tenant creates the endpoint in the VPC's namespace:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCEndpoint
metadata: {name: kube-api, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}
  endpointServiceName: kube-apiserver
```

```sh
kubectl -n team-a get vpcendpoint kube-api -o jsonpath='{.status.ip}'
# 10.0.0.254
```

Pods of `vpc-a` now resolve `kubernetes.default.svc` to `10.0.0.254` and reach
the API there. A Kubernetes client reads the API address from
`KUBERNETES_SERVICE_HOST`, which kubelet sets to a cluster IP that does not
exist in a VPC, so the pod spec overrides it:

```yaml
env:
  - name: KUBERNETES_SERVICE_HOST
    value: kubernetes.default.svc
```

A pod in a SecurityGroup also needs an egress rule `to: {cidr: 10.0.0.254/32}`.

## Expose a workload with a floating IP

An egress gateway gets a VPC *out*; a **floating IP** gets one workload *in* — an
externally-routable address, reachable from outside the cluster, mapped 1:1 to a
tenant IP, with the caller's **real source address preserved**. Unlike a Service
`type=LoadBalancer` (one VIP over many backends), a floating IP points at a single
workload. Its *delivery* does not route through the gateway: the address maps
straight to the tenant IP in the eBPF datapath.

**Its replies need an `internet` route.** Inbound delivery works with any route
table, but what the workload sends back follows its table like any other egress
([vpc-egress.md](vpc-egress.md) §3.2). Under `0.0.0.0/0 → natGateway`, which is what
the default table of a `VPCGateway` with `nat.enabled` holds, the replies leave from
the NAT gateway's address and the client drops them. Give the workload a table whose
route for its clients is `internet`:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: RouteTable
metadata: {name: public, namespace: team-a}
spec: {vpcRef: {name: vpc-a}}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: Route
metadata: {name: public-default, namespace: team-a}
spec:
  routeTableRef: {name: public}
  destination: 0.0.0.0/0             # and a second Route for ::/0 with a v6 FloatingIP
  target: {internet: {}}
```

and annotate the pod `sdn.cozystack.io/route-table: public`. With that route it is a
**true public IP**: the workload also *egresses the internet from it*, so its
outbound source address equals the public IP it is reached on (what external
allow-listing needs). Cluster-internal traffic (its own VPC, cluster DNS) is
unaffected.

Its *address* comes from a delegated `Service type: LoadBalancer` the FloatingIP
owns: the cluster's LB implementation allocates it (and attracts it), cozyplane
consumes `status.loadBalancer.ingress` and delivers
([external-addresses.md](external-addresses.md)). Who may mint an address is
Service RBAC + the allocator's own scoping.

> **cozyplane does not announce the address.** It *delivers* it. Something else must
> attract it to a node — a CCM assigning it to a VNIC, MetalLB, a static route, or
> simply the address configured on a node. Whichever node it lands on will deliver
> it, because the uplink hook runs at tc ingress, ahead of the kernel's routing
> decision. There is no ARP/NDP responder and no BGP speaker here, by design.

A tenant binds one to a workload in their VPC:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: FloatingIP
metadata: {name: web, namespace: team-a}
spec:
  vpcRef: {name: vpc-a}        # a VPC in this namespace
  target: 10.0.0.5             # the tenant IP to expose
  # loadBalancerClass: ...    # optional; which LB implementation assigns the address
  # addressClaimName: my-eip  # optional; a reserved address (see below)
```

Without `addressClaimName` the address is **dynamic**: the LB implementation
auto-assigns one, and it lives for the FloatingIP's lifetime. To keep an address
across FloatingIPs (the AWS-EIP model), reserve it first with an `IPAddressClaim`
(`local.sdn.cozystack.io`, the address-controller — if your platform ships it; it
is optional) and name the claim in `addressClaimName`. cozyplane then marks its
owned Service for the claim's driver, which pins the reserved address onto it;
deleting the FloatingIP releases nothing — the address stays reserved by the
claim, ready for the next binding. A `VPCGateway`'s NAT identity reserves the
same way, one single-family claim per family
(`spec.nat.addressClaimName` / `addressClaimName6`).

cozyplane mints the delegated Service; the LB implementation assigns the address
into its `status.loadBalancer.ingress`, and the FloatingIP consumes it. The
address is advertised (cozyplane synthesizes the Service's EndpointSlice, whose
readiness is what makes e.g. MetalLB announce) and made reachable only while the
`target` IP belongs to a **live Port** — a running pod. The address follows the
pod across reschedules; until a pod actually runs with the target IP, the binding
holds its address but stays `Pending` — held, just not yet announced:

```bash
kubectl -n team-a get floatingip web
# NAME   ADDRESS       VPC     TARGET     PHASE
# web    203.0.113.7   vpc-a   10.0.0.5   Pending

kubectl -n team-a get floatingip web -o \
  jsonpath='{range .status.conditions[*]}{.type}={.status}{"\n"}{end}'
# ServiceReady=True
# AddressAssigned=True
# TargetLive=False           <- no running pod has 10.0.0.5 in vpc-a yet
# TargetExclusive=True
```

Start a pod with `10.0.0.5` in `vpc-a` and the binding goes `Ready`. Binding a
floating IP to a PortClaim's address makes it a stable public IP that survives
pod churn, VM restarts and live migration.

> **Status today.** Live and dev-cluster-validated end to end: the `floating` map,
> the uplink-ingress DNAT with source preservation, the `from_pod` SNAT reply, and
> delivery to the pod wherever it lives (over the overlay if the address landed on a
> different node). What does *not* exist, and never will, is an announcement layer —
> see the note above: attraction is the platform's job.

## Limitations (today)

These are prototype constraints, not permanent:

- **Overlapping VPC CIDRs are supported.** Two tenants may both use
  `10.0.0.0/24` (or any range, including the cluster pod CIDR): everything is
  delivered by (network id, IP), so identical VPC IPs in different VPCs stay
  distinct — same node or across nodes, and for north-south too. The one
  restriction: **overlapping VPCs cannot peer** (peered traffic is routed
  natively, so a shared address would be ambiguous); a `VPCPeering` between them
  stays `Pending` with `CIDRsDisjoint=False`.
- **A VPC's way in and out is its `VPCGateway`, not a field on the VPC.** With no
  gateway a VPC is a closed island (no internet, no external address, no
  LoadBalancer ingress); same-VPC and peered-VPC traffic still work. `nat.enabled`
  opens outbound; `ingress.loadBalancer` admits a `Service type=LB` onto its pods.
  Still missing: per-destination *egress* policy beyond SecurityGroups, and a
  metadata endpoint ([vm-provisioning.md](vm-provisioning.md)).
- **The single-pod gateway is gone — unless no NAT address is assigned.** A
  gateway whose families all have LB-assigned addresses has no pod at all (eBPF
  SNAT at each pod's veth, state on the pod's own node). A family with no assigned
  address still gets one pod per VPC (Recreate strategy): a node failure or image
  roll interrupts that VPC's egress until it reschedules, and established flows
  don't survive the move (conntrack is in the pod). Run an LB implementation.
- **All three policy layers exist**: `SecurityGroup` (within and across peered
  VPCs), upstream `NetworkPolicy` (the default network) and `HostFirewall` (nodes).
  A `VPCPeering` no longer opens two VPCs to each other completely — SecurityGroups
  still gate what crosses. See [policy-layers.md](policy-layers.md). Known gaps:
  ICMP rules, and the TCP SYN-gate standing in for a real connection table.
- **IPv4 only.**
- **Revocation is one-way:** deleting a `VPCBinding` severs attached pods, but
  recreating the binding does not reattach a running pod — recreate the pod.
  (Revocation *is* replayed across agent outages: a sever finalizer holds each
  reaped `Port` terminating until the node's agent acknowledges, and the
  controller releases it if the node itself is gone. `VPCPeering` revocation is
  simpler still: recreating a deleted half re-activates the peering.)
- **The tenant API is aggregated-only.** `sdn.cozystack.io` (VPC, Port, VPCGateway,
  FloatingIP, …) is served *exclusively* by the aggregated apiserver — there is no
  CRD mode and no `apiserver.enabled` switch. Only `local.sdn.cozystack.io`
  (`FabricIP`) is a CRD. The two groups are disjoint on purpose: a CRD keeps
  publishing OpenAPI paths after an APIService takes its group over, the specs
  collide, and `kubectl apply` of every cozyplane object then fails client-side.
  ([api-groups.md](api-groups.md).) This is also *why* `export`/`peer`/`attach` are
  enforced in the registry strategies: admission never sees aggregated resources.

## Troubleshooting

- **Nodes stay NotReady / no CNI conf:** check the agent logs
  (`kubectl -n kube-system logs -l app=cozyplane-agent`). The agent writes
  `/etc/cni/net.d/10-cozyplane.conflist` only after the datapath is up. A common
  cause is the agent having no pod supernet to allocate from — check `--cluster-cidr`.
- **`no matches for kind "VPC"`:** the aggregated apiserver isn't installed or isn't
  Ready. The tenant kinds are not CRDs — see Install. Check
  `kubectl get apiservices | grep sdn.cozystack.io`.
- **VPC pod stuck ContainerCreating:** the VPC may not be `Ready` (no VNI yet —
  check the controller), or the plugin couldn't reach the API. The plugin uses a
  kubeconfig the agent writes to `/run/cozyplane/kubeconfig` from its
  service-account token.
- **Cross-node traffic fails but same-node works:** check that UDP 6081 (Geneve)
  flows between nodes and that the agent populated the maps — agent logs show
  `remote set` (Node CIDRs) and `remote port set` (VPC pods).
- **Inspecting the datapath on a node** (kind): `docker exec <node> ip -d link
  show cozyplane0` (the Geneve device), and for captures attach netshoot to the
  node's netns: `docker run --rm --net=container:<node> --privileged
  nicolaka/netshoot tcpdump -ni any udp port 6081`.
