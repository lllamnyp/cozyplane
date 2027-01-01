# cozyplane

A multi-tenant, eBPF-based CNI for [Cozystack](https://cozystack.io), built so
that cloud-style tenancy — not a flat cluster network — is the backbone. It
replaces kube-ovn for VPC networking, and it can own Services too: `cozyplane-kpr`
(Cilium's LB control plane + socket-LB) replaces kube-proxy outright.

> **Status: functional, pre-production.** The default pod network and the full VPC
> datapath — tenant isolation, overlapping CIDRs, peering, a declared and metered
> north-south boundary, floating public IPs, and IPv6/dual-stack — work and are
> covered by an e2e suite. All three policy layers (`SecurityGroup`,
> `NetworkPolicy`, `HostFirewall`), split-horizon DNS, per-VPC Services, and a
> tenant persona in the API are built. VM live migration with **IP + MAC
> preservation** is validated on a real cluster with KubeVirt (including an IPv6
> VM), and the whole thing is packaged for Cozystack. See
> [docs/roadmap.md](docs/roadmap.md) for the built-vs-outstanding checklist,
> [docs/design.md](docs/design.md) for the vision, and
> [docs/internals.md](docs/internals.md) for what exists as-built.

## What works today

- **Default/system pod network** over an eBPF Geneve overlay: cross-node
  pod-to-pod, node↔pod, kubelet probes. Dual-stack (IPv4 + IPv6). It can coexist
  with kube-proxy, but it no longer needs to — see Services, below.
- **VPCs**: a namespaced `VPC` (its namespace is its owner); a pod attaches by
  annotation, gated default-deny by a `VPCBinding` in the pod's namespace. Same-VPC
  pods reach each other across nodes; a VPC pod can't initiate to anything outside
  its VPC unless explicitly allowed.
- **Overlapping VPC CIDRs**: delivery is net-scoped (VNI-keyed), so distrusting
  tenants may reuse the same address ranges without collision.
- **Tenancy & revocation**: the VPC owner grants use with a `VPCBinding` (creation
  gated by an `export` SAR on the VPC); deleting it reaps the Ports and severs the
  attached pods.
- **Dual-address bridge**: a VPC pod's `status.podIP` is a unique fabric IP (so
  kubelet probes, Services, and the system network can reach it) while its interface
  carries the hidden tenant VPC IP — the pod never sees the node/management network.
- **VPC peering**: symmetric `VPCPeering` halves, native cross-VPC datapath, status
  controller.
- **A declared north-south boundary**: a namespaced `VPCGateway` is the VPC's one
  door (`nat.enabled` for egress, `ingress.loadBalancer` to admit inbound). Its
  egress identity rides delegated `Service type: LoadBalancer` objects the gateway
  owns — the cluster's LB implementation allocates and attracts the address, and
  who may mint one is Service RBAC + the allocator's scoping
  (docs/external-addresses.md). Egress NAT runs **in eBPF at the pod's own veth**,
  so the VPC leaves the cluster wearing **its own address**, not the node's, and
  there is no gateway pod in the path. Every crossing is **metered** per VPC and per door
  (`cozyplane_vpc_ns_{bytes,packets}_total`), and LoadBalancer ingress into a VPC is
  **default-deny** until the gateway admits it.
- **Floating IPs (EIPs)**: `FloatingIP` gives a Port a true public address, inbound
  and outbound, NAT'd entirely in eBPF — no gateway pod. It is **delivered, not
  advertised**: cozyplane attracts nothing. Something else puts the address on the
  wire (a CCM, MetalLB, a static route, or an address configured on a node), and
  whichever node it lands on delivers it — `from_uplink` runs at tc ingress, ahead
  of the kernel's routing decision. The address is drawn from the VPC's
  `VPCGateway`'s pool, so a VPC with no door gets no external address.
- **Multi-tenancy in the API, not just the datapath**: aggregating
  `cozyplane-tenant-edit`/`-view` ClusterRoles carry **only namespaced kinds**, so a
  tenant structurally cannot enumerate what it does not own (a RoleBinding grants
  nothing cluster-scoped); the CNI stamps a pod with `sdn.cozystack.io/vpc-ip` and
  `-mac` so a tenant can learn its **own** address (`status.podIP` is the fabric IP,
  a different network); and a plain `ResourceQuota` bounds it
  (`count/vpcs.sdn.cozystack.io`, …), enforced by the aggregated apiserver.
  **A namespace *is* the tenant.**
- **IPv6 / dual-stack**: v6 VPCs ride the overlay (128-bit map keys, v4 stored in
  RFC 6052 NAT64 form); the fabric-IP family is decoupled from the VPC's, so a v6
  VPC runs even on a v4-only cluster.
- **VM live migration**: a persistent `Port` pins `{VPC IP, MAC}` to a VM NIC
  identity; a KubeVirt bridge-bound VM keeps its VPC IP and MAC across a node move
  (sub-second cutover), validated on a real cluster.
- **Split-horizon DNS for VPCs**: the datapath steers a VPC pod's cluster-DNS
  queries to a per-node resolver that answers the *tenant's* view — headless
  Services annotated into the VPC resolve to VPC IPs, other tenants' names are
  unprovable, external names forward upstream, and names follow reachability
  across peerings. ([Services in a VPC](docs/services-in-vpc.md).)
- **Services inside a VPC (ServiceVIPs)**: an annotated ClusterIP Service gets
  a VIP from the VPC's *own* address space, resolved only by the split-horizon
  DNS and load-balanced in eBPF (flow-pinned DNAT to backend VPC IPs, hairpin
  included) — the ClusterIP-equivalent for tenants, peered VPCs included.
- **IPv6 guest autoconfiguration**: the agent answers Router Solicitations
  (M=1) and runs a per-veth DHCPv6 responder handing out the exact pinned
  `/128` — a bridge-bound VM guest learns its address, default route, and DNS
  server with no console access.
- **All three policy layers**: `SecurityGroup` (intra-VPC, identity-selected),
  upstream `NetworkPolicy` (the default network), and a cluster-scoped
  `HostFirewall` (node ingress/egress) — all enforced in eBPF.
  ([policy-layers.md](docs/policy-layers.md).)
- **Services without kube-proxy**: `cozyplane-kpr` (Cilium's LB control plane +
  socket-LB) is the only service proxy on the dev cluster — kube-proxy and Cilium
  are both gone — plus LoadBalancer ingress and NodePort with the client source
  preserved.

See the [roadmap](docs/roadmap.md) and the [open issues](../../issues) for what's
outstanding.

## Known limitations

- A node needs an IPv4 default route (`0.0.0.0/0` with a gateway); the agent exits at startup without one. On a node with several links, the others get only part of the datapath: notably, a default-network pod's traffic routed out another link is not masqueraded. Tracked in [#75](https://github.com/lllamnyp/cozyplane/issues/75).
- The overlay between nodes runs only over IPv4, so every node needs an IPv4 address and IPv6-only nodes are unsupported; the agent exits at startup on one. Pods, VPCs and fabric IPs can be IPv6. Tracked in [#78](https://github.com/lllamnyp/cozyplane/issues/78).

## Documentation

Start with [design.md](docs/design.md) (the vision and the **design tenets**), then
[internals.md](docs/internals.md) (the as-built datapath).

| Doc | What it covers |
|-----|----------------|
| [docs/user-guide.md](docs/user-guide.md) | Install it, create a VPC, attach pods, verify, limitations |
| [docs/internals.md](docs/internals.md) | How it works as-built (datapath, control flow, packet walks) and how the code is structured |
| [docs/design.md](docs/design.md) | The architecture vision (three planes, dual-address bridge, identity) and the design tenets |
| [docs/control-plane.md](docs/control-plane.md) | The aggregated-apiserver control-plane design |
| [docs/roadmap.md](docs/roadmap.md) | Checklist of what's built and what's outstanding, with open-issue index |
| [docs/north-south.md](docs/north-south.md) | The VPC's one declared boundary: `VPCGateway`, eBPF egress NAT identity, metering, and why cozyplane announces nothing |
| [docs/vpc-egress.md](docs/vpc-egress.md) | *Design* — VPC egress as first-class objects: `NATGateway`, `RouteTable`/`Route`, the `internet` target, and the SNAT mechanism (expiry, port blocks, the node cap) |
| [docs/external-addresses.md](docs/external-addresses.md) | *Design* — how external addresses are sourced (a delegated Service); cozyplane allocates/attracts/reserves none |
| [docs/multitenancy.md](docs/multitenancy.md) | The tenancy rules, each justified or dropped (a namespace *is* the tenant) |
| [docs/secondary-interfaces.md](docs/secondary-interfaces.md) | A pod or VM with interfaces in several VPCs: the annotation contract, what the platform does and what the guest does |
| [docs/live-migration.md](docs/live-migration.md) | VM live migration and restarts via PortClaims (IP + MAC preservation) |
| [docs/policy-layers.md](docs/policy-layers.md) | How the three policy layers compose, and the shared trust model |
| [docs/security-groups.md](docs/security-groups.md) | Intra-VPC policy (security groups) |
| [docs/network-policy.md](docs/network-policy.md) | Upstream `NetworkPolicy` on the default network |
| [docs/host-firewall.md](docs/host-firewall.md) | The node-scoped `HostFirewall` |
| [docs/services-in-vpc.md](docs/services-in-vpc.md) | Services inside a VPC (per-VPC VIPs, split-horizon DNS) |
| [docs/vpc-dns.md](docs/vpc-dns.md) | *Design* — a resolver address for VPC pods (`169.254.169.253`) in place of intercepting the cluster DNS address |
| [docs/kube-proxy-replacement.md](docs/kube-proxy-replacement.md) | Owning Services by importing Cilium's LB + socket-LB |
| [docs/lb-ingress.md](docs/lb-ingress.md) | LoadBalancer ingress + NodePort (delivery only — cozyplane does not announce) |
| [docs/public-ip.md](docs/public-ip.md) | *Design* — a real public address for a default-network VM; supersedes cozy-proxy |
| [docs/api-groups.md](docs/api-groups.md) | The two API groups (`local.sdn` CRDs vs the aggregated `sdn`) |
| [docs/floating-ha.md](docs/floating-ha.md) | Floating IPs: separating attraction from delivery |
| [docs/vm-provisioning.md](docs/vm-provisioning.md) | *Design draft* — metadata endpoint & guest autoconfiguration |
| [docs/cross-family.md](docs/cross-family.md) | *Design draft* — cross-family (v4↔v6) peering & north-south |
| [docs/packaging.md](docs/packaging.md) | The four Helm charts, the in-repo `PackageSource` manifests, where the images are built, and the digest-pin discipline |

Contributor invariants (never reach for iptables in the datapath, 128-bit/NAT64
address form, etc.) live in [CLAUDE.md](CLAUDE.md).

## Repository layout (one line each)

```
bpf/            eBPF datapath (C, CO-RE) — tc classifier + maps; compiled object is committed and go:embed'd
datapath/       Go: load/pin eBPF, manage Geneve + maps, program bridges/locals/remotes/floating/peers
cmd/cni/        CNI plugin binary (per-pod ADD/DEL; VPC attach, PortClaim bind)
dns/            cozyplane-dns, the DNS resolver for VPC pods: CoreDNS with our plugin (separate module)
cmd/agent/      node agent DaemonSet (loads datapath, watches Nodes/VPCs/Ports/…)
cmd/sdn-controller/  controllers: VNI assignment, peering, floating IPs, live-migration cutover/GC
cmd/apiserver/  aggregated API server — serves the sdn.cozystack.io API
cmd/gateway/    per-VPC egress NAT gateway
api/sdn/        API types: VPC, Port, VPCBinding, VPCPeering, FloatingIP, SecurityGroup, …
internal/       apiserver wiring (internal/cmd, internal/setup) + controllers
pkg/apiserver/  aggregated apiserver framework
pkg/registry/   REST storage for the apiserver
pkg/generated/  generated clientset/informers/listers/openapi
config/crd/     generated CRDs (the prototype serving path, alongside the aggregated server)
deploy/         agent and cozyplane-dns DaemonSets, controller, apiserver, RBAC
chart/          four Helm charts: cozyplane, -kpr, -apiserver, -cilium-crds (docs/packaging.md)
packages/packagesources/  Cozystack PackageSource manifests that serve chart/ straight from git
test/           kind cluster config + e2e suite
```

## Quick build

```
make generate   # k8s codegen (deepcopy/conversion/defaults/openapi/clientset)
make build      # builds all binaries into bin/
docker build -t ghcr.io/lllamnyp/cozyplane:dev .   # eBPF object is committed + embedded — no clang needed
```

To change the datapath, edit `bpf/overlay.c` and regenerate the committed object
(needs clang + bpftool); see [CLAUDE.md](CLAUDE.md). Then see the
[user guide](docs/user-guide.md) to run it on kind.

## License

Apache-2.0 (see [LICENSE](LICENSE)), with two carve-outs dictated by the kernel:

- `bpf/` is **GPL-2.0** (`SPDX-License-Identifier` in the sources): the
  datapath uses eBPF helpers the kernel exposes only to GPL-compatible
  programs. The compiled object is committed and embedded into the
  Apache-licensed Go binaries, the same arrangement Cilium uses.
- `kpr/bpf_sock.o` is compiled unmodified from
  [Cilium](https://github.com/cilium/cilium)'s `bpf/bpf_sock.c` (dual
  GPL-2.0/BSD-2-Clause; kernel license string "Dual BSD/GPL") — see
  `kpr/build-bpf.sh` for provenance and the pinned tag.
