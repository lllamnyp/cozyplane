# Secondary interfaces

A pod, in practice a VM, can have interfaces in further VPCs beside its primary
one. cozyplane creates each interface, gives it an address and a MAC, and
delivers traffic to and from it. Everything above that is the guest's: which
interface a destination leaves through, forwarding between interfaces, any
address beyond the one assigned.

There is no meta-CNI and no `NetworkAttachmentDefinition`. The one cozyplane CNI
call that sets up `eth0` also sets up the rest.

## Contract

The pod annotation `k8s.v1.cni.cncf.io/networks` lists the secondary
interfaces, in the Network Plumbing Working Group's syntax. Each element's
`namespace`/`name` is read as a **VPC reference**, the same reference
`sdn.cozystack.io/vpc` takes. The namespace defaults to the pod's.

```yaml
metadata:
  annotations:
    sdn.cozystack.io/vpc: vpc-a                       # primary interface, eth0
    k8s.v1.cni.cncf.io/networks: storage, shared/backup@bk0
```

or, as KubeVirt writes it:

```yaml
    k8s.v1.cni.cncf.io/networks: |
      [{"name":"storage","namespace":"team-a","interface":"pod16477688c0e","mac":"02:00:00:aa:bb:cc"}]
```

| Field | Meaning |
|-------|---------|
| `name`, `namespace` | The VPC. |
| `interface` | The interface name in the pod. Default `net<N>`, N counting from 1. |
| `mac` | The interface MAC. Default: generated, or the PortClaim's. |

Any other field (`ips`, `default-route`, `cni-args`, …) fails the pod's
sandbox creation; none is dropped silently.

The primary interface is unchanged: `eth0`, on the default network or in the VPC
that `sdn.cozystack.io/vpc` or the pod's PortClaim names.

ADD refuses the pod, before attaching anything, when:

- the pod's namespace has no `VPCBinding` to a listed VPC;
- two of the pod's interfaces, the primary included, are in the same VPC;
- the CIDRs of two of the pod's VPCs, the primary's included, overlap;
- the pod is a VPC gateway pod (`sdn.cozystack.io/gateway-for`);
- more than 16 networks are listed.

After a successful ADD the CNI writes `k8s.v1.cni.cncf.io/network-status` on the
pod: one entry per interface with its name, addresses and MAC, the primary
marked `default`. A secondary's `name` is `<vpc namespace>/<vpc name>`. A pod
with no secondary interface gets no such annotation.

## What a secondary interface gets

- A veth with the requested name in the pod. The host side is named
  `cps<10 chars of the sandbox id><2 hex digits of its position in the list>`.
- One address from the VPC, as a host route (`/32` or `/128`), and one route:
  the VPC's first CIDR, on-link through the same link-local hop `eth0` uses
  (`169.254.1.1` or `fe80::1`). The host veth answers ARP/NDP for it.
- Its own `Port`, labelled `sdn.cozystack.io/pod-interface: <name>`. The Port of
  the primary interface's first address has no such label.
- The VPC's default RouteTable. `sdn.cozystack.io/route-table` applies to the
  primary interface only.

It does **not** get:

- a default route — that stays on `eth0`;
- a fabric IP — the pod has one, on `eth0`, so kubelet probes, Kubernetes
  Services and `status.podIP` reach the primary interface only;
- cluster DNS steering — a query sent from a secondary interface is not
  rewritten to the pod's fabric address; resolve through `eth0`;
- IPv6 Router Advertisements — the responder serves primary interfaces, since
  an RA would also install a default route.

A `FloatingIP` on a secondary interface's address is not refused, and has not
been validated. It matches its target by VPC and address alone, so it becomes
`Ready` like any other. Whether the public address then answers is left to two
things nothing checks:

- the VPC's default RouteTable must route to `internet`, because that is the
  table a secondary interface gets, and a floating address translates replies
  under an `internet` route only;
- the guest must send replies out of the secondary interface, by policy routing
  on the source address, because its default route is on `eth0` and a packet
  leaving `eth0` with another interface's address is dropped.

## Traffic

The fabric keys delivery on `{VPC, address}` and checks the source of every
packet a pod sends against the veth it arrived on. Consequences:

- A packet for a secondary interface's address is delivered to that interface
  and no other. The fabric cannot return a reply through a different interface
  than the one that owns the destination address.
- A packet leaving a secondary interface must carry that interface's address as
  its source. Anything else is dropped at `from_pod`, so a guest that forwards
  transit traffic between its interfaces is dropped too.
- Asymmetry can only be made by the guest: a reply leaves by the guest's route
  to the peer, which need not be the interface the request arrived on. With the
  routes above this arises only for a peer outside the interface's VPC CIDR (a
  peered VPC, a NAT gateway destination); the guest then needs a route for that
  destination through the secondary interface, or policy routing by source.

## Guest responsibilities

In a container, the CNI has already configured the address and the route.

In a VM, the guest configures the interface itself. KubeVirt's bridge binding
serves the interface's address over DHCP (IPv4); the guest must enable DHCP on
the NIC, and should not take a default route from it. Further routes, policy
routing and forwarding are the guest's to set up.

## PortClaims

A secondary interface keeps its address and MAC across pods through a
`PortClaim` in its VPC, listed in `sdn.cozystack.io/port-claims`
(comma-separated). Each claim binds the interface whose VPC the claim's
`spec.vpcRef` names; one-interface-per-VPC makes that unambiguous.
`sdn.cozystack.io/port-claim` keeps naming the primary interface's claim.

```yaml
metadata:
  annotations:
    sdn.cozystack.io/port-claim: vm1            # eth0
    sdn.cozystack.io/port-claims: vm1-storage   # the interface in vm1-storage's VPC
    k8s.v1.cni.cncf.io/networks: storage
```

ADD refuses a listed claim whose VPC none of the pod's secondary interfaces is
in, two claims for one interface, and a `mac` in the networks annotation that
differs from the claim's.

Live migration works per interface, exactly as for the primary
([live-migration.md](live-migration.md)): the target launcher's interface is
staged without local delivery, the agent listens on its host veth for the
guest's announcement, and the claim's Port is re-pointed to the target node.
Each interface cuts over on its own announcement.

## Secondary addresses

An interface can carry further addresses from its VPC. A secondary address is a
`PortClaim` whose `spec.parentRef` names the PortClaim of the interface it
belongs to:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: vm1, namespace: team-a}      # an interface: MAC and first address
spec: {vpcRef: {name: vpc-a}}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: vm1-b, namespace: team-a}    # a second address on that interface
spec: {vpcRef: {name: vpc-a}, parentRef: {name: vm1}}
```

The pod names only interface claims (`sdn.cozystack.io/port-claim`,
`sdn.cozystack.io/port-claims`). At ADD the CNI binds every claim in the pod's
namespace whose parent is one of them, on that parent's interface, primary or
secondary. Which interface an address lands on is decided by its parent alone,
never by its VPC.

- The interface must be claimed: an unclaimed interface takes no secondary
  addresses. Up to 8 per interface.
- The claim is in its parent's VPC, sets no `spec.mac`, and may request
  `spec.ip`. `spec` is immutable, so an address does not move between
  interfaces. A default-network claim is not a parent.
- Each secondary address is its own `Port`, labelled
  `sdn.cozystack.io/pod-interface: <interface>`, with the interface's MAC.
  Anything that targets an address in the VPC can target it: a `FloatingIP` on
  it gives the pod a further public address. For an address on a secondary
  interface, see the limits on a `FloatingIP` under
  [What a secondary interface gets](#what-a-secondary-interface-gets).
- On the primary interface, replies leave by the default route through the
  interface the address is on, so the guest needs no policy routing. To
  originate from a secondary address the guest picks it as the source.
- In a container the CNI adds the address to the interface. A VM guest adds it
  itself (static configuration or cloud-init): KubeVirt's DHCP offers one
  address per interface.
- The set is read when the sandbox is created. A claim created later takes
  effect at the pod's next start.
- On live migration an interface's secondary addresses move with it, on the
  guest's announcement of the interface's first address.
- Deleting a secondary address's claim, or its Port, stops delivery of that
  address only; the interface and its other addresses stay in service.
- A secondary address whose parent is deleted, or is named by no pod, is bound
  nowhere; its claim keeps the address pinned.

## Teardown

DEL finds a sandbox's secondary interfaces by their host veth names and its
Ports by pod UID, never from the annotation: it works when the pod object is
already gone. Unclaimed Ports are deleted; claimed Ports stay with their claim.
A secondary attachment that fails during ADD releases the secondary interfaces
already made and fails the ADD.

Revoking the `VPCBinding` to a secondary interface's VPC severs that interface
only. The pod's other interfaces, and its fabric IP, keep working.

## SecurityGroups

A SecurityGroup selects pods by label, per VPC. That model assumed one
interface per pod. With secondary interfaces a pod's labels select **every**
interface it has in a group's VPC, and there is no way to put two interfaces of
one VM into different groups by anything but their VPC.

**SecurityGroups will have to change.** The direction is groups attached to
Ports (and PortClaims), not selected by pod labels, with `v1alpha2` of the
affected kinds. This change does not start that work. What it does:

- Each secondary Port carries the pod's label snapshot, so the groups of its VPC
  evaluate it as they evaluate a primary Port.
- A VPC a VM is newly attached to has no group selecting the VM until one is
  written there. Until then the interface is **allow-all within that VPC**, as
  any ungrouped Port is.

## Limits

- One interface per VPC per pod.
- The pod's VPCs must not overlap. The fabric would deliver correctly, but the
  guest would hold two routes to one range.
- At most 16 secondary interfaces.
- No hot-plug: the set of interfaces is fixed when the sandbox is created.
- Secondary addresses only on claimed interfaces, and fixed when the sandbox
  is created.

## KubeVirt

KubeVirt declares a VM's `multus` networks in `k8s.v1.cni.cncf.io/networks` on
the launcher pod and reads `k8s.v1.cni.cncf.io/network-status` back; it never
calls Multus itself. Its `networks[].multus.networkName` is therefore a VPC
reference here. KubeVirt 1.9 looks the name up as a
`NetworkAttachmentDefinition` unless its `ExternalNetResourceInjection` feature
gate is enabled; setting that, and rendering PortClaims and the annotations for
a VM, belongs to the platform that deploys KubeVirt, not to cozyplane.

A VM NIC in a second VPC, with its identity pinned:

```yaml
spec:
  template:
    metadata:
      annotations:
        sdn.cozystack.io/port-claim: vm1          # PortClaim in the primary VPC
        sdn.cozystack.io/port-claims: vm1-back    # PortClaim in VPC "back"
    spec:
      domain:
        devices:
          interfaces:
          - {name: default, bridge: {}}
          - {name: back, bridge: {}}
      networks:
      - {name: default, pod: {}}
      - {name: back, multus: {networkName: back}}   # a VPC in the VM's namespace
```
