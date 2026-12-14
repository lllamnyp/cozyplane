# Secondary attachments: one workload in several VPCs

A pod — in practice a KubeVirt VM's launcher — may need an interface in more than one VPC: a router or firewall appliance between a private VPC and a public one, a management network beside a service network, a database reachable from two tenants' VPCs without peering them. Public clouds model this as a secondary network interface (an OCI secondary VNIC, an AWS secondary ENI), each in its own subnet and each able to carry its own public address.

cozyplane attaches every interface itself ([design.md](design.md) §9): the single CNI realises every attachment, with no meta-plugin in front of it. It speaks the Network Plumbing Working Group's multi-network contract, because that is the one KubeVirt describes a VM's second NIC with: the pod selects networks in `k8s.v1.cni.cncf.io/networks`, each network is a `NetworkAttachmentDefinition`, and the plugin reports what it attached in `k8s.v1.cni.cncf.io/network-status`.

## The contract

The primary interface (`eth0`) is unchanged: default network, or a VPC through `sdn.cozystack.io/vpc` / `sdn.cozystack.io/port-claim`, with its fabric IP and bridge.

Every other interface is a network the pod selects, defined by a `NetworkAttachmentDefinition` that names a VPC:

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: vpc-b, namespace: tenant-a}
spec:
  config: '{"cniVersion": "1.0.0", "type": "cozyplane", "vpc": "vpc-b"}'
---
kind: Pod
metadata:
  annotations:
    k8s.v1.cni.cncf.io/networks: vpc-b            # or [{"name":"vpc-b","interface":"net1"}]
```

`vpc` takes the `sdn.cozystack.io/vpc` syntax: `<vpc>` in the pod's namespace, or `<owner-ns>/<vpc>`. Only the `NetworkAttachmentDefinition` CRD is needed, not Multus: the plugin reads the definitions itself (the agent's ServiceAccount gets `get` on them), and KubeVirt reads them too, to create the launcher pod.

In the primary ADD the plugin reads the pod's selection, in either form the contract allows — the short `<name>`, `<namespace>/<name>`, `…@<interface>` list or the JSON list of selection elements — and, for each network, resolves its definition, refuses one for any plugin but cozyplane (nothing else would run it) and attaches the interface the element names, `net<N>` when it names none. KubeVirt names the interface `pod<hash of the network name>` and expects to find it when the VM starts, so the interfaces are created before the ADD returns, and if one of them fails the ADD fails with the others released. An element's `mac` is applied when no PortClaim pins another; `ips` is refused, since the address comes from the VPC or its PortClaim. The plugin then writes `k8s.v1.cni.cncf.io/network-status`: `eth0` marked `default`, then one entry per network with its interface, address and MAC. KubeVirt keys a VM's interfaces by that annotation, so without it a network added to a running VM never reaches the guest.

The kubelet issues one DEL, for `eth0`, and the plugin releases the secondary interfaces with it.

A cluster that does run a meta-plugin in front of cozyplane sets `multiNetwork: delegate` (the agent's `--multi-network=delegate`): the primary ADD then ignores the selection, and the meta-plugin calls cozyplane once per interface with the definition's configuration and writes `network-status` itself. The plugin recognises such a call by the interface name it is asked for (anything but `eth0`) and refuses one whose configuration names no VPC. Both modes at once would attach every network twice, which is why the mode is explicit.

What a secondary interface gets:

- **A VPC address, nothing else.** No fabric IP, no bridge, no default route: kubelet probes, Services and the underlay keep using `eth0`. Inside the pod the interface carries its VPC address as a host route plus a route to the VPC's own range through the on-link hop (`169.254.1.1` / `fe80::1`), answered by its host veth exactly as on `eth0`.
- **The same authorisation as a primary attachment.** A `VPCBinding` in the pod's namespace must name the VPC; the network configuration is not trusted to grant anything.
- **Its own Port**, labelled `sdn.cozystack.io/pod-interface: <ifname>`. The primary DEL finds the interfaces to release through the label; in delegate mode it skips them, since the meta-plugin releases each interface separately.
- **Security groups and floating IPs per address.** Membership is computed per Port from the pod's labels, and a `FloatingIP` targets a VPC address, so each interface can carry its own public address.
- **Its address on the pod.** The pod's `sdn.cozystack.io/vpc-ips` annotation maps every VPC the pod has an interface in to that interface's address, keyed in the `vpc` syntax above, so a consumer that targets one interface, such as a floating IP for a VM's second NIC, reads the address instead of guessing it (see below).

## The per-VPC address map

`sdn.cozystack.io/vpc-ip` names the primary interface's address only. A pod with secondary interfaces also carries `sdn.cozystack.io/vpc-ips`, a JSON object from VPC to address:

```yaml
metadata:
  annotations:
    sdn.cozystack.io/vpc-ip: 10.0.0.5
    sdn.cozystack.io/vpc-ips: '{"vpc-a":"10.0.0.5","vpc-b":"10.1.0.7","shared/vpc-c":"10.2.0.9"}'
```

The plugin writes it, using the agent's service account like the `vpc-ip` stamp:

- **The primary ADD starts the map afresh** with its own entry, in the same patch as `vpc-ip` and `vpc-mac`. The primary interface is attached first, so entries the pod was created with are dropped before anything reads them.
- **Each secondary ADD adds its entry**, and in delegate mode its DEL removes it. The entry is keyed by the VPC the network configuration names, not by the Port, because a migration source's claimed Port already points at the target when the source is torn down. A migration target records the same address as the source: it is pinned to the claim. In native mode the secondary interfaces go with the primary DEL, which does not read the definitions again, so their entries stay on a pod that is being deleted anyway.
- **Writes are a read-modify-write with the pod's `resourceVersion`**, retried on conflict, so two interfaces attached close together do not overwrite each other's entry. The stamp is best-effort: an interface works without it.

Like `vpc-ip` it is a copy for readers ([multitenancy.md](multitenancy.md) R1); the Port stays the source of truth, and nothing in cozyplane reads the map back. The map holds one address per VPC, which is why two interfaces into one VPC stay outside the contract below. A tenant can edit the annotation on its own pod, so a consumer must treat an entry as the tenant's statement, exactly as it treats `vpc-ip`: it may point at any address in a VPC the pod's namespace is bound to, including a shared VPC's other members. The next primary ADD resets the map.

## Pinned identity: PortClaims for secondary interfaces

A VM keeps a secondary NIC's address and MAC across restarts and live migration the same way it keeps its primary one ([live-migration.md](live-migration.md)): a `PortClaim`. The pod lists the claims of its secondary interfaces in `sdn.cozystack.io/port-claims`, comma-separated; each secondary attachment binds the listed claim whose VPC it joins:

```yaml
metadata:
  annotations:
    sdn.cozystack.io/vpc: vpc-a
    sdn.cozystack.io/port-claim: vm1            # eth0, in vpc-a
    sdn.cozystack.io/port-claims: vm1-vpc-b     # the interface the vpc-b network creates
```

Keying the choice by VPC rather than by interface name is deliberate: KubeVirt names a secondary pod interface after a hash of the network name, which the author of the VM never sees. The cost is that a pod attaches to one VPC through at most one claimed interface; two claims for one VPC are refused. A secondary attachment with no matching claim is ephemeral, like an unclaimed pod's.

The primary claim can carry the same list in its own `sdn.cozystack.io/port-claims` annotation. A secondary attachment whose pod lists no claim for its VPC looks there next, so a workload controller keeps the list on the claim when it cannot reach the annotations of a pod it already runs. KubeVirt is the case in point: it copies a VM's template annotations to the VMI only when the VMI is created, and builds every later launcher, migration targets included, from the VMI, so a network added to a running VM would otherwise never find its claim and get a new address on every migration. The lookup stays in the pod's namespace and follows only the claim the pod itself names, so it grants nothing the pod's author could not already name in the pod; the pod's own list wins when both have a claim for one VPC:

```yaml
kind: PortClaim
metadata:
  name: vm1
  annotations:
    sdn.cozystack.io/port-claims: vm1-vpc-b,vm1-vpc-c   # vm1-vpc-c was added while the VM ran
```

The `PortClaim` controller indexes pods by both annotations and follows the primary claim's list the same way, so cutover re-points a secondary claim's Port to the active launcher exactly as it does the primary one.

## What is not covered

- **Hot attach and detach in place.** An attachment is made when the pod sandbox is created. KubeVirt adds or removes a network on a running VM by live-migrating it: the target launcher is created with the new selection and reports it in `network-status`. Changing the selection on a running pod changes nothing.
- **Routes beyond the VPC's own range.** A secondary interface routes only its VPC's CIDR; peered ranges and `RouteTable` destinations stay on the primary interface unless the guest adds routes of its own.
- **Multiple interfaces into one VPC**, and secondary private addresses on one interface.
- **Networks of other plugins** (`bridge`, `macvlan`, SR-IOV) beside cozyplane's. They need a meta-plugin, and with one the cluster runs in delegate mode.
