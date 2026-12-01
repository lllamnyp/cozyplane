# Secondary attachments: one workload in several VPCs

A pod — in practice a KubeVirt VM's launcher — may need an interface in more than one VPC: a router or firewall appliance between a private VPC and a public one, a management network beside a service network, a database reachable from two tenants' VPCs without peering them. Public clouds model this as a secondary network interface (an OCI secondary VNIC, an AWS secondary ENI), each in its own subnet and each able to carry its own public address.

cozyplane's own answer is native multi-attach ([design.md](design.md) §9): the single CNI realises every attachment, no meta-plugin. That is still the direction for a standalone install. This document describes the shape that works **today**, where a cluster already runs Multus — Cozystack does — and KubeVirt describes a VM's second NIC only as a Multus network.

## The contract

The primary interface (`eth0`) is unchanged: default network, or a VPC through `sdn.cozystack.io/vpc` / `sdn.cozystack.io/port-claim`, with its fabric IP and bridge.

Every other interface comes from a meta-plugin delegating to cozyplane with a network configuration that names a VPC:

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: vpc-b, namespace: tenant-a}
spec:
  config: '{"cniVersion": "1.0.0", "type": "cozyplane", "vpc": "vpc-b"}'
```

The meta-plugin has to be what kubelet runs: kubelet takes the lexically first conflist in `/etc/cni/net.d`, and Multus writes `00-multus.conf`, so cozyplane's own conflist must sort after it (`cniConfName: 05-cozyplane.conflist`, say) and be named as Multus's primary network. The agent removes a cozyplane conflist it finds under any other name, so renaming it on a running cluster does not leave the old file in charge.

`vpc` takes the `sdn.cozystack.io/vpc` syntax: `<vpc>` in the pod's namespace, or `<owner-ns>/<vpc>`. The plugin recognises a secondary attachment by the interface name it is asked for (anything but `eth0`) and refuses one whose configuration names no VPC.

What a secondary interface gets:

- **A VPC address, nothing else.** No fabric IP, no bridge, no default route: kubelet probes, Services and the underlay keep using `eth0`. Inside the pod the interface carries its VPC address as a host route plus a route to the VPC's own range through the on-link hop (`169.254.1.1` / `fe80::1`), answered by its host veth exactly as on `eth0`.
- **The same authorisation as a primary attachment.** A `VPCBinding` in the pod's namespace must name the VPC; the network configuration is not trusted to grant anything.
- **Its own Port**, labelled `sdn.cozystack.io/pod-interface: <ifname>`. The label keeps the two DELs apart: the runtime releases each interface separately, and the primary DEL skips labelled Ports.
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
- **Each secondary ADD adds its entry**, and its DEL removes it. The entry is keyed by the VPC the network configuration names, not by the Port, because a migration source's claimed Port already points at the target when the source is torn down. A migration target records the same address as the source: it is pinned to the claim.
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

- **Hot attach and detach.** An attachment is made when the pod sandbox is created, so adding or removing a network takes effect with a new launcher pod.
- **Routes beyond the VPC's own range.** A secondary interface routes only its VPC's CIDR; peered ranges and `RouteTable` destinations stay on the primary interface unless the guest adds routes of its own.
- **Multiple interfaces into one VPC**, and secondary private addresses on one interface.
- **Native multi-attach** without a meta-plugin (design.md §9) — the tenant-facing shape (a network list on the VM) does not change when it lands.
