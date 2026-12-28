# VPC DNS: a resolver address of its own

**Status: DESIGN, not built.** What runs today is described in
[services-in-vpc.md](services-in-vpc.md) ("DNS — split-horizon resolver") and
[internals.md](internals.md) ("VPC DNS steering").

A VPC pod's `resolv.conf` names the cluster DNS address, which does not exist
inside a VPC. The datapath intercepts queries to it and sends them to a
per-node resolver that answers with the VPC's view. This design gives that
resolver an address of its own, `169.254.169.253`, makes it the default for new
VPC pods, and ends with the interception deleted.

What the resolver answers does not change: attached and peered Services as VPC
addresses, NXDOMAIN for the rest of the cluster domain, and everything else
forwarded.

## 1. Why stop intercepting the cluster DNS address

- **An overlapping VPC loses DNS.** `from_pod` intercepts only destinations
  outside the VPC. If the VPC's range covers the address a query is sent to, the
  query stays in the VPC and gets no answer. That address is the cluster DNS
  ClusterIP or, for a container behind a socket load balancer, a CoreDNS pod's
  address, so a VPC can collide with either range.
- **The match is a guess.** A socket load balancer replaces the ClusterIP with a
  CoreDNS pod address at `connect()`, before a packet exists. `dns_steer`
  therefore treats any cluster-internal `:53` as a query for the cluster DNS.
- **It needs per-query state.** `dns_ct` remembers which address each query was
  sent to, so that the reply can come from it.

A fixed address that is not a Service has none of these problems.

## 2. Decisions

| Question | Decision |
|---|---|
| Resolver address | `169.254.169.253`, and `fd43:5a50:4c4e::53` for IPv6, the same in every VPC |
| VPC ranges | A VPC cannot overlap a short list of reserved ranges (§3) |
| How pods learn it | A `MutatingAdmissionPolicy` sets it on new pods. It is a default: an explicit `dnsPolicy` wins |
| Cluster DNS interception | Legacy: on by default at first, then off, then deleted (§7) |
| Names outside the cluster domain | Upstreams set by the operator; if none are set, the node's DNS servers |
| DNS servers chosen per VPC | No. A tenant that wants its own server sets `dnsPolicy: None` |
| Node search domains | Not inherited by a VPC pod |
| VPC pod with `hostNetwork` | Rejected |
| Where the resolver runs | Its own DaemonSet |

## 3. Address and datapath

`169.254.169.253` is one of the addresses at which AWS serves its VPC resolver;
the other IPv4 one is the VPC's base address plus two. A link-local address is
the same in every VPC and takes nothing from the tenant's range. It does not
collide with `169.254.20.10`, the usual node-local-dns address.

The IPv6 address comes from `fd43:5a50:4c4e::/48`: `fd`, then ASCII `CZPLN` as
the 40-bit global ID, like the gateway MAC `02:43:5a:50:4c:4e`. RFC 4193 asks for
a random global ID, so that networks which later merge do not collide. This
prefix is the same in every cluster by design and is never routed between them,
so a random one would gain nothing. A link-local address (`fe80::/10`) would be
the closer counterpart, but a pod cannot use one as its DNS server:

- a link-local address needs a zone (`fe80::53%eth0`), and Kubernetes rejects a
  zone in `dnsConfig.nameservers`;
- without the zone Linux refuses to `connect()` to it (`EINVAL`), and that is how
  glibc and Go resolvers open their socket.

**Reserved ranges.** VPC validation refuses a CIDR that overlaps any of these:

| Range | Why |
|---|---|
| `169.254.0.0/16`, `fe80::/10` | Link-local. Also holds the IPv4 resolver, the pod gateways (`169.254.1.1`, `fe80::1`) and the hairpin loopbacks (`169.254.42.1`, `fe80::2a01`) |
| `fd43:5a50:4c4e::/48` | cozyplane's platform addresses: the resolver, `::53`, and instance metadata, `::254` ([vm-provisioning.md](vm-provisioning.md)) |
| `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `ff00::/8` | "This network", loopback and multicast: not usable as pod addresses |
| `::/8` | Reserved by the IETF. Holds the unspecified and loopback addresses, IPv4-mapped addresses, and `64:ff9b::/96`, the form in which the datapath stores IPv4 addresses, so a VPC there would collide with IPv4 ones |

AWS refuses the same four IPv4 ranges. The check also refuses a CIDR that
contains a reserved range, such as `0.0.0.0/0`. A VPC already stored with such a
CIDR can still be edited as long as its CIDRs do not change, as with the existing
checks.

**Forward, in `from_pod`.** After the source check and before the destination's
VPC is looked up:

- TCP or UDP to the resolver address on port 53 is rewritten as today, with the
  pod's **fabric IP** as source and the node address as destination. The port is
  a second reserved one, 15354.
- Anything else to the resolver address is dropped. Otherwise a VPC with a
  default route would send it out through its NAT gateway. This includes a query
  from a secondary interface, which has no fabric address.

Matching before the lookup means that no VPC range can shadow the resolver.

**Return, in `to_pod`.** A packet from the node address and port 15354 gets the
resolver address and port 53 as its source and the pod's VPC IP as its
destination. The original address is a constant, so there is no `dns_ct` lookup.
The separate port keeps the two paths apart while both exist, and lets the
resolver count legacy queries per VPC (§7) without a new map.

The rewrite to the fabric IP remains necessary. VPC addresses overlap between
tenants, so the node could not route a reply to one, and the fabric IP is how
the resolver knows which VPC is asking. For the same reason the resolver cannot
simply bind the address on a dummy interface, as node-local-dns does.

SecurityGroups and routes do not apply to the resolver address, as they do not
apply to intercepted DNS today.

## 4. Telling the pod: admission policies

Both policies ship in the `cozyplane` chart.

### Default resolver

For a new pod that has the `sdn.cozystack.io/vpc` annotation and
`dnsPolicy: ClusterFirst`:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicy
metadata:
  name: cozyplane-vpc-dns
spec:
  failurePolicy: Fail
  reinvocationPolicy: IfNeeded
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  matchConditions:
    - name: joins-a-vpc
      expression: >-
        has(object.metadata.annotations) &&
        object.metadata.annotations[?'sdn.cozystack.io/vpc'].orValue('') != ''
    - name: asks-for-cluster-dns
      expression: object.spec.?dnsPolicy.orValue('ClusterFirst') == 'ClusterFirst'
  variables:
    - name: resolvers
      expression: "['169.254.169.253']"   # from chart values
    - name: domain
      expression: "'cluster.local'"       # from chart values
    - name: servers
      expression: >-
        variables.resolvers +
        object.spec.?dnsConfig.?nameservers.orValue([])
          .filter(s, !(s in variables.resolvers))
    - name: clusterSearches
      expression: >-
        [request.namespace + '.svc.' + variables.domain,
         'svc.' + variables.domain, variables.domain]
    - name: options
      expression: object.spec.?dnsConfig.?options.orValue([])
  mutations:
    - patchType: JSONPatch
      jsonPatch:
        expression: >-
          [
            JSONPatch{op: "add", path: "/spec/dnsPolicy", value: "None"},
            JSONPatch{op: "add", path: "/spec/dnsConfig", value: Object.spec.dnsConfig{
              nameservers: variables.servers.size() > 3
                ? [variables.servers[0], variables.servers[1], variables.servers[2]]
                : variables.servers,
              searches: variables.clusterSearches +
                object.spec.?dnsConfig.?searches.orValue([])
                  .filter(s, !(s in variables.clusterSearches)),
              options:
                (variables.options.exists(o, o.name == 'ndots') ? [] :
                  [Object.spec.dnsConfig.options{name: "ndots", value: "5"}]) +
                variables.options.map(o, has(o.value)
                  ? Object.spec.dnsConfig.options{name: o.name, value: o.value}
                  : Object.spec.dnsConfig.options{name: o.name})
            }}
          ]
```

- **`dnsPolicy` has to become `None`.** With `ClusterFirst`, kubelet puts the
  cluster DNS address first and only appends `dnsConfig`.
- **The pod's own `dnsConfig` is kept** and merged as kubelet would. A pod may
  have at most three servers, so with one resolver address it keeps two of its
  own, and with both only one.
- **`None` and `Default` are left alone.** They are explicit choices, and a
  tenant may run its own DNS server in the VPC. The policy is a convenience, not
  a security boundary: a guest can edit its `resolv.conf` anyway.
- **Node search domains are gone.** With `ClusterFirst`, kubelet adds any that
  the node has to every pod. They show the operator's naming to tenants and may
  differ between nodes. The three cluster domains stay, so short Service names
  work.
- **The cluster domain must be set.** The resolver can detect it, a policy
  cannot. The chart renders the policy only when `clusterDomain` is set.

Why a policy and not a webhook: a webhook is one more service that pod creation
depends on, with certificates to manage. The policy runs in the apiserver.

`MutatingAdmissionPolicy` is on by default from Kubernetes 1.36. The charts
support 1.30 and later, so on an older cluster the chart leaves the policy out
and pods depend on the interception.

**What the policy does not reach:**

- *A pod that names its VPC only through `sdn.cozystack.io/port-claim`.* The
  claim may be for a VPC or for the default network, and a policy cannot look it
  up. Such a pod should carry the `vpc` annotation too. The CNI already refuses
  a pod whose annotation and claim disagree.
- *A pod whose VPC interfaces are all secondary.* This is intended: its primary
  network is the default one, where the cluster DNS works.
- *Existing pods.* DNS settings of a pod are immutable, so it has to be
  recreated.

**Virtual machines** need nothing KubeVirt-specific. KubeVirt's DHCP server
offers the guest the servers in the launcher pod's `resolv.conf`, and the policy
applies to that pod like any other. KubeVirt's lease lasts 999 days, so expect a
running guest to keep its old server until it restarts or renews by hand, even
after a live migration to a launcher with the new setting.

**IPv6.** The policy sets the IPv4 address by default; a chart value adds
`fd43:5a50:4c4e::53` on clusters whose nodes have IPv6 addresses. From step 2 of
the rollout (§7), the agent's Router Advertisements and DHCPv6 replies announce
it in place of the cluster DNS address. A v6-only VPC on a v4-only cluster still
has no DNS, because its pods have no IPv6 fabric address
([cross-family.md](cross-family.md)).

### No VPC on the host network

The CNI is never called for a `hostNetwork` pod, so such a pod with a VPC
annotation runs on the host network and nothing reports it. A
`ValidatingAdmissionPolicy` refuses it:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: cozyplane-vpc-hostnetwork
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  matchConditions:
    - name: host-network
      expression: has(object.spec.hostNetwork) && object.spec.hostNetwork
  validations:
    - expression: >-
        !has(object.metadata.annotations) ||
        !['sdn.cozystack.io/vpc', 'sdn.cozystack.io/port-claim',
          'sdn.cozystack.io/port-claims', 'k8s.v1.cni.cncf.io/networks']
          .exists(k, object.metadata.annotations[?k].orValue('') != '')
      message: a hostNetwork pod gets no pod networking, so it cannot join a VPC or bind a PortClaim
```

### What was tested

Both policies, with a binding each and the IPv4 resolver address, were run against
a local kube-apiserver 1.37.0 with 13 pod shapes: with and without the
annotation, own `dnsConfig`, `None`, `Default`, claim-only, secondary-only and
`hostNetwork`. The results are the ones described above. The `hostNetwork` policy
was also run on 1.35.0.
Neither was tested on 1.36 or 1.30, or with kubelet or KubeVirt. The rejection
of an IPv6 zone (§3) was checked on 1.37.0 too.

## 5. The resolver

It stays the current program, moved and hardened.

**Its own DaemonSet**, `cozyplane-dns`. Today it is a container in the agent
pod, so replacing the agent stops DNS on that node, and a VPC pod has no other
resolver to fall back to.

- It rolls with `maxSurge: 1, maxUnavailable: 0`. Old and new listen together,
  which `SO_REUSEPORT` allows between processes of the same user. On SIGTERM a pod stops accepting,
  finishes the queries it has and exits.
- It declares no container ports. For a `hostNetwork` pod these become host
  ports, and the scheduler would never place the second pod. Readiness is an
  exec probe, since a probe over the shared port could reach the other pod.
- It stays unprivileged, and runs at `system-node-critical` priority.
- It remains the process that will serve instance metadata
  ([vm-provisioning.md](vm-provisioning.md)).

**Upstreams.** A chart value lists the servers for names outside the cluster
domain. Empty, the default, means the node's DNS servers, as today. If those
serve private zones, tenants can resolve the names in them, including from a VPC
with no way out. An operator who does not want that sets the value.

**Hardening**, needed wherever the resolver runs:

- *Cache* for forwarded names, keyed by VPC. With a shared cache a tenant could
  tell from timing and TTLs what others on the node had looked up. Cluster names
  come from informers and need no cache.
- *Limit* of 256 forwarded queries in flight per VPC per node; above it the
  answer is SERVFAIL. Otherwise one VPC can exhaust the resolver for the node.
- *UDP replies* of at most 1232 bytes, even if the client advertises a larger
  buffer. A longer answer is truncated and the client retries over TCP.

## 6. Alternatives rejected

- **DNS servers per VPC** (`VPC.spec.dnsServers`,
  [#125](https://github.com/lllamnyp/cozyplane/pull/125), closed by its author).
  The node would send a tenant's queries with its own identity, past the VPC's
  routes and gateways, and SecurityGroups would act differently depending on
  where the client runs.
- **Keeping the cluster DNS address and matching it before the VPC lookup.** It
  fixes the overlap, but takes an address in the tenant's range away from the
  tenant and keeps the guess and the state of §1.
- **Refusing VPC ranges that overlap cluster ranges.** Tenants would have to
  know the cluster's addressing, and overlap is a feature (tenet 3).
- **Setting DNS in each Cozystack chart.** Every chart has to remember it, and
  pods created by operators or by hand are missed.

## 7. Rollout and the end of interception

The address must work on every node before pods are pointed at it: a pod with the
new setting on a node with an old agent has no DNS.

1. **Serve.** Resolver address, reserved ranges, the `cozyplane-dns` DaemonSet,
   the hardening, and the `hostNetwork` policy. That policy can stop an existing
   workload with the combination from being recreated. The DNS policy is in the chart
   but off; an operator can turn it on once every agent is updated.
   `cozyplane-dns` and the container in the agent pod may listen side by side,
   so the container goes away only after the DaemonSet is ready everywhere.
2. **Default.** The DNS policy is on by default. This is a later release than
   step 1, and an upgrade must not skip step 1.
3. **Legacy off by default.** A chart value turns the interception back on.
4. **Delete** the interception: the cluster DNS match in `dns_steer`, `dns_ct`,
   `dns_ips` and port 15353. The DNS door of the legacy gateway pod
   ([north-south.md](north-south.md) §7) should be decided at the same time.

To roll back past step 1, turn the policy off first and recreate the pods it
changed.

**Seeing who still depends on it.** The resolver counts queries per VPC on the
legacy port. Where the DNS policy is installed, the CNI also records a warning
event on a pod that joins a VPC with `ClusterFirst`. It resolves the PortClaim,
so it catches the pods the policy cannot. It needs RBAC to create events.

**What blocks step 4:**

- supported Kubernetes versions older than 1.36;
- pods that name only a PortClaim;
- guests that have the cluster DNS address configured by hand, or have not
  restarted since step 2.

After step 4 a query to the cluster DNS address is dropped like any other packet
to a cluster address, unless the VPC still has a legacy gateway pod and its DNS
door was kept.

## 8. To verify while building

- `from_pod` is close to the 512-byte stack limit. If the new match does not
  fit, it becomes a tail call.
- Guests that treat `169.254.0.0/16` as on-link send ARP for the resolver
  address instead of using their gateway. The host side of the veth must answer.
- The reserved-range check must not mistake `::ffff:0:0/96` for IPv4, as Go's
  `net.IPNet` does.
- End to end on kind: a VPC whose range covers the cluster DNS address, two VPCs
  with the same range, TCP and UDP, both families, and queries sent continuously
  while `cozyplane-dns` rolls.
- On a real cluster: a KubeVirt guest gets the address by DHCP and keeps DNS
  through a live migration, with a socket load balancer in place.
