# VPC DNS: a resolver address of its own

**Status: the address is served (§3) by `cozyplane-dns` (§5); the rest is not
built.** Pods are not pointed at the address yet. What they use today is described in [services-in-vpc.md](services-in-vpc.md) ("DNS — split-horizon
resolver") and [internals.md](internals.md) ("VPC DNS steering").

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
| How pods learn it | A `MutatingAdmissionPolicy` sets it on new pods, soon followed by a webhook that covers the rest (§4). It is a default: an explicit `dnsPolicy` wins |
| Cluster DNS interception | Legacy: on by default at first, then off, then deleted (§7) |
| Names outside the cluster domain | Upstreams set by the operator; if none are set, the node's DNS servers |
| DNS servers chosen per VPC | No. A tenant that wants its own server sets `dnsPolicy: None` |
| Node search domains | Not inherited by a VPC pod |
| VPC pod with `hostNetwork` | Rejected |
| The resolver | CoreDNS with a plugin of our own, in its own DaemonSet |

## 3. Address and datapath

The resolver answers on port 53 at the same two addresses in every VPC:

- `169.254.169.253`, a link-local address. The `253` is a reminder of port 53.[^1]
- `fd43:5a50:4c4e::53`, from the prefix set aside for cozyplane's own services.

Neither can be inside a VPC's range ([design.md](design.md) §3, "VPC address
ranges"), so no pod can hold them.

[^1]: AWS's VPC resolver answers at the same address. node-local-dns usually takes
    `169.254.20.10`, so the two do not collide.

**Forward, in `from_pod`.** After the source check and before the destination's
VPC is looked up:

- TCP or UDP to the resolver address on port 53 is rewritten as today, with the
  pod's **fabric IP** as source and the node address as destination. The port is
  a second reserved one, 15354.
- Anything else to the resolver address is dropped. Otherwise a VPC with a
  default route would send it out through its NAT gateway. This includes a query
  from a secondary interface, which has no fabric address.

Matching before the lookup means that not even a VPC created before the ranges
were reserved can shadow the resolver.

**Return, in `to_pod`.** A packet from the node address and port 15354 gets the
resolver address and port 53 as its source and the pod's VPC IP as its
destination. The original address is a constant, so there is no `dns_ct` lookup.
The separate port keeps the two paths apart while both exist, and will let the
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

The policy comes first because it runs in the apiserver and needs nothing
deployed. `MutatingAdmissionPolicy` is on by default from Kubernetes 1.36. The
charts support 1.30 and later, so on an older cluster the chart leaves the policy
out and pods depend on the interception until the webhook below exists.

**What the policy does not reach:**

- *A pod that names its VPC only through `sdn.cozystack.io/port-claim`.* The
  claim may be for a VPC or for the default network, and a policy cannot look it
  up. The webhook can. Until then such a pod can carry the `vpc` annotation too;
  the CNI already refuses a pod whose annotation and claim disagree.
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

### Next: a webhook

A mutating webhook follows soon after the policy. It applies the same rules, and
covers the two cases the policy cannot:

- it reads the PortClaim, so it knows whether a pod that names only a claim joins
  a VPC;
- it works on every Kubernetes version the charts support.

It costs a service that pod creation depends on, with a certificate. It should
therefore be called only for pods that carry one of cozyplane's annotations, so
that an outage cannot stop any other pod. Its own design has to settle where it
runs, whether those pods are refused or admitted unchanged while it is down, and
whether the policy stays once it exists.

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

Both policies, with a binding each and the IPv4 resolver address, were run
against a local kube-apiserver 1.37.0 with 13 pod shapes: with and without the
annotation, own `dnsConfig`, `None`, `Default`, claim-only, secondary-only and
`hostNetwork`. The results are the ones described above. The `hostNetwork`
policy was also run on 1.35.0. Neither was tested on 1.36 or 1.30, or with
kubelet or KubeVirt.

## 5. The resolver

`cozyplane-dns` is CoreDNS with a plugin of our own, `cozyplane`, in a Go module
of its own (`dns/`) so that CoreDNS's dependencies stay out of the main one. For
each query the plugin:

1. finds the pod, and so the VPC, by the fabric IP in the query's source, and
   refuses a query from any other address;
2. answers a name in the cluster domain itself;
3. passes any other name through that VPC's cache to CoreDNS's `forward` plugin.

**One cache per VPC.** CoreDNS's `cache` plugin keys an answer by the question
alone, so one shared instance would give a VPC the answers of another. The
plugin keeps an unmodified instance for each VPC instead.

- It holds 1024 positive and 1024 negative answers of at most 4096 bytes each,
  measured in memory: a crafted answer can take 16 times as much there as on the
  wire. A larger answer is passed on but not kept. A full cache takes about 1 MB
  with ordinary answers and 10 MB at worst.
- A node keeps the caches of the 32 VPCs that queried last, so at most 320 MB. A
  VPC without a cache loses nothing but speed: its lookups go upstream.
- It is dropped when the VPC has not queried for an hour.
- Cluster names are not cached; they come from informers.
- The node's DNS server may have a cache of its own, as Talos's does, which all
  VPCs on the node share. A tenant can still tell from timing that some client of
  the node looked up a public name.

**Limits.** At most 256 queries of one VPC wait for an upstream on a node; the
next gets SERVFAIL. A UDP reply is at most 1232 bytes, even if the client
advertises a larger buffer; a longer one is truncated and the client retries over
TCP.

The garbage collector works harder from 90% of the container's memory limit.

**Known limitation.** Answers on their way from an upstream to a pod are limited
in number, not in bytes. An answer can be 64 kB on the wire and, if crafted, 1 MB
in memory, so a tenant that fetches enough of those at once can exhaust the
memory of a node's resolver. It then restarts, and VPC DNS on the node stops
meanwhile.

**Upstreams.** The chart value `dns.upstreams` lists the servers for names
outside the cluster domain, tried in order. Empty, the default, means the node's
DNS servers. If those serve private zones, tenants can resolve the names in them,
including from a VPC with no way out. An operator who does not want that sets the
value.

**Addresses.** It listens only on the node's first InternalIP of each family, the
addresses the agent programs into the datapath.

**Its own DaemonSet.** A VPC pod has no other resolver to fall back to, so
replacing the agent must not stop DNS.

- It rolls with `maxSurge: 1, maxUnavailable: 0`. Old and new listen together,
  which `SO_REUSEPORT` allows between processes of the same user. On SIGTERM a
  pod finishes the queries it has and exits.
- It declares no container ports. For a `hostNetwork` pod these become host
  ports, and the scheduler would never place the second pod.
- Readiness is an exec probe over a unix socket, since a probe over a port could
  reach the other pod. The pod is ready once it knows the cluster's state, or
  while the cluster has no `sdn.cozystack.io` API: that API is installed after
  this chart is ready, so waiting for it would block the installation.
- It runs with no capabilities, may only read the objects it answers from, and
  has `system-node-critical` priority.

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

- **A resolver of our own.** The first one was about 400 lines around a DNS
  library. The cache, limits and forwarding it lacked are what CoreDNS provides.
- **CoreDNS's `view` plugin** picks a configuration by an expression over the
  client's address. A VPC's pods have unrelated fabric IPs, so none describes a
  VPC.

## 7. Rollout and the end of interception

The address must work on every node before pods are pointed at it: a pod with the
new setting on a node with an old agent has no DNS.

1. **Serve.** Resolver address, the `cozyplane-dns` DaemonSet, the hardening,
   and the `hostNetwork` policy. That policy can stop an existing workload with
   the combination from being recreated. The DNS policy is in the chart but off;
   an operator can turn it on once every agent is updated.
   `cozyplane-dns` replaces the resolver container of the agent pod in one
   upgrade, so on a node whose agent is replaced first, DNS in VPCs stops until
   `cozyplane-dns` has started there. Until this change, every replacement of an
   agent stopped it.
2. **Default.** The DNS policy is on by default. This is a later release than
   step 1, and an upgrade must not skip step 1.
3. **Webhook.** It closes the policy's gaps (§4).
4. **Legacy off by default.** A chart value turns the interception back on.
5. **Delete** the interception: the cluster DNS match in `dns_steer`, `dns_ct`,
   `dns_ips` and port 15353. The DNS door of the legacy gateway pod
   ([north-south.md](north-south.md) §7) should be decided at the same time.

To roll back past step 1, turn the policy off first and recreate the pods it
changed.

**Seeing who still depends on it** (not built). The resolver will count queries
per VPC on the legacy port. Where the DNS policy is installed, the CNI will also
record a warning event on a pod that joins a VPC with `ClusterFirst`. It resolves the PortClaim,
so it catches the pods the policy cannot. It needs RBAC to create events.

**What still blocks step 5 once the webhook exists:** pods
that have not been recreated, and guests that have not restarted, since they were
covered; and guests that have the cluster DNS address configured by hand.

After step 5 a query to the cluster DNS address is dropped like any other packet
to a cluster address, unless the VPC still has a legacy gateway pod and its DNS
door was kept.

## 8. To verify while building

- Guests that treat `169.254.0.0/16` as on-link send ARP for the resolver
  address instead of using their gateway. The host side of the veth must answer.
- End to end on kind: a VPC whose range covers the cluster DNS address, two VPCs
  with the same range, TCP and UDP, both families, and queries sent continuously
  while `cozyplane-dns` rolls.
- On a real cluster: a KubeVirt guest gets the address by DHCP and keeps DNS
  through a live migration, with a socket load balancer in place.
