# Bring-up field notes: cozyplane as a cluster's sole CNI

Running cozyplane as the **only** CNI — no Cilium, no kube-ovn, no kube-proxy —
surfaces a class of problems that the e2e harness and the "coexist with Cilium"
mode never hit. This is the log of what broke bringing the
[cozyplane networking variant of Cozystack](deploy-on-cozystack.md) up on a fresh
three-node Talos cluster, the root cause of each, and the fix (or, for the last
one, the open gap). Cozystack is the worked example, but every item here is about
*cozyplane as a primary CNI*, not about Cozystack specifically — expect the same
knots on any kube-proxy-less, single-CNI cluster.

## 1. cert-manager ordering — the CNI installs before cert-manager (solved)

**Symptom.** The whole cozyplane Helm release failed with `no matches for kind
"Certificate" in version "cert-manager.io/v1"`, and the CNI never came up.

**Root cause.** cozyplane is the CNI, so it must install *first* — before almost
everything, including cert-manager. But the aggregated apiserver and its etcd
want cert-manager `Certificate`/`Issuer` objects. Bundling the apiserver into the
first (CNI) Helm release makes the release depend on a CRD that does not exist
yet.

**Fix (interim).** Split the concern at deploy time: the CNI slot installed
**cert-manager-free** (`apiserver.enabled: false` in the Talos values), tenancy
served as CRDs.

**Fix (superseded — see below).** The chart was split, with `chart/cozyplane` (the
CNI) serving the group as **CRDs from the moment it lands** and
`chart/cozyplane-apiserver` (apiserver + etcd + certs) a separate component that
`dependsOn` cert-manager, whose APIService then *atomically took the group over*
from the CRDs.

**Fix (proper, done 2026-07-12) — the takeover was a dead end.** It could not work:
**a CRD keeps publishing its OpenAPI paths after an APIService takes the group
over**, the two specs collide on duplicated paths, the group's schema never serves,
and `kubectl apply` of every cozyplane object fails client-side with "failed to
download openapi" while core types keep working. So there is no takeover and no
shadowing — the groups are made **disjoint** instead: `local.sdn.cozystack.io`
(CRDs, ships with the CNI chart, holds only `FabricIP`) bootstraps before
cert-manager, and `sdn.cozystack.io` (VPC, Port, VPCGateway, …) is served
**exclusively** by the aggregated apiserver. Disjoint kinds ⇒ disjoint paths ⇒ the
collision cannot occur. See [api-groups.md](api-groups.md) and
[control-plane.md](control-plane.md) §0.

## 2. The agent can't reach the apiserver with no kube-proxy (solved)

**Symptom.** The hostNetwork agent crashlooped: `get self node "nodeN": dial tcp
10.96.0.1:443: i/o timeout`.

**Root cause.** A bootstrap cycle. The agent needs the kube-apiserver. With no
kube-proxy, the `kubernetes.default` ClusterIP (10.96.0.1) is unserved until
cozyplane-kpr programs it — and cozyplane-kpr needs the agent up first. So at
agent start there is *no* service proxy for 10.96.0.1.

**Fix.** Point the agent at a *real* apiserver endpoint instead of the ClusterIP.
On Talos that is **KubePrism**, a node-local apiserver load balancer at
`localhost:7445`; the chart gained a `kubeApiServer.{host,port}` value wired into
the agent and `cozyplane-dns` as `KUBERNETES_SERVICE_HOST/PORT` (empty default =
ClusterIP, unchanged for proxied clusters). Note this is *not* the same problem as
#5: the apiserver's own ClusterIP resolves to **node** IPs (the apiservers are
hostNetwork), so once kpr is up it rides the underlay fine — it was purely the
pre-kpr window that needed KubePrism.

## 3. Orphaned Cilium/kube-ovn packages (solved)

**Symptom.** `multus` and `securitygroup-controller` in `CrashLoopBackOff`;
`kubeovn-webhook`/`kubeovn-plunger` stuck.

**Root cause.** The Cozystack platform bundle swapped the networking *variant*
(Cilium+kube-ovn → cozyplane) but a *shared* `common-packages` helper still
instantiated four data-plane packages that assume Cilium/kube-ovn:

- **multus** delegates to the Cilium primary conflist `05-cilium.conflist`, which
  cozyplane never writes (it writes `00-cozyplane.conflist`).
- **securitygroup-controller** projects `sdn.cozystack.io` SecurityGroups onto
  `CiliumNetworkPolicy` (no `cilium.io/v2` CRD present) — and see #4.
- **kubeovn-webhook/-plunger** are the kube-ovn control plane; the webhook would
  fail *closed* once cert-manager landed and block resource creation cluster-wide.

**Fix.** Gate those four in `common-packages` on `networkingVariant != cozyplane`.
The `kubeovn-cilium` variant is unchanged.

## 4. `sdn.cozystack.io` is a two-owner collision (solved, with a caveat)

**Symptom.** Latent, not yet firing on the cluster — found by inspection.

**Root cause.** Stock Cozystack has had its **own** `sdn.cozystack.io` API group
since `feat(sdn): add SecurityGroup API types`: a single `SecurityGroup` kind,
served by the **cozystack-api** aggregated apiserver as a projection over a
`CiliumNetworkPolicy`, reconciled by securitygroup-controller. cozyplane
*independently* uses `sdn.cozystack.io` for its whole object model (`vpcs, ports,
securitygroups, floatingips, servicevips, vpcbindings, vpcpeerings, vpcgateways,
externalpools`) — served, **since 2026-07-12, only by its own aggregated
apiserver**; at the time of this note it was CRDs. Both define `securitygroups.sdn.cozystack.io`
with incompatible schemas, and the `v1alpha1.sdn.cozystack.io` APIService is a
name-singleton: the moment cozystack-api deploys, its explicit APIService
*hijacks* the group from cozyplane's CRDs and every non-SecurityGroup kind (VPC,
Port, …) starts 404ing.

**Fix (this fork).** cozyplane owns the group in the cozyplane variant:
`cozystack-api` gained a `serveSDN` value (default `true`) that the platform
bundle sets to `false` on the cozyplane path, so cozystack-api does not aggregate
`sdn.cozystack.io`; securitygroup-controller is disabled (#3).

**Caveat.** This makes cozyplane *squat* Cozystack's group name — the two SDN
features can never coexist, and upstreaming is blocked. The clean long-term fix is
to move cozyplane to its own API group (e.g. `sdn.cozyplane.io`). Deferred by
choice for now.

## 5. Admission webhooks fail cross-node — pod→node reply un-encapsulated (FIXED)

**This was the real blocker, and it was a cozyplane datapath bug, not a packaging
one.** It was why the platform stopped converging above the CNI+kpr layer:
`cert-manager-issuers` failed its Helm upgrade on `failed calling webhook
"webhook.cert-manager.io": ... context deadline exceeded`, and ~60 downstream
HelmReleases (kubevirt, cluster-api, kamaji, linstor, every operator with a
webhook) cascaded to `False` behind it.

**Root cause, isolated on the cluster.** The kube-apiserver is hostNetwork; the
cert-manager webhook is an ordinary **pod**, one replica, on one node. A webhook
call is therefore *node-originated* (host netns) traffic to a **remote pod**.
Measured from a hostNetwork probe pod vs. a pod-network probe pod, both dialing
the webhook (pod IP `…2.8` / ClusterIP `…1.180`) on the node that hosts it:

| source (on a node *without* the webhook pod) | pod IP | ClusterIP |
|---|---|---|
| **hostNetwork** (as the apiserver is) | timeout | **timeout (~5 s)** |
| pod-network (control) | 404 in 6 ms | 404 in 6 ms |
| hostNetwork on the webhook's *own* node | 404 | 404 |

**The first diagnosis was wrong, and the capture proved it.** It looked like the
forward (node→pod) wasn't encapsulated. In fact a capture on the *webhook's* node
showed the forward SYN arriving decapsulated, the pod **SYN-ACKing**, and the
reply leaving `eth0` as `pod-IP → node-IP` — **un-encapsulated, with a pod source
on the bare underlay.** The dev cluster is OCI, whose fabric drops any frame whose source is
not its VNIC's assigned address (anti-spoofing). So node→pod worked (encapsulated,
node-source outer); **pod→node — the reply — did not** (`from_pod` fell to
`TC_ACT_OK`, the kernel routed it out `eth0` pod-sourced, OCI dropped it). Result:
retransmitting SYNs, no connection, on ~2/3 of webhook calls. pod→pod works because
*both* directions are encapsulated (`remote_of` resolves for pod CIDRs).

**The fix (`node_remotes`, committed).** Encapsulate pod→node traffic over the
overlay too, so the underlay only ever carries node source IPs. A `node_remotes`
map (node address → that node's Geneve endpoint); `from_pod` encapsulates a
default-network pod's traffic to a node — but **only on the pod-veth path**, since
at the uplink egress the same hook sees the Geneve *outer* frames and encapsulating
those would loop. The agent learns node addresses from Node InternalIPs plus a
`cozyplane.io/node-addresses` annotation each agent publishes (its default-route
source), which is what covers the **multi-NIC** case: on the dev cluster the host sources
from `eth0` (10.4.0.x), *not* the InternalIP (10.4.100.x / the Geneve+floating-IP
NIC), so the reply is addressed to `eth0` and cozyplane must know that address
belongs to a node. On a single-NIC node the two coincide and it is a no-op.

### 5a. Bridged replies to a remote node — the third instance (FIXED, same root)

Found by the dev-cluster VPC smoke test after 5 and 5b were fixed: a hostNetwork client
on another node couldn't reach a **VPC pod's fabric IP** (the kubelet-probe /
north-south bridge path) — forward fine, reply dropped. `deliver_net0`, which all
six bridge/DNS reverse paths use to send the un-NAT'd reply back to the client,
handled local pods and remote *pod-CIDR* clients but let a remote *node* client
fall to the kernel — pod-sourced frame on the wire again. Fix: the same
`node_remotes` leg in `deliver_net0`. Same-node clients (kubelet itself) are
unaffected — a node's own addresses are never in the map.

### 5b. Pod internet egress — masquerade from the wrong NIC (FIXED, same root)

Same OCI anti-spoofing, exposed once webhooks worked: the node reached the internet
but **pods could not** (ACME ClusterIssuers `i/o timeout` to Let's Encrypt). The
cluster-egress masquerade SNAT'd pod→internet to the **InternalIP** (`eth1`), but
the packet egresses the **default-route link** (`eth0`) — so the source was invalid
for the egress VNIC and OCI dropped it. Fix: a separate `CFG_MASQ_IP` = the
default-route source address, distinct from `CFG_NODE_IP` (still the InternalIP,
which the Geneve endpoint and DNS-steer handle need). Single-NIC: the two coincide.

## 6. `virtctl ssh` / `port-forward` to a VPC VM (KNOWN GAP, by design)

`virtctl ssh` fails with `dialing VM: dial tcp <vpc-ip>:22: ... timed out` for a
VM inside a VPC. Mechanics (kubevirt `pkg/virt-api/rest/`): `virtctl ssh` wraps
the local `ssh` with `ProxyCommand=virtctl port-forward --stdio`, which opens a
websocket to the apiserver's `.../virtualmachineinstances/<vm>/portforward/22`
subresource; the aggregated **virt-api** pod terminates it and does a plain
`net.Dial("tcp", vmi.Status.Interfaces[0].IP + ":22")` (`dialers.go` `netDial`)
**from its own pod netns** — an ordinary default-network pod on an arbitrary
node. That target is the guest IP = the **VPC IP**, which from the default
network doesn't exist at all: VPC CIDRs live at their VNI's scope (they may
overlap between tenants), so the packet matches nothing and falls to the default
route — hang, then timeout. Security groups are unrelated (intra-VPC only). The
K8s-contract door is the **fabric IP** (`status.podIP` — the bridge DNATs any
port, `:22` included), but the portforward dialer doesn't know to use it.
(`virtctl console`/VNC use the *other* dialer — virt-api → virt-handler →
virt-launcher unix socket, no IP networking — and work fine for VPC VMs.)

Operator conveniences, all verified: `virtctl console`; ssh via an in-VPC jump pod
(`ssh -o ProxyCommand="kubectl -n <ns> exec -i <jump> -- nc %h %p" user@<vpc-ip>`);
ssh to the **fabric IP** from any default-network pod or node.

**Decision: not pursued as a cozyplane concern.** A KubeVirt fix is not small:
the VMI API surfaces no launcher-pod IP (`VirtualMachineInstanceStatus` has no
`podIP` field), so the dialer change is gated on first adding one and having
virt-controller populate it — an upstream API change (being explored separately).
More to the point, `virtctl ssh` reachability is a platform internal, not a
tenant contract: the supported way for a user to SSH into a VPC VM is the same as
any cloud — **expose it (floating/public IP) or be inside the network (VPN /
in-VPC client)** and SSH directly. The jump-pod/fabric paths above are operator
tooling, not the product surface.

## What works today

**Everything, end to end.** With the two datapath fixes above the full Cozystack
platform converges on cozyplane — all HelmReleases Ready, cross-node admission
webhooks (cert-manager, kubevirt, cluster-api, kamaji, …), pod internet egress, in
addition to the CNI, cozyplane-kpr socket-LB (ClusterIP + DNS from pods), the
east-west overlay, and same-node host→pod. (Stock components that embed
`CiliumNetworkPolicy`/`CiliumClusterwideNetworkPolicy` also need those CRDs present
— shipped inert in the variant, since cozyplane enforces no NetworkPolicy yet.)

## 7. Floating IPs on a multi-NIC node — the uplink follows the FIB (FIXED)

*(The ARP/NDP responder and the GARP emitter named below were **deleted** on
2026-07-14 — cozyplane attracts nothing now, it only delivers. The **link-selection
bug and its fix are unchanged and still live**: `from_uplink`'s attach and the egress
redirect must still follow the FIB, not the default route. Read the announcement
parts as history.)*

Two more instances of "the wrong link", found wiring a FloatingIP to the smoke
VM: **(a)** all floating machinery — the `from_uplink` attach, the ARP/NDP
responder MAC, the GARP announcement, the egress redirect — bound to the
*default-route* link, while the floating range lives on the eth1 VLAN, exactly
as the FIB says (`10.4.100.0/24 dev eth1`). `EnsureFloatingUplink` now derives
the owning link from a route lookup per floating address and programs
`CFG_FLOAT_IFINDEX` / `float_uplink_mac` / `CFG_FLOAT_NH` (the fabric's virtual
router = first host of the covering subnet) / `float_net` (the subnet). Egress
picks the neighbour by subnet: ON-subnet destinations resolve directly — OCI's
virtual router answers ARP but will NOT hairpin intra-subnet traffic — while
off-subnet ones go via the router (the FIB would offer the *default* gateway,
wrong for this link). Single-NIC: the lookup lands on the default uplink, no-op.
**(b)** `SetInternal` never pruned the pinned `internal` LPM map, so a CIDR
removed from `--internal-cidrs` kept classifying destinations as
cluster-internal and dropped floating replies into the closed-island path
(diagnosed via `kfree_skb` reason `TC_INGRESS` + `bpftool map dump`). Now
diff-synced like the masquerade sources.

Exposure recipe (OCI): a reserved public IP cannot attach to a VLAN address —
use a **public Network Load Balancer** (free) in the VCN subnet with the
floating IP as an IP backend (`is-preserve-source=false` for symmetric return).
The VLAN NSG must admit the traffic; the NLB needs an NSG allowing its listener
from outside and egress to the VLAN. **Attraction is entirely the NLB's job** —
cozyplane no longer answers ARP or emits a GARP on migration, and it does not need
to: any node that receives the packet delivers it, and a node move makes no L2 claim
at all.

## 8. The agent is OOM-killed while its RSS reads 10% of the limit (FIXED)

The nastiest one to date, because **every tool you would reach for says the process
is fine.**

**Symptom.** All three agents `OOMKilled`, repeatedly, on a cluster that had been
stable. `dmesg` on the node:

```
Memory cgroup out of memory: Killed process 4012 (cozyplane-agent)
total-vm:1311840kB, anon-rss:28032kB, ...
```

28 MB of anonymous RSS, against a 256 Mi limit. `container_memory_rss` agreed:
roughly a tenth of the limit, flat. Nothing was leaking.

**Root cause.** Since Linux 5.11, **the kernel memory backing an eBPF map is charged
to the memory cgroup of the process that created the map.** The agent's real
footprint is not its heap — it is its maps, and they lived in the cgroup while being
invisible to every heap-shaped metric. They totalled **~223 MiB**, against a 256 Mi
limit: the agent was one map away from death at all times, and any growth (or a
PERCPU map on a bigger machine) pushed it over.

Two multipliers make this bite harder than it looks:

- **`BPF_F_NO_PREALLOC` is not the default.** A hash map sized for the worst case
  allocates *all of it* at load, whether or not a single key is ever written.
- **A PERCPU map's value is multiplied by the core count.** The same map is cheap on
  a 4-core dev box and enormous on a 64-core node — so this scales with the hardware,
  not with the workload.

**Fix.** Shrink what was oversized and stop preallocating what is sparse (the
announcement map — since deleted entirely — was sized 65536 and preallocated; the
per-VPC counters are `NO_PREALLOC` now), and raise the limits to match reality
(256Mi → 512Mi, request 64Mi → 192Mi).

**The lasting fix is the metric**, because the next person will not guess this
either: the agent now exports `cozyplane_bpf_map_memlock_bytes` **per map** (read
from `/proc/self/fdinfo/<fd>`), so the thing that actually consumes the cgroup is
visible from Prometheus instead of being inferred from a coroner's report.

**If you take one thing from this note:** when a Go process is OOM-killed with a
small RSS, do not look for a leak. `container_memory_rss` **cannot** see BPF maps;
`container_memory_working_set_bytes` **can**. Compare the two — a large gap *is* the
diagnosis. See [internals.md](internals.md) §6a.

## 9. An agent rollout splits the datapath in two (FIXED)

**2026-08-25, dev4 (Talos, kernel 6.18.38).** The platform install stalled:
`failed calling webhook "webhook.cert-manager.io" … context deadline exceeded`,
and the webhook pod was pingable from its own node but not from any other.

**Not** the aggregated-API gap, and not a missing map entry — `remotes`,
`node_remotes` and `locals` were complete and correct on all three nodes. The
fault was that **two complete generations of the eBPF programs were attached at
every hook**:

```
eth0(8)        tcx/ingress cozyplane_from_uplink  prog_id 73  link_id 3    <- loaded 12:40
eth0(8)        tcx/ingress cozyplane_from_uplink  prog_id 168 link_id 19   <- loaded 13:52
cozyplane0(10) tcx/ingress cozyplane_from_overlay prog_id 71  link_id 1
cozyplane0(10) tcx/ingress cozyplane_from_overlay prog_id 166 link_id 17
```

Same program `tag` (identical bytecode — not a code change), but **disjoint
`map_ids`**. The agent only ever writes the new map set; the old programs only
read the old one, frozen at the moment the previous agent started. tcx runs
links in attach order, so the *stale* program ran first and its terminal
verdicts won.

**Root cause.** `attachTCX` did remove-pin → attach → pin, on the assumption that
"losing its pin drops the old link's last reference and detaches it". On 6.8
that holds. On 6.18 it does not: the old link stayed attached with no pin and no
open fd. `reattachTCX` (rebuild) and `DetachVeth` (CNI DEL) rested on the same
assumption.

**The symptom is an inversion, and it is diagnostic.** The old generation knew
only the pods that existed when it loaded:

| target | from a host netns | from a remote pod |
|---|---|---|
| pod that predates the rollout (coredns) | works | **fails** |
| pod created after the rollout (webhook, and any new pod) | **fails** | works |

Same-node stayed fine throughout, because default-network same-node delivery is
deliberately left to the kernel — it touches neither generation's maps. That is
why the pod looked healthy from its own node. The apiserver is hostNetwork, so
calling a webhook is exactly the broken leg.

**Fix.** One link per hook, enforced rather than assumed: `ensureTCX` adopts the
cozyplane link already at a hook and swaps its program in place (`Link.Update`),
detaches any extras, and attaches fresh only where none of ours exists.
`DetachVeth` asks the kernel to detach. See [internals.md](internals.md) §6a.
The fix also *heals* an already-split node on rollout — no reboot needed.

**Two smaller bugs fell out of the same incident.**

- The rollout's re-pin gap failed ~250 sandbox creations with
  `open pinned from_pod program: no such file or directory`. Program pins are now
  swapped pin-aside-then-rename, so the path is never absent.
- Every one of those failed ADDs **leaked its fabric address**. `releaseFabricIPs`
  used `DeleteCollection`, but `deletecollection` is a distinct RBAC verb from
  `delete` and the plugin's SA held only the latter — so the release was 403'd
  and the error discarded. One cert-manager pod burned 100 addresses across
  kubelet's retries. A claim leaked while its pod still *lives* is invisible to
  the controller's GC forever, which is why this could accumulate silently.

  Two things were wrong and only one of them was the verb. The **silence** was
  the bug that let it reach 100: a failed release is now folded into the ADD
  error, so it surfaces in the `FailedCreatePodSandBox` event. The verb was
  handled in the heat of the incident by rewriting the call as list-then-delete,
  using verbs the SA already had — which works, but buys nothing and costs two
  extra round trips on the one path that runs *while the API server is
  unhealthy*, under the shortest budget in the plugin. The SA is now simply
  granted `deletecollection` and the call is one round trip again. The grant
  widens nothing: `list` + `delete` on the same cluster-scoped resource were
  already held, so anything `DeleteCollection` reaches was reachable in N+1
  requests regardless. **The lesson is about which half to fix** — reach for the
  RBAC when the code is already right, and treat a swallowed error as the
  defect rather than the operation it hid.

**If you take one thing from this note:** kind cannot see this class of bug.
Its nodes share the laptop's kernel (6.8), where pin removal *does* detach. Any
assumption about BPF object lifetime needs checking on the target kernel — and
"one link per hook" is now asserted by construction rather than inferred from
refcount behaviour.

## 10. kpr's init container stacks an empty bpffs on Talos (FIXED)

Switching an existing Cozystack cluster to the cozyplane networking variant
installed `cozyplane-kpr`, and every pod sandbox on every node immediately began
failing — 739 `FailedCreatePodSandBox` across 3 Talos nodes in minutes:

```
plugin type="cozyplane" failed (add): open pinned from_pod program:
no such file or directory
```

Nothing was wrong with the agent or its pins. kpr's init container guarded its
bpffs mount by grepping busybox `mount` output for the mount's **source** name:

```sh
mount | grep -q 'bpf on /sys/fs/bpf ' || mount -t bpf bpf /sys/fs/bpf
```

A mount's source name is arbitrary, and Talos names its host bpffs `none`. The
guard therefore read a node that *had* a bpffs as having none and mounted a
second, empty one on top. The volume is `mountPropagation: Bidirectional`, so
that empty mount propagated to the host and shadowed everything the agent had
pinned under `/sys/fs/bpf/cozyplane` — programs, maps, tcx links. The CNI plugin
opens those pins on every ADD (`datapath/attach.go`, `OpenPinnedProgram`), so
every ADD failed, cluster-wide, and the aggregated apiserver never started
because its pods could not get a sandbox. Each kpr restart stacked another layer.

The comment above the init container claimed Cilium's DaemonSet did the
equivalent. It does not, and the difference is exactly the bug: Cilium matches
the **target and filesystem type** (`mount | grep "/sys/fs/bpf type bpf"`), which
no source name can fool.

The fix drops the init container from both the chart and `deploy/`, and kpr now
ensures bpffs in-process at startup (`kpr/bpffs.go`) the way the agent already
does (`datapath.EnsureBPFFS`): `statfs` the mount point and mount only if its
type is not `BPF_FS_MAGIC`. `statfs` cannot observe a source name at all, so the
check is immune by construction rather than by matching a better string. The
helper is duplicated rather than imported because `kpr/` is a separate module
pinning Cilium's dependency tree; requiring the main module there would pull its
`cilium/ebpf` version in through MVS.

**If you take one thing from this note:** never identify a mount by its source
name. Ask the kernel what is mounted at the target. kind cannot see this class of
bug either — its nodes' bpffs is conventionally named — so anything that decides
whether to mount needs checking on Talos.

## 11. The chart never gave kpr its node name, so no external address was served (FIXED)

For two weeks on the integrations stand every public hostname answered nothing
on 443 while the same nodes served 6443 fine, and cozyplane looked healthy
throughout. Two fixes were aimed at it — `spec.externalIPs` support in kpr
(#44), then the node-owned address resolver (#47) — and neither changed the
symptom, because neither was the cause.

`chart/cozyplane-kpr/templates/daemonset.yaml` set `KPR_CGROUP_ROOT` and
`KPR_BPFFS_ROOT` and nothing else. `deploy/kpr-daemonset.yaml` — the kind
manifest the e2e uses — also set `NODE_NAME` and `CLUSTER_DSR`. So every
chart-based deployment ran kpr with no node name, no endpoint matched
`e.NodeName == nodeName`, the node-local backend set was always empty, and every
external frontend — LoadBalancer ingress, NodePort and `spec.externalIPs` alike
— got no `svc_vips` row. Confirmed on the stand: 117 rows in `svc_vips`, not one
for any of the three published externalIPs, nor for the MetalLB VIP.

**What made it invisible for so long** is an asymmetry: ClusterIP rows are built
from the *cluster-wide* backend set, so they were written normally. In-cluster
service traffic worked, socket-LB worked (it reads Cilium's own maps, which do
carry externalIPs), and a cross-node `connect()` to the externalIP succeeded —
which reads as "kpr's rows are there". Only traffic arriving from *outside*, on
the wire, had nothing to match. kpr did log `NODE_NAME unset: LoadBalancer-ingress
rows disabled` at startup, which undersold it: NodePort and externalIP rows were
disabled too, and the line was one WARN among a healthy boot.

The fix is the two env entries. kpr now says the whole consequence, at ERROR.

**If you take one thing from this note:** the e2e exercises `deploy/`, so it
cannot see a divergence in `chart/` — and the chart is what ships. A frontend
that silently writes no rows while the process looks healthy is the shape to
watch for; the diagnostic that would have found it in minutes is dumping
`svc_vips` and noticing the external frontends are absent from it.

**The second half of the same outage.** With the rows finally written, replies
still did not reach the client — and this is why the symptom read as "not
intercepted" for so long. `lb_return` chose its egress link from
`CFG_FLOAT_IFINDEX`, one value for the whole node. node0 carried the published
addresses on eth0 (`CFG_UPLINK_IFINDEX=8`) but the slot held eth1
(`CFG_FLOAT_IFINDEX=9`, the MetalLB VLAN, bound because its VIPs are on-link on a
non-default NIC). So an eth0 request was DNAT'd correctly and its reply left eth1
sourced `10.20.0.16` — a segment that cannot source it, dropped by the cloud's
anti-spoof. The client hung; the probe script reported `000`, which it also
reports for a refusal, and the two were never distinguished. The arrival link is
now per-flow (`svc_rev_val.ifindex`).

**Second thing to take from this note:** `curl -o /dev/null -w '%{http_code}'`
returns `000` for a refusal and for a timeout alike. Those point at opposite ends
of the datapath — no interception versus a misrouted reply — so a probe that
cannot tell them apart will send you to the wrong half. Record the failure mode,
not just the code.

## 12. The agent's datapath stopped loading on a 6.18 kernel (FIXED)

A stand that had been idle for a month was woken and its `cozyplane`
GitRepository moved to `main`. kpr and the controller rolled cleanly; the agent
then crash-looped on all three Talos nodes (`6.18.38-talos`):

```
load datapath: load bpf objects: load program: argument list too long
```

`E2BIG` reads like a malformed syscall, and the program name in the trace
(`cozyplane_from_pod`) invites a hunt for a bad map or a stale pin. It is
neither. The verifier's own stats line, at the end of a log that opens with
17k instructions of register state, says what it is:

```
BPF program is too large. Processed 1000001 insn
processed 1000001 insns (limit 1000000) max_states_per_insn 19 total_states 30014
```

That is the **complexity** ceiling — states explored, not instructions emitted.
`from_pod` is 18k instructions; the verifier walked a million.

**The bump looked guilty and was not.** Measured on the host's 6.8 kernel,
`from_pod` cost 484,222 states at the commit the stand had been running and
485,077 at `main` — the two merged features added **+855 states, 0.18%**. Nothing
in that range could double a budget. The program had been sitting at
approximately 100% of the 6.18 ceiling for two months, and a rounding error
tipped it over. Rolling back restored the stand (the old build demonstrably
re-pinned and wired pods on the same kernel), which is a mitigation, not a fix:
the next commit of any size would have done the same thing.

**Root cause — a byte loop behind an early return.** `addr128_eq` and
`addr128_zero` compared 16-byte addresses with `#pragma unroll` and a
`return 0` per byte. That is sixteen conditional branches, so up to sixteen
distinct "not equal" fall-through states, and **each one re-explores everything
the caller does after the call**. Two of those comparisons sit near the top of
`from_pod` (the `fe80::1` bridge reply and the ServiceVIP hairpin loopback), so
the entire rest of the hook was verified over and over. Comparing the address as
two `__u64`s with a single branch:

| | before | after |
|---|---|---|
| `from_pod` states (6.8) | 485,077 | **33,926** |
| `from_pod` instructions | 18,052 | 17,805 |

A 14x cut from ten lines of C, and the object shrank 20 KB. Ablation was what
found it: the function the guard called was innocent (stopping it at its first
statement still cost 483,212), while deleting the three-line guard cost 451,037.

**Why kind cannot catch this.** The same object costs ~485k states on 6.8 and
over 1M on 6.18 — `max_states_per_insn` 5 versus 19, `total_states` 18,314
versus 30,014. Newer verifiers explore more, so a program can pass every local
check and fail on the cluster; `count_dir` hit this same wall on 6.12 (see
[internals.md](internals.md)). kind runs the host kernel, so the single-node
load check is silent on complexity by construction.

**What to take from this.** Measure the budget instead of inferring it. Loading
each program on its own with `LogLevelStats` and reading `processed N insns`
back off a successful load turns "it loads" into a number, which is the only
form in which headroom exists:

```go
coll, _ := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
        Maps:     ebpf.MapOptions{PinPath: pinRoot},
        Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats},
})
// coll.Programs[name].VerifierLog: "processed 33926 insns (limit 1000000) ..."
```

Two traps worth naming, both of which cost time here. Truncating a function to
bisect its cost only works at statement boundaries — an inserted
`return` lands inside the preceding `if` body and silently makes the next call
unconditional, which defeats the constant-folding that kept it cheap and
produces a hotspot that does not exist. And `llvm-objdump` prints BPF jump
offsets in decimal, so a `readelf` symbol size (hex, for a large program) and a
disassembly offset are not the same units.

## 13. kpr's Service reconciler dialed a VIP it is itself responsible for (FIXED)

A stand was parked and woken by the TTL automation. Every `cozyplane-kpr` pod
came up, attached its socket-LB programs, and ~30 s later logged:

```
svc_vips reconciler exited err="get own node node0: Get \"https://10.96.0.1:443/api/v1/nodes/node0\":
  dial tcp 10.96.0.1:443: i/o timeout"
```

The pod then stayed **Running and Ready for 25 hours with nothing reconciling**.
No Service change reached the datapath in that window: the root ingress Service's
node-owned externalIPs were refused on every node, including the two with a Ready
ingress pod, and pods created after the wake were never added as backends. A
`rollout restart` fixed it instantly, which is the signature of a dead worker
rather than a bad input.

Two defects, one symptom.

**The address.** `10.96.0.1` is `kubernetes.default`'s ClusterIP — a VIP that,
with kube-proxy gone, *kpr itself programs*. The reconciler called
`rest.InClusterConfig()` unconditionally, so it dialed the one address it is
responsible for serving, during the seconds before it had served it. The chart
already has `apiServerURL` for exactly this, and `values-talos.yaml` already
points it at KubePrism (`https://localhost:7445`) — but that value reached only
Cilium's hive, via `--k8s-api-server-urls`. cozyplane's own net-0 reconciler never
read the flag. It does now, parsed the way Cilium parses it (a bare `host:port`
means https), keeping the in-cluster CA and token.

**The exit.** The reconciler ran as `go func() { if err := run(); err != nil
{ log } }()`. One transient error ended it for the lifetime of the process, and
nothing downgraded the pod: no probe, no restart, no non-zero exit. It now runs
under `runWithRestart` — capped exponential backoff, reset once a run has been up
a while, stopping only when the context is done. Every stage it owns was already
idempotent (the pin waits retry in a loop; `seed()` is a full pass that sweeps
leftovers), so re-running it *is* the recovery path.

**What to take from this.** A goroutine whose death is invisible is worse than a
crash. A crash gets a restart and a `RESTARTS` column; this got a single ERROR
line in a log nobody reads while the pod advertised itself as healthy. Either
supervise a long-runner or let its failure reach the kubelet — logging it and
returning is the one option that cannot recover. Same class as the apiserver
registration that ran only at startup (§ "the APIService was registered once").
## 14. Eight pods lost their FabricIP and went unreachable from other nodes (FIXED)

Reported from the integration stand. After a build roll, eight long-lived pods —
seven of them on one node, all started right after a node reboot two weeks
earlier — had **no `FabricIP` object**, while 196 of the other 199 pod-network
pods did.

`remotes` is keyed per address and fed from those objects, so those eight were
reachable **only from their own node**. From anywhere else their pod IPs and the
ClusterIPs in front of them timed out, while pods created later on the same node
were reachable from everywhere. The visible failure was two layers up: the
admission webhooks behind them (`vcoreprovider.kb.io`,
`vmpodscrapes.operator.victoriametrics.com`) timed out, and the Helm upgrades of
capi-providers, linstor and everything downstream failed. Deleting the eight pods
fixed it, because a new sandbox means a new ADD and a new claim.

Note the shape of this: **no symptom on the affected node.** The pod is Running
and Ready, its probes pass (kubelet is node-local), its own node's traffic works.
Nothing in cozyplane reported it, and nothing re-created the claim, because CNI
ADD is the only thing that ever wrote one and ADD had finished weeks before.

**The fix is to stop treating the claim as a side effect of ADD.** The agent now
runs a heal pass on startup and every minute: list this node's pods (one
field-selected List, no second informer — see §8 on the agent's memory), and for
every address a pod already holds with no claim object, re-create the claim CNI
ADD would have written. It cannot race the allocator, because a pod has no
`status.podIP` until the claim that chose that address succeeded; and a claim held
by a *different* pod's UID is reported, never overwritten, since the agent cannot
tell which of the two is the honest holder and deleting either would strand a
running pod. `cozyplane_fabric_ips_missing` is the gauge to alert on — non-zero
means exactly this outage, minutes in rather than via webhook timeouts.

**How they went missing is still unknown, and one tempting answer is wrong.** The
controller's GC reclaims a claim when the claiming pod reads back `NotFound`, and
it reads through `mgr.GetClient()` — the manager's *cached* client. So "a stale
cache reported `NotFound` for a running pod" looks like the answer. It is not,
and the reasoning is worth keeping so nobody spends the afternoon on it again:

- An unstarted cache returns `ErrCacheNotStarted`, not `NotFound`, so the GC
  returns an error and requeues rather than deleting.
- An informer created lazily by the read **blocks until it has synced**, and
  returns a `TimeoutError` if that fails — again not `NotFound`
  (`controller-runtime/pkg/cache/internal/informers.go`, whose comment says
  exactly why: "so that folks don't read from a stale cache").
- A synced informer does not transiently lose an object that exists
  continuously: a relist goes through `DeltaFIFO.Replace`, which computes
  deletions, rather than emptying the store first.

And the pods in question had been running — and in that cache — for two weeks.

Reaching for `mgr.GetAPIReader()` to "confirm" the absence was tried and
reverted. It is the pattern the controller-runtime FAQ steers away from: an
uncached read does not close a staleness race, it only narrows the window (the
pod can be deleted the instant after the read returns), while putting a
sequential API-server round trip in front of every reclaim. The FAQ's answer to
"my cache might be stale" is to assume information is eventually correct and to
make each reconcile enforce the whole desired state.

Which is what the heal pass above actually is. With it, a claim deleted by
anything — this GC, an operator, a future bug — is restored within a minute,
without anyone having to know which. That is the level-based repair the FAQ asks
for, and it is a better answer than a confirmation read precisely because it does
not depend on having identified the culprit.

**What to take from this.** Reachability state that is written once, by a
short-lived process, at an event nobody will see again, has no repair path. Either
something owns it as derived state and re-derives it, or its loss is permanent and
silent. Ask of any such record: what re-creates this if it vanishes at 3am?
