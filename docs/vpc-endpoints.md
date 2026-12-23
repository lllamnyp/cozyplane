# VPC endpoints: a platform Service inside a VPC

A VPC pod cannot reach anything on the default network: not the Kubernetes API,
not a platform object store, not another tenant ([design.md](design.md) §1). Some
workloads need exactly one such service. The operators behind Cozystack's managed
PostgreSQL and Kafka, for example, run code inside the database pods that reads
Secrets and holds Leases through the Kubernetes API.

A **VPC endpoint** gives one default-network Service an address inside one VPC.
Pods of that VPC reach the Service at that address and resolve the Service's own
DNS name to it. Nothing else on the default network becomes reachable.

## 1. Model

Two kinds, one per party.

**`EndpointService`** (cluster-scoped, operator-only) offers a Service:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: EndpointService
metadata:
  name: kube-apiserver
spec:
  serviceRef: {namespace: default, name: kubernetes}
```

**`VPCEndpoint`** (namespaced, in the VPC's namespace) places an offer in a VPC:

```yaml
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCEndpoint
metadata:
  name: kube-api
  namespace: tenant-a
spec:
  vpcRef: {name: main}
  endpointServiceName: kube-apiserver
status:
  ip: 10.0.0.254
  conditions:
    - type: Ready
      status: "True"
```

Both references are immutable. `status.ip` is an address from the VPC's first
CIDR, allocated like a ServiceVIP ([services-in-vpc.md](services-in-vpc.md)).
`Ready` is `False` with a reason when the VPC, the offer or the Service is
missing, when the Service is headless, or when it has no ready endpoint of the
address family of `status.ip`.

### Authorization

Creating a `VPCEndpoint` requires the virtual verb **`connect`** on the named
`EndpointService`, **checked in the endpoint's namespace**. The aggregated
apiserver enforces it in the create strategy, like `export` and `peer`
([control-plane.md](control-plane.md) §6). The operator grants an offer to one
tenant namespace with an ordinary Role:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: connect-kube-apiserver, namespace: tenant-a}
rules:
  - apiGroups: ["sdn.cozystack.io"]
    resources: ["endpointservices"]
    resourceNames: ["kube-apiserver"]
    verbs: ["connect"]
```

A ClusterRoleBinding grants it in every namespace. The aggregated tenant roles
do not carry the verb, and a namespace admin cannot grant itself a verb it does
not hold, so an offer reaches a tenant only when the operator says so. A tenant
cannot list `EndpointService` objects ([multitenancy.md](multitenancy.md) R2);
the operator tells tenants which offers exist.

`vpcendpoints` is a quotable resource (`count/vpcendpoints.sdn.cozystack.io`):
each one holds a VPC address.

## 2. What a pod sees

- **An address in its own VPC.** The endpoint is one more address of the VPC's
  CIDR. No route, no reserved range and no address outside the VPC is involved,
  so a tenant's choice of CIDR cannot collide with it.
- **The Service's own name.** The split-horizon resolver answers
  `<service>.<namespace>.svc.<cluster-domain>` with the endpoint address for
  pods of a VPC that has an endpoint to that Service, and NXDOMAIN for every
  other VPC, as before. A SRV query for a named port answers with the Service's
  port.
- **The Service's ports.** The endpoint serves the ports the Service declares
  and forwards each to the endpoint's target port.

An endpoint serves its own VPC only. A peered VPC neither resolves nor reaches
it; it needs an endpoint of its own.

### The Kubernetes API

Kubernetes clients find the API through the environment variables
`KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, which kubelet sets to
the Service's cluster IP. That address does not exist inside a VPC. A workload
that should use an endpoint to the API sets

```yaml
env:
  - name: KUBERNETES_SERVICE_HOST
    value: kubernetes.default.svc
```

in its pod spec. An explicitly declared variable takes precedence over the one
kubelet injects, client libraries accept a host name there, and the API
server's certificate carries `kubernetes.default.svc`. Setting the variable is
the platform's job (a chart value or a mutating webhook); cozyplane does not
modify pods.

## 3. Datapath

The controller materializes each endpoint as a `ServiceVIP` whose
`spec.endpointRef` names it and whose backends are the Service's ready endpoint
addresses as the EndpointSlices publish them (pod or node addresses on the
default network). The agent programs it into `svc_vips` with the flag
`SVC_F_ENDPOINT`.

**Forward**, on the client's node:

1. `from_pod` authenticates the source address, finds the destination in
   `svc_vips` and, seeing the flag, tail-calls `cozyplane_endpoint`
   (`lb_prog` slot 7).
2. `cozyplane_endpoint` looks the address up under the pod's own VPC, picks a
   backend by flow hash and pins it in `svc_fwd`, as for a ServiceVIP.
3. It rewrites the destination to the backend and its target port, and the
   **source to the pod's fabric IP** (`fabric_of`). The fabric IP is the pod's
   unique identity on the default network, so the packet is now an ordinary
   default-network packet whatever the VPC's CIDR is.
4. It records the reverse mapping in `svc_rev` and delivers the packet on the
   default network: to a local pod, over the overlay to a remote pod or node,
   or to the host stack, where the host firewall applies.

**Return.** The reply is addressed to the fabric IP and arrives at the client's
`to_pod`, as all traffic to a fabric IP does. Before the north-south bridge
would masquerade it, `to_pod` looks the flow up in `svc_rev`, restores the
source to the endpoint address and port and the destination to the pod's VPC
IP, and delivers it.

Both directions cross the client's node, so placement decides only the
transport (tenet 6). The backend sees the client's fabric IP as the source;
NetworkPolicy and the HostFirewall on the default network apply to it as to
any pod.

`svc_rev` entries of endpoint flows carry a marker in the key, so they cannot
collide with a ServiceVIP flow of a VPC whose CIDR overlaps the fabric range.

### Policy and metering

- **Security groups.** An endpoint is a way out of the VPC. A pod in a
  SecurityGroup needs an egress rule `to: {cidr}` that covers the endpoint
  address, like any other off-VPC egress
  ([security-groups.md](security-groups.md)); an ungrouped pod needs nothing.
  Replies are not gated.
- **Metering.** Endpoint traffic is the fourth north-south door
  ([north-south.md](north-south.md)): `cozyplane_vpc_ns_{bytes,packets}_total`
  with `door="endpoint"`, and refusals in the denied counter of the same door.

## 4. Limits

- **A pod needs a fabric IP of the endpoint's address family.** A v6 VPC on a
  v4-only fabric has none, and its packets to the endpoint are dropped and
  counted as denied. The datapath does not translate between families.
- **The name needs DNS in the VPC.** A v6-only VPC pod on a cluster whose DNS
  address is IPv4 has no resolver at all; there the endpoint works by address
  only.
- **TCP and UDP only.**
- **At most 16 backends** per port, the ServiceVIP limit.
- **Headless Services cannot be offered.** An endpoint is one address standing
  for the Service.
- **One address per endpoint**, from the VPC's first CIDR.
- Withdrawing an `EndpointService` or deleting a `VPCEndpoint` releases the
  address and cuts its flows: the forward path needs the `svc_vips` entry. A
  change of the backend set does not move an established flow.
