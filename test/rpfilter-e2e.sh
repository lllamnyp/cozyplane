#!/usr/bin/env bash
#
# rp_filter-independence e2e (#90): a kind cluster with NO kube-proxy
# (cozyplane-kpr serves Services) where every node holds strict reverse-path
# filtering (rp_filter=1) on all, default and every interface, re-applied after
# the pods exist the way systemd-sysctl does. Default-network, node<->pod,
# ClusterIP and VPC traffic must all still flow, and no node may count a single
# reverse-path drop.
#
# Usage:
#   test/rpfilter-e2e.sh            # build images, create kind, run, tear down
#   IMAGE=... test/rpfilter-e2e.sh  # use a prebuilt cozyplane image
#   KEEP=1 test/rpfilter-e2e.sh     # leave the cluster up on exit
set -uo pipefail

CLUSTER="${CLUSTER:-cozyplane-rpf}"
IMAGE="${IMAGE:-ghcr.io/lllamnyp/cozyplane:e2e}"
K="kubectl --context kind-${CLUSTER}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass=0; fail=0
ok()  { echo "  ok   - $*"; pass=$((pass + 1)); }
bad() { echo "  FAIL - $*"; fail=$((fail + 1)); }
check_ok() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

cleanup() { [ "${KEEP:-0}" = "1" ] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1; }
trap cleanup EXIT

nodes() { kind get nodes --name "$CLUSTER"; }
# strict <node>: rp_filter=1 on all, default and every interface the node has now.
strict() {
  docker exec "$1" sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 1 > "$f"; done'
}
rpf_drops() { docker exec "$1" awk '/^TcpExt:/ { if (!h) { for (i = 1; i <= NF; i++) if ($i == "IPReversePathFilter") c = i; h = 1 } else print $c }' /proc/net/netstat; }

echo "== images =="
if [ "${IMAGE}" = "ghcr.io/lllamnyp/cozyplane:e2e" ]; then
  docker build -q -t "$IMAGE" "$ROOT" >/dev/null || exit 1
fi
docker build -q -t cozyplane-kpr:dev -f "$ROOT/kpr/Dockerfile" "$ROOT/kpr" >/dev/null || exit 1

echo "== kind cluster (kubeProxyMode: none) =="
kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
sed 's/^networking:/networking:\n  kubeProxyMode: none/' "$ROOT/test/kind.yaml" > "${TMPDIR:-/tmp}/$CLUSTER.yaml"
kind create cluster --name "$CLUSTER" --config "${TMPDIR:-/tmp}/$CLUSTER.yaml" >/dev/null || exit 1
for img in "$IMAGE" cozyplane-kpr:dev; do kind load docker-image "$img" --name "$CLUSTER" >/dev/null || exit 1; done
CP="${CLUSTER}-control-plane"; W="${CLUSTER}-worker"; W2="${CLUSTER}-worker2"
CPIP="$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$CP")"

# The nodes start strict, so every device cozyplane creates later starts at 1.
for n in $(nodes); do strict "$n"; done

echo "== install (agent and kpr pointed at the real apiserver) =="
$K apply -f "$ROOT/config/crd/" >/dev/null
for f in agent authz; do sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/$f.yaml" | $K apply -f - >/dev/null; done
$K -n kube-system set env ds/cozyplane-agent -c agent KUBERNETES_SERVICE_HOST="$CPIP" KUBERNETES_SERVICE_PORT=6443 >/dev/null
$K -n kube-system rollout status ds/cozyplane-agent --timeout=240s || exit 1
$K apply -f "$ROOT/deploy/kpr-daemonset.yaml" >/dev/null
$K -n kube-system patch ds cozyplane-kpr --type=json -p \
  "[{\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"--k8s-api-server-urls=https://${CPIP}:6443\"]}]" >/dev/null
$K -n kube-system rollout status ds/cozyplane-kpr --timeout=240s || exit 1
sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/apiserver.yaml" | $K apply -f - >/dev/null
$K -n kube-system rollout status deploy/cozyplane-apiserver --timeout=240s || exit 1
for _ in $(seq 1 30); do $K get vpcs.sdn.cozystack.io >/dev/null 2>&1 && break; sleep 2; done
sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/controller.yaml" | $K apply -f - >/dev/null
$K -n kube-system rollout status deploy/cozyplane-controller --timeout=180s || exit 1

echo "== fixtures =="
SRV='mkdir -p /w && hostname > /w/index.html && httpd -f -p 80 -h /w'
pod() { # pod <ns> <name> <node> [vpc]
  local ann=""; [ -n "${4:-}" ] && ann="annotations: {sdn.cozystack.io/vpc: $4}"
  $K apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1, $ann}
spec:
  nodeName: $3
  containers: [{name: c, image: busybox:1.36, command: ["sh","-c","$SRV"]}]
EOF
}
$K create ns tenant >/dev/null
$K apply -f - >/dev/null <<EOF
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata: {name: v, namespace: tenant}
spec: {cidrs: ["10.0.0.0/24"]}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCBinding
metadata: {name: v, namespace: tenant}
spec: {vpcRef: {namespace: tenant, name: v}}
EOF
pod default d1 "$W"; pod default d2 "$W2"
pod tenant v1 "$W" v; pod tenant v2 "$W2" v
for p in d1 d2; do $K wait --for=condition=Ready pod/$p --timeout=180s >/dev/null || exit 1; done
for p in v1 v2; do $K -n tenant wait --for=condition=Ready pod/$p --timeout=180s >/dev/null || exit 1; done
D1="$($K get pod d1 -o jsonpath='{.status.podIP}')"
D2="$($K get pod d2 -o jsonpath='{.status.podIP}')"

V2="$($K get ports -o jsonpath="{range .items[*]}{.spec.podName}{' '}{.spec.ip}{'\n'}{end}" | awk '$1=="v2"{print $2}')"

# What systemd-sysctl does when it re-runs: every interface, cozyplane's own included, back to 1.
for n in $(nodes); do strict "$n"; done
declare -A before
for n in $(nodes); do before[$n]="$(rpf_drops "$n")"; done

echo "== assertions (rp_filter=1 everywhere) =="
for n in "$W" "$W2"; do
  vals="$(docker exec "$n" sh -c 'cat /proc/sys/net/ipv4/conf/all/rp_filter /proc/sys/net/ipv4/conf/cozyplane0/rp_filter /proc/sys/net/ipv4/conf/cph*/rp_filter' | sort -u | tr -d '\n')"
  [ "$vals" = "1" ] && ok "$n holds rp_filter=1 on all, cozyplane0 and every pod veth" || bad "$n rp_filter values: $vals"
done
check_ok "remote pod -> node (d2 -> apiserver $CPIP:6443)" $K exec d2 -- nc -z -w4 "$CPIP" 6443
check_ok "remote node -> pod ($CP -> d1)" docker exec "$CP" curl -sf -m4 "http://$D1/"
check_ok "pod -> pod cross-node (d2 -> d1)" $K exec d2 -- wget -qO- -T4 "http://$D1/"
check_ok "ClusterIP to a backend on another node (d2 -> kubernetes.default:443)" $K exec d2 -- nc -z -w4 10.96.0.1 443
check_ok "VPC pod resolves its gateway and reaches its peer cross-node (v1 -> $V2)" $K -n tenant exec v1 -- wget -qO- -T4 "http://$V2/"
for n in $(nodes); do
  after="$(rpf_drops "$n")"
  [ "$after" = "${before[$n]}" ] && ok "$n counted no reverse-path drops" || bad "$n reverse-path drops ${before[$n]} -> $after"
done

echo "== assertions (the gateway MAC) =="
# vethof <node> <pod IP>: the host veth the node routes the pod through.
vethof() { docker exec "$1" ip -o route get "$2" | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
VD1="$(vethof "$W" "$D1")"; VD2="$(vethof "$W2" "$D2")"
M1="$(docker exec "$W" cat "/sys/class/net/$VD1/address")"; M2="$(docker exec "$W2" cat "/sys/class/net/$VD2/address")"
[ -n "$M1" ] && [ "$M1" = "$M2" ] && ok "host veths on both nodes hold one gateway MAC ($M1)" || bad "host veth MACs differ: $M1 / $M2"
# 3 is NET_ADDR_SET: udev's MACAddressPolicy=persistent replaces only a random MAC.
[ "$(docker exec "$W" cat "/sys/class/net/$VD1/addr_assign_type")" = "3" ] && ok "the host veth's MAC is set, not random" || bad "the host veth's MAC is not marked as set"
[ "$($K exec d1 -- ip neigh show 169.254.1.1 | awk '{print $5}')" = "$M1" ] && ok "d1 resolves its gateway to that MAC" || bad "d1's gateway neighbour is not $M1"
check_ok "node -> its own pod ($W -> d1)" docker exec "$W" curl -sf -m4 "http://$D1/"
# The pod keeps addressing the gateway MAC; the veth no longer holds it.
docker exec "$W" ip link set dev "$VD1" address 02:00:00:00:00:99
check_ok "node -> its own pod after the host veth's MAC changed" docker exec "$W" curl -sf -m4 "http://$D1/"
check_ok "pod -> node after the host veth's MAC changed (d1 -> apiserver $CPIP:6443)" $K exec d1 -- nc -z -w4 "$CPIP" 6443

echo "== result: $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
