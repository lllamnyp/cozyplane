#!/usr/bin/env bash
#
# VLAN-backed VPCs (docs/vlan-vpc.md §9.1): a VPC whose transport is a tagged
# VLAN on a node link, with an external router and an external host on the
# same VLAN.
#
# test/kind.yaml nodes are docker containers, so the "physical" segment is one
# extra docker network. A Linux bridge without VLAN filtering forwards tagged
# frames unchanged, so the docker network plays the switch and the tag rides
# across it. Two plain containers on that network play the external network:
#
#   router  eth1.139 = 10.139.0.1/24, forwarding to a second docker network
#           where `beyond` (10.140.0.10) lives
#   exthost eth1.139 = 10.139.0.10/24, also eth1.140 for the wrong-VID check
#
# Both workers carry the VLAN; the control-plane node does not (it is not
# selected), which is check 1's negative half.
#
# Checks (numbered as in docs/vlan-vpc.md §9.1): 1 to 11, the scope of
# increments 3 to 5. Check 9 emulates a migration with two pods sharing a
# PortClaim and a GARP; QEMU's RARP and real KubeVirt timing need hardware
# (§9.2).
#
# Usage:
#   test/vlan-e2e.sh            # build image, create cluster, run, tear down
#   IMAGE=... IMAGE_PREBUILT=1 test/vlan-e2e.sh
#   KEEP=1 test/vlan-e2e.sh     # leave the cluster and the containers up
set -uo pipefail

CLUSTER="${CLUSTER:-cozyplane-vlan}"
IMAGE="${IMAGE:-ghcr.io/lllamnyp/cozyplane:vlan-e2e}"
KCTX="kind-${CLUSTER}"
K="kubectl --context ${KCTX}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NS=vlan-e2e
SW="${CLUSTER}-sw"           # the switch: the VLAN's docker network
BEYOND="${CLUSTER}-beyond"   # a network behind the external router
VID=139
FAILED=0
CHECKS=0

pass() { CHECKS=$((CHECKS + 1)); echo "  [${CHECKS}] PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); FAILED=1; echo "  [${CHECKS}] FAIL: $*"; }
check() { # <description> <command...>: passes when the command succeeds
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi
}
refute() { # <description> <command...>: passes when the command fails
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi
}
phase() { echo; echo "== $* =="; }
apply() { $K apply -f - >/dev/null || { echo "  FATAL: apply rejected"; exit 1; }; }
retry() { for _ in $(seq 1 15); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }

cleanup() {
  [ "${KEEP:-0}" = "1" ] && { echo "KEEP=1: ${CLUSTER} left up"; return; }
  docker rm -f "${CLUSTER}-router" "${CLUSTER}-exthost" "${CLUSTER}-beyond-host" >/dev/null 2>&1
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
  docker network rm "$SW" "$BEYOND" >/dev/null 2>&1
}
trap cleanup EXIT

W1="${CLUSTER}-worker"
W2="${CLUSTER}-worker2"
CP="${CLUSTER}-control-plane"

# ---- bring-up -------------------------------------------------------------
phase "cluster, switch, router and external host"
[ -n "${IMAGE_PREBUILT:-}" ] || docker build -q -t "$IMAGE" "$ROOT" >/dev/null || exit 1
kind create cluster --name "$CLUSTER" --config "$ROOT/test/kind.yaml" >/dev/null || exit 1
kind load docker-image "$IMAGE" --name "$CLUSTER" >/dev/null || exit 1
docker network create --subnet 10.250.0.0/24 "$SW" >/dev/null
docker network create --subnet 10.140.0.0/24 "$BEYOND" >/dev/null
# Same order on every node, so the parent is the same name everywhere.
for n in "$CP" "$W1" "$W2"; do docker network connect "$SW" "$n"; done
PARENT=$(docker exec "$W1" sh -c "ip -o -4 addr show | awk '\$4 ~ /^10\\.250\\./ {print \$2}'" | head -1)
[ -n "$PARENT" ] || { echo "  the switch did not attach"; exit 1; }
echo "  parent link on the workers: $PARENT"

netshoot() { docker run -d --name "$1" --cap-add NET_ADMIN --cap-add NET_RAW --network "$2" nicolaka/netshoot sleep infinity >/dev/null; }
netshoot "${CLUSTER}-router" "$SW"
docker network connect "$BEYOND" "${CLUSTER}-router"
netshoot "${CLUSTER}-exthost" "$SW"
netshoot "${CLUSTER}-beyond-host" "$BEYOND"
R="docker exec ${CLUSTER}-router"
X="docker exec ${CLUSTER}-exthost"
B="docker exec ${CLUSTER}-beyond-host"
$R sh -c "ip link add link eth0 name eth0.$VID type vlan id $VID && ip addr add 10.139.0.1/24 dev eth0.$VID && ip link set eth0.$VID up && sysctl -qw net.ipv4.ip_forward=1"
$X sh -c "ip link add link eth0 name eth0.$VID type vlan id $VID && ip addr add 10.139.0.10/24 dev eth0.$VID && ip link set eth0.$VID up && ip route add 10.140.0.0/24 via 10.139.0.1"
ROUTER_BEYOND=$($R sh -c "ip -o -4 addr show | awk '\$4 ~ /^10\\.140\\./ {print \$4}'" | cut -d/ -f1)
$B ip route add 10.139.0.0/24 via "$ROUTER_BEYOND"

sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/apiserver.yaml" | $K apply -f - >/dev/null
$K apply -f "$ROOT/config/crd/" >/dev/null
$K -n kube-system rollout status deploy/cozyplane-apiserver --timeout=180s >/dev/null || exit 1
for _ in $(seq 1 30); do $K get providernetworks.sdn.cozystack.io >/dev/null 2>&1 && break; sleep 2; done
for f in agent controller authz; do sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/$f.yaml" | $K apply -f - >/dev/null; done
$K -n kube-system rollout status ds/cozyplane-agent --timeout=180s >/dev/null || exit 1
$K -n kube-system rollout status deploy/cozyplane-controller --timeout=120s >/dev/null || exit 1
$K label node "$W1" "$W2" vlan-e2e/rack=r1 --overwrite >/dev/null

$K create ns "$NS" >/dev/null 2>&1
apply <<EOF
apiVersion: sdn.cozystack.io/v1alpha1
kind: ProviderNetwork
metadata: {name: vlan$VID}
spec:
  link: {interface: $PARENT, vlanID: $VID, nodeSelector: {matchLabels: {vlan-e2e/rack: r1}}}
  mtu: 1500
  subnet:
    cidrs: ["10.139.0.0/24"]
    gateway: 10.139.0.1
    allocationRanges: [{start: 10.139.0.200, end: 10.139.0.239}]
    excludeIPs: [10.139.0.2]
  vpcRef: {namespace: $NS, name: legacy}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata: {name: legacy, namespace: $NS}
spec: {providerNetworkRef: {name: vlan$VID}, cidrs: ["10.139.0.0/24"], mtu: 1500}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCBinding
metadata: {name: legacy, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: legacy}}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: vm42, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: legacy}, ip: 10.139.0.42, mac: "00:50:56:00:00:42"}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: vm43, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: legacy}, ip: 10.139.0.43, mac: "00:50:56:00:00:43"}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata: {name: app, namespace: $NS}
spec: {cidrs: ["10.139.0.0/24"]}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCBinding
metadata: {name: app, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: app}}
EOF

pod() { # <name> <node> <vpc> [portclaim]
  local anno="sdn.cozystack.io/vpc: $3"
  [ -n "${4:-}" ] && anno="$anno, sdn.cozystack.io/port-claim: $4"
  apply <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS, annotations: {$anno}}
spec:
  nodeName: $2
  containers:
    - name: s
      image: nicolaka/netshoot
      command: [sh, -c, "cd /tmp && hostname > id && python3 -m http.server 8080"]
      securityContext: {capabilities: {add: [NET_ADMIN, NET_RAW]}}
      readinessProbe: {httpGet: {port: 8080}, periodSeconds: 2}
EOF
}
pod p1 "$W1" legacy           # automatic: the first address of the range
pod p2 "$W1" legacy vm42      # requested, same node as p1
pod p3 "$W2" legacy vm43      # requested, the other node
pod o1 "$W1" app              # an overlay VPC with the same CIDR
for p in p1 p2 p3 o1; do $K -n "$NS" wait --for=condition=Ready "pod/$p" --timeout=180s >/dev/null || echo "  $p not Ready"; done
E() { $K -n "$NS" exec "$1" -- "${@:2}"; }

# ---------------------------------------------------------------------------
phase "1. the link: selected nodes only, no addresses, the node stays silent"
for n in "$W1" "$W2"; do
  check "$n carries $PARENT.$VID" docker exec "$n" ip link show "$PARENT.$VID"
  refute "$n has no IPv4 address on $PARENT.$VID" sh -c "docker exec $n ip -4 -o addr show dev $PARENT.$VID | grep -q inet"
  check "$n disabled IPv6 on the link" sh -c "[ \$(docker exec $n cat /proc/sys/net/ipv6/conf/$PARENT.$VID/disable_ipv6) = 1 ]"
  check "$n answers no ARP on the link" sh -c "[ \$(docker exec $n cat /proc/sys/net/ipv4/conf/$PARENT.$VID/arp_ignore) = 8 ]"
  check "$n is labelled" sh -c "$K get node $n -o jsonpath='{.metadata.labels}' | grep -q providernetwork.sdn.cozystack.io/vlan$VID"
done
refute "$CP (not selected) has no subinterface" docker exec "$CP" ip link show "$PARENT.$VID"
check "the network reports Bound and Realized" sh -c \
  "$K get providernetwork vlan$VID -o jsonpath='{.status.conditions[?(@.status==\"True\")].type}' | grep -q Bound.*Realized"
NODEMACS=$(for n in "$W1" "$W2"; do docker exec "$n" cat "/sys/class/net/$PARENT/address"; done | paste -sd'|')
$X timeout 8 tcpdump -nei eth0.$VID -c 50 2>/dev/null > /tmp/vlan-e2e-quiet.txt &
sleep 1; $X ping -c2 -W1 10.139.0.200 >/dev/null 2>&1; wait
refute "nothing on the VLAN comes from a node's own MAC" grep -Eiq "$NODEMACS" /tmp/vlan-e2e-quiet.txt

# ---------------------------------------------------------------------------
phase "10. IPAM"
check "automatic allocation took the first address of the range" sh -c "$K -n $NS get pod p1 -o jsonpath='{.metadata.annotations}' | grep -q 10.139.0.200"
for bad in 10.139.0.1 10.139.0.2; do
  apply <<EOF
apiVersion: sdn.cozystack.io/v1alpha1
kind: PortClaim
metadata: {name: bad-${bad##*.}, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: legacy}, ip: $bad}
EOF
  pod "bad-${bad##*.}" "$W1" legacy "bad-${bad##*.}"
done
sleep 10
for bad in 1 2; do
  check "a request for 10.139.0.$bad fails ADD" sh -c \
    "$K -n $NS get events --field-selector involvedObject.name=bad-$bad -o jsonpath='{.items[*].message}' | grep -q reserved"
done
apply <<EOF
apiVersion: sdn.cozystack.io/v1alpha1
kind: ProviderNetwork
metadata: {name: vlan141}
spec:
  link: {interface: $PARENT, vlanID: 141, nodeSelector: {matchLabels: {vlan-e2e/rack: r1}}}
  subnet: {cidrs: ["10.141.0.0/24"], gateway: 10.141.0.1}
  vpcRef: {namespace: $NS, name: noranges}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata: {name: noranges, namespace: $NS}
spec: {providerNetworkRef: {name: vlan141}, cidrs: ["10.141.0.0/24"]}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCBinding
metadata: {name: noranges, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: noranges}}
EOF
sleep 5
pod nr1 "$W1" noranges
sleep 10
check "no ranges and no requested address fails ADD" sh -c \
  "$K -n $NS get events --field-selector involvedObject.name=nr1 -o jsonpath='{.items[*].message}' | grep -q allocationRanges"

# ---------------------------------------------------------------------------
phase "2-3. the external network sees the Port as itself"
$X timeout 6 tcpdump -nei eth0.$VID -c 4 icmp 2>/dev/null > /tmp/vlan-e2e-ext.txt &
sleep 1
check "p2 reaches the external host" retry E p2 ping -c1 -W1 10.139.0.10
wait
check "the external host sees p2's own IP and pinned MAC (no NAT)" grep -qi "00:50:56:00:00:42.*10.139.0.42 >" /tmp/vlan-e2e-ext.txt
check "p2 reaches the external router" retry E p2 ping -c1 -W1 10.139.0.1
check "p2 reaches a host behind the router" retry E p2 ping -c1 -W1 10.140.0.10
check "the external host reaches p3 on the other node" retry $X ping -c1 -W1 10.139.0.43

# ---------------------------------------------------------------------------
phase "4. east-west: same node through the hooks, cross-node through the switch"
$X timeout 8 tcpdump -nei eth0 -c 200 vlan 2>/dev/null > /tmp/vlan-e2e-sw.txt &
sleep 1
check "p1 reaches p2 (same node)" retry E p1 ping -c2 -W1 10.139.0.42
check "p2 reaches p3 (other node)" retry E p2 ping -c2 -W1 10.139.0.43
check "p2 resolved p3's pinned MAC" sh -c "$K -n $NS exec p2 -- ip neigh show 10.139.0.43 | grep -qi 00:50:56:00:00:43"
wait
check "cross-node frames cross the switch tagged $VID" grep -q "00:50:56:00:00:42 > 00:50:56:00:00:43.*vlan $VID" /tmp/vlan-e2e-sw.txt
refute "same-node frames never reach the switch" grep -Eq "(00:50:56:00:00:42 > [^,]*$(E p1 cat /sys/class/net/eth0/address))" /tmp/vlan-e2e-sw.txt

# ---------------------------------------------------------------------------
phase "8. broadcast reaches every VLAN Port on every node, and nothing else"
EXTMAC=$($X cat /sys/class/net/eth0/address)
for p in p1 p2 p3 o1; do
  $K -n "$NS" exec "$p" -- timeout 8 tcpdump -ni eth0 -c 1 "arp and ether src $EXTMAC" > "/tmp/vlan-e2e-bcast-$p.txt" 2>/dev/null &
done
sleep 2
$X arping -c3 -U -I eth0.$VID 10.139.0.10 >/dev/null 2>&1
wait
for p in p1 p2 p3; do
  check "$p received the external host's GARP" grep -q "ARP" "/tmp/vlan-e2e-bcast-$p.txt"
done
refute "the overlay VPC pod did not" grep -q "ARP" /tmp/vlan-e2e-bcast-o1.txt

# ---------------------------------------------------------------------------
phase "9. migration, emulated: the switch follows the guest's own announcement"
portnode() { $K get ports -l "sdn.cozystack.io/claim-namespace=$NS,sdn.cozystack.io/claim-name=vm43" -o jsonpath='{.items[0].spec.node}'; }
is_on() { [ "$(portnode)" = "$1" ]; }
serves() { [ "$($X curl -s -m2 http://10.139.0.43:8080/id)" = "$1" ]; }
# The source goes quiet the way a paused domain does; a second pod then binds
# the same claim on the other node and is staged until the guest announces.
E p3 ip link set eth0 down
pod p3b "$W1" legacy vm43
$K -n "$NS" wait --for=jsonpath='{.status.phase}'=Running pod/p3b --timeout=120s >/dev/null
check "the target is staged: the Port still names $W2" is_on "$W2"
E p3b arping -c3 -U -I eth0 10.139.0.43 >/dev/null 2>&1
check "the guest's announcement moved the Port to $W1" retry is_on "$W1"
check "the external host reaches the guest on its new node" retry serves p3b
check "a Port on the new node reaches it locally" retry E p1 ping -c1 -W1 10.139.0.43
sleep 10
check "the old node does not take the Port back (its copy of the GARP is not the guest's)" is_on "$W1"
$K -n "$NS" delete pod p3 --wait=false >/dev/null

# ---------------------------------------------------------------------------
phase "5. kubelet keeps reaching the Port through the fabric bridge"
check "p1 is Ready (probe through the bridge, default gateway is the external router)" \
  sh -c "[ \$($K -n $NS get pod p1 -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}') = True ]"
docker stop "${CLUSTER}-router" >/dev/null
sleep 20
check "with the router stopped, p1 (it has the 169.254.1.1 route) stays Ready" \
  sh -c "[ \$($K -n $NS get pod p1 -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}') = True ]"
docker start "${CLUSTER}-router" >/dev/null
$R sh -c "ip link add link eth0 name eth0.$VID type vlan id $VID 2>/dev/null; ip addr add 10.139.0.1/24 dev eth0.$VID 2>/dev/null; ip link set eth0.$VID up; sysctl -qw net.ipv4.ip_forward=1"

# ---------------------------------------------------------------------------
phase "6. anti-spoofing"
NET=$($K get vpc -n "$NS" legacy -o jsonpath='{.status.vni}')
# sg_drops is read with bpftool when the node image has one; otherwise the
# counter half of this check is skipped (the wire half still runs).
HAVE_BPFTOOL=$(docker exec "$W1" sh -c 'command -v bpftool' 2>/dev/null)
drops() { [ -n "$HAVE_BPFTOOL" ] || return 0; docker exec "$W1" sh -c "bpftool map lookup pinned /sys/fs/bpf/cozyplane/sg_drops key $(printf '%d %d %d %d' $((NET & 255)) $(((NET >> 8) & 255)) $(((NET >> 16) & 255)) 0)" 2>/dev/null | grep -o '"value": [0-9]*' | awk '{s+=$2} END {print s+0}'; }
before=$(drops)
$X timeout 10 tcpdump -nei eth0.$VID -c 100 2>/dev/null > /tmp/vlan-e2e-spoof.txt &
sleep 1
E p2 sh -c "ip addr add 10.139.0.99/32 dev eth0; ping -c2 -W1 -I 10.139.0.99 10.139.0.10; ip addr del 10.139.0.99/32 dev eth0" >/dev/null 2>&1
E p2 sh -c "ip link set eth0 address 02:00:00:00:00:99; ping -c2 -W1 10.139.0.10; ip link set eth0 address 00:50:56:00:00:42" >/dev/null 2>&1
E p2 arping -c2 -U -I eth0 -s 10.139.0.1 10.139.0.1 >/dev/null 2>&1
wait
refute "a forged source IP never reaches the wire" grep -q "10.139.0.99" /tmp/vlan-e2e-spoof.txt
refute "a forged source MAC never reaches the wire" grep -qi "02:00:00:00:00:99" /tmp/vlan-e2e-spoof.txt
refute "a GARP claiming the router never reaches the wire" grep -qi "00:50:56:00:00:42.*is-at\|Reply 10.139.0.1 is-at 00:50:56:00:00:42\|Request who-has 10.139.0.1 tell 10.139.0.1" /tmp/vlan-e2e-spoof.txt
after=$(drops)
if [ -n "$before" ] && [ -n "$after" ]; then
  check "the drops are counted in sg_drops" [ "$after" -gt "$before" ]
fi

# ---------------------------------------------------------------------------
phase "7. isolation"
$X sh -c "ip link add link eth0 name eth0.140 type vlan id 140 && ip addr add 10.139.0.11/24 dev eth0.140 && ip link set eth0.140 up"
refute "a frame on another VID does not reach the Port" $X ping -c2 -W1 -I eth0.140 10.139.0.42
refute "an overlay VPC pod with the same CIDR cannot reach the VLAN Port" E o1 ping -c2 -W1 10.139.0.42
FABRIC=$($K -n "$NS" get pod p2 -o jsonpath='{.status.podIP}')
$X ip route add "$FABRIC/32" via 10.139.0.42 dev eth0.$VID 2>/dev/null
refute "a wire frame to p2's fabric IP is not translated by the bridge" $X curl -s -m3 "http://$FABRIC:8080/"
$X ip route del "$FABRIC/32" 2>/dev/null

# ---------------------------------------------------------------------------
phase "11. two halves"
apply <<EOF
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPC
metadata: {name: orphan, namespace: $NS}
spec: {providerNetworkRef: {name: vlan$VID}, cidrs: ["10.139.0.0/24"]}
---
apiVersion: sdn.cozystack.io/v1alpha1
kind: VPCBinding
metadata: {name: orphan, namespace: $NS}
spec: {vpcRef: {namespace: $NS, name: orphan}}
EOF
sleep 5
check "a VPC the network does not name stays Pending" sh -c "[ \$($K -n $NS get vpc orphan -o jsonpath='{.status.phase}') = Pending ]"
pod or1 "$W1" orphan
sleep 10
check "its pod fails ADD" sh -c "$K -n $NS get events --field-selector involvedObject.name=or1 -o jsonpath='{.items[*].message}' | grep -q 'not bound'"
$K patch providernetwork "vlan$VID" --type=json -p '[{"op":"remove","path":"/spec/vpcRef"}]' >/dev/null
sleep 5
refute "clearing vpcRef isolates a running Port" $X ping -c2 -W1 10.139.0.42
check "and the Port is kept" $K get ports -o name
$K patch providernetwork "vlan$VID" --type=merge -p "{\"spec\":{\"vpcRef\":{\"namespace\":\"$NS\",\"name\":\"legacy\"}}}" >/dev/null
check "restoring it reconnects the Port" retry $X ping -c1 -W1 10.139.0.42

echo
echo "${CHECKS} checks, $([ $FAILED = 0 ] && echo all passed || echo FAILURES)"
exit $FAILED
