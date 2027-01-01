# Sourced by the kind suites. kind_up creates the cluster of test/kind.yaml,
# which runs no kube-proxy, and installs cozyplane with cozyplane-kpr as the
# service proxy.
#
# Reads CLUSTER, IMAGE, K and ROOT. KPR_IMAGE names a prebuilt kpr image; unset,
# the image is built from kpr/.

kind_up() {
  if [ -z "${KPR_IMAGE:-}" ]; then
    echo "== building cozyplane-kpr =="
    docker build -q -t cozyplane-kpr:dev -f "$ROOT/kpr/Dockerfile" "$ROOT/kpr" >/dev/null || return 1
    KPR_IMAGE=cozyplane-kpr:dev
  fi
  echo "== creating kind cluster =="
  kind create cluster --name "$CLUSTER" --config "$ROOT/test/kind.yaml" >/dev/null || return 1
  local img
  for img in "$IMAGE" "$KPR_IMAGE"; do
    kind load docker-image "$img" --name "$CLUSTER" >/dev/null || return 1
  done

  echo "== installing cozyplane =="
  # Nothing serves the kubernetes.default ClusterIP until kpr runs, so the
  # agent and kpr reach the kube-apiserver at the control-plane node's address.
  local cpip
  cpip="$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "${CLUSTER}-control-plane")"
  # The CNI first: until the agent runs, every node is tainted not-ready and
  # nothing on the pod network can schedule.
  $K apply -f "$ROOT/config/crd/" >/dev/null
  local f
  for f in agent authz; do sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/$f.yaml" | $K apply -f - >/dev/null; done
  $K -n kube-system set env ds/cozyplane-agent -c agent KUBERNETES_SERVICE_HOST="$cpip" KUBERNETES_SERVICE_PORT=6443 >/dev/null
  $K -n kube-system rollout status ds/cozyplane-agent --timeout=240s || return 1
  sed "s#image: cozyplane-kpr:dev#image: ${KPR_IMAGE}#" "$ROOT/deploy/kpr-daemonset.yaml" | $K apply -f - >/dev/null
  $K -n kube-system patch ds cozyplane-kpr --type=json -p \
    "[{\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"--k8s-api-server-urls=https://${cpip}:6443\"]}]" >/dev/null
  $K -n kube-system rollout status ds/cozyplane-kpr --timeout=240s || return 1
  # Before the tenant API exists: cozyplane-dns must be ready without it, or a
  # Helm install that waits for this release could never reach the apiserver's.
  sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/dns.yaml" | $K apply -f - >/dev/null
  $K -n kube-system rollout status ds/cozyplane-dns --timeout=120s || return 1
  # The tenant kinds are served only by the aggregated apiserver; they have no
  # CRDs (docs/api-groups.md). deploy/apiserver.yaml self-signs and runs a
  # single ephemeral etcd, so it needs neither cert-manager nor an etcd operator.
  sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/apiserver.yaml" | $K apply -f - >/dev/null
  $K -n kube-system rollout status deploy/cozyplane-apiserver --timeout=240s || return 1
  for _ in $(seq 1 30); do $K get vpcs.sdn.cozystack.io >/dev/null 2>&1 && break; sleep 2; done
  $K get vpcs.sdn.cozystack.io >/dev/null || { echo "the sdn.cozystack.io group is not served"; return 1; }
  sed "s#ghcr.io/lllamnyp/cozyplane:dev#${IMAGE}#g" "$ROOT/deploy/controller.yaml" | $K apply -f - >/dev/null
  $K -n kube-system rollout status deploy/cozyplane-controller --timeout=180s || return 1
  $K -n kube-system rollout status ds/cozyplane-dns --timeout=120s || return 1
}
