// SPDX-License-Identifier: Apache-2.0

// Command cozyplane-kpr is cozyplane's kube-proxy replacement: it imports
// Cilium's load-balancer control plane (pkg/loadbalancer/cell) to reconcile the
// service/backend BPF maps from Kubernetes Services + EndpointSlices, and
// attaches the committed socket-LB object (bpf_sock.o, built from the pinned
// Cilium tag) at the cgroup root so a pod's or host process's connect() to a
// ClusterIP is rewritten to a backend before it ever hits the wire.
//
// It is a DaemonSet distinct from cozyplane-agent (docs/kube-proxy-replacement.md,
// "Architecture") so Cilium's dependency tree never touches the agent module.
//
// Increment 1 (this file): assemble the LB control-plane hive — mirroring
// Cilium's pkg/loadbalancer/repl reference — and attach the committed object.
// The datapath and control plane meet only through the bpffs pin paths of the
// maps the reconciler creates (cilium_lb{4,6}_services_v2, _backends_v3, …), so
// there is no map-ABI coupling in cozyplane's own code.
//
// Do NOT run this alongside full Cilium: both claim the cgroup root and the
// /sys/fs/bpf pin namespace. It targets cozyplane-only clusters; the chart gates
// it off by default.
package main

import (
	"context"
	_ "embed"
	"os"
	"path/filepath"
	"strconv"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"
	"github.com/spf13/pflag"

	daemonk8s "github.com/cilium/cilium/daemon/k8s"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	envoyCfg "github.com/cilium/cilium/pkg/envoy/config"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/lbipamconfig"
	lbcell "github.com/cilium/cilium/pkg/loadbalancer/cell"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/nodeipamconfig"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
)

// bpfSockObject is the socket-LB datapath, committed and built from the pinned
// Cilium tag by the same workflow that builds datapath/overlay_bpfel.o (see
// kpr/build-bpf.sh). Every per-node knob in bpf_sock.c is a load-time constant
// (.rodata.config), so a single committed object configures at load — cozyplane
// never compiles BPF at runtime.
//
//go:embed bpf_sock.o
var bpfSockObject []byte

// resolveNodeName finds the node this instance runs on. NODE_NAME (downward API)
// is authoritative; without it the hostname is the next best answer — the
// DaemonSet is hostNetwork, so the container's hostname is the node's, and this
// is what kube-proxy falls back to. fellBack reports that, so a manifest missing
// NODE_NAME is visible rather than silently working. An empty return means the
// node cannot be identified at all.
func resolveNodeName(getenv func(string) string, hostname func() (string, error)) (name string, fellBack bool) {
	if v := getenv("NODE_NAME"); v != "" {
		return v, false
	}
	h, err := hostname()
	if err != nil || h == "" {
		return "", false
	}
	return h, true
}

func main() {
	h := hive.New(
		// Control plane: Kubernetes client + the Services/EndpointSlices
		// resources and their StateDB tables the LB reconciler consumes.
		client.Cell,
		daemonk8s.ResourcesCell,
		daemonk8s.TablesCell,

		// Load-balancer subsystem support cells.
		maglev.Cell,
		node.LocalNodeStoreCell,
		metrics.Cell,
		lbipamconfig.Cell,
		nodeipamconfig.Cell,

		// loadbalancer.Config is provided by lbcell.Cell itself — do not declare
		// it here or its bpf-lb-* flags register twice.
		cell.Config(envoyCfg.SecretSyncConfig{}),
		cell.Provide(
			func() cmtypes.ClusterInfo { return cmtypes.ClusterInfo{} },
			source.NewSources,
			tables.NewNodeAddressTable,
			statedb.RWTable[tables.NodeAddress].ToTable,
			// A stubbed DaemonConfig suffices for the LB cell (the repl proves
			// it): the reconciler reads the family gates and little else.
			func() *option.DaemonConfig {
				return &option.DaemonConfig{
					EnableIPv4: true,
					EnableIPv6: true,
				}
			},
			// KubeProxyReplacement forces socket-LB on, exactly as observed
			// live under Cilium KPR (docs/kube-proxy-replacement.md).
			func() kpr.KPRConfig {
				return kpr.KPRConfig{KubeProxyReplacement: true}
			},
		),

		// The load-balancer control plane: watches Services/EndpointSlices,
		// reconciles the pinned service/backend BPF maps via StateDB.
		lbcell.Cell,

		// cozyplane's own socket-LB attach of the committed object at the
		// cgroup root (increment 1). Joins the reconciler by map pin path.
		socketLBCell,
	)

	h.RegisterFlags(pflag.CommandLine)
	pflag.Parse()

	logger := defaultLogger()

	// Pin storage must be a real bpffs before the LB reconciler or the
	// socket-LB attach pins anything. Done in-process, statfs-checked, rather
	// than by a privileged busybox init container: a shell guard that matched
	// the mount *source* name read Talos's "none"-sourced host bpffs as absent
	// and stacked an empty one over it, hiding the agent's pins (see bpffs.go).
	bpffsRoot := defaultSocketLBConfig().BPFFSRoot
	if err := ensureBPFFSAt(bpffsRoot); err != nil {
		logger.Error("ensure bpffs", "root", bpffsRoot, "err", err)
		os.Exit(1)
	}

	// KPR increment 3, Half A (docs/kube-proxy-replacement.md): feed net-0
	// ClusterIPs into the agent's pinned svc_vips map, for clients socket-LB
	// can't rewrite at connect() — a bridge-bound KubeVirt guest. Independent of
	// the LB hive (which drives socket-LB via Cilium's own maps); dies with the
	// process on shutdown.
	pinDir := filepath.Join(bpffsRoot, "cozyplane")
	// The node name scopes a frontend's row to this node's ready backends
	// (docs/lb-ingress.md). Get it wrong and no endpoint matches, so EVERY
	// external frontend — LoadBalancer ingress, NodePort and spec.externalIPs
	// alike — gets no row while ClusterIPs keep working off the cluster-wide
	// set: a kpr that looks healthy and serves nothing from the wire.
	nodeName, fellBack := resolveNodeName(os.Getenv, os.Hostname)
	switch {
	case nodeName == "":
		// Nothing left to guess with, and degrading here is the failure above.
		logger.Error("cannot determine this node's name: NODE_NAME unset and no usable hostname")
		os.Exit(1)
	case fellBack:
		logger.Warn("NODE_NAME unset; falling back to the hostname. Set it from the downward API",
			"nodeName", nodeName)
	}
	// externalTrafficPolicy: Cluster via DSR is strictly opt-in — it needs
	// every node permitted to source the LB IPs on the wire, an underlay
	// property that fails as a silent black hole when denied (docs/lb-ingress.md,
	// DSR caveats). Ungated, Cluster rows degrade to node-local backends.
	clusterDSR, _ := strconv.ParseBool(os.Getenv("CLUSTER_DSR"))
	if !clusterDSR {
		logger.Info("CLUSTER_DSR off: externalTrafficPolicy Cluster replies return through the receiving node")
	}
	// The net-0 reconciler honours the SAME service-proxy-name as Cilium's LB
	// reflector — read the shared --k8s-service-proxy-name flag (registered by
	// daemonk8s) so both paths agree on which Services kpr owns. Empty (default)
	// skips any Service delegated to another proxy, so kpr never fights cozy-proxy
	// over the same object (docs/public-ip.md).
	serviceProxyName := ""
	if f := pflag.CommandLine.Lookup("k8s-service-proxy-name"); f != nil {
		serviceProxyName = f.Value.String()
	}
	if serviceProxyName == "" {
		logger.Info("service-proxy-name empty: managing only Services without the service.kubernetes.io/service-proxy-name label")
	} else {
		logger.Info("managing only Services with the given service-proxy-name", "name", serviceProxyName)
	}
	// Restarted on exit, not run once: svc_vips is the datapath's only source of
	// Service state, and every stage this owns is idempotent (the pin waits loop,
	// and seed() is a full pass that sweeps leftovers), so re-running it is the
	// recovery. See runWithRestart for what one-shot cost us.
	go runWithRestart(context.Background(), "svc_vips reconciler", defaultRestart,
		func(ctx context.Context) error {
			return runServiceVIPs(ctx, pinDir, nodeName, clusterDSR, serviceProxyName, logger)
		}, logger)

	if err := h.Run(logger); err != nil {
		os.Exit(1)
	}
}
