/*
Copyright 2026 The Cozyplane Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/apigate"
	localsdnctrl "github.com/lllamnyp/cozyplane/internal/controller/localsdn"
	sdncontroller "github.com/lllamnyp/cozyplane/internal/controller/sdn"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

// apiGroupPollInterval is how often the process re-checks discovery for
// `sdn.cozystack.io` while running degraded. The wait is bounded by cert-manager,
// an EtcdCluster and a StorageClass coming up, so it is measured in minutes;
// probing faster would only add proxied discovery round-trips.
const apiGroupPollInterval = 15 * time.Second

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(sdnv1alpha1.AddToScheme(scheme))
	utilruntime.Must(localv1alpha1.AddToScheme(scheme))
}

func main() {
	var (
		metricsAddr          string
		enableLeaderElection bool
		probeAddr            string
		secureMetrics        bool
		enableHTTP2          bool
		gatewayImage         string
		gatewayNamespace     string
		internalCIDRs        string
		clusterDNS           string
		natBlockSize         int
		natNodeGoneGrace     time.Duration
	)

	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics server")
	flag.StringVar(&gatewayImage, "gateway-image", "",
		"cozyplane image for VPC egress gateway pods; empty disables gateway reconciliation")
	flag.StringVar(&gatewayNamespace, "gateway-namespace", os.Getenv("POD_NAMESPACE"),
		"system namespace for gateway Deployments (must match the agents' namespace; defaults to POD_NAMESPACE)")
	flag.StringVar(&internalCIDRs, "internal-cidrs", "",
		"comma-separated cluster-internal CIDRs (pod, service, node networks) gateways must not forward tenant traffic to and VPC routes do not lead to; the same list as the agents'")
	flag.StringVar(&clusterDNS, "cluster-dns", "",
		"cluster DNS ClusterIP gateways allow on :53")
	flag.IntVar(&natBlockSize, "nat-block-size", sdncontroller.DefaultNATBlockSize,
		"ports per NAT gateway port block (docs/vpc-egress.md §4.3); at most 64512/size nodes can NAT through one NAT gateway at once")
	flag.DurationVar(&natNodeGoneGrace, "nat-node-gone-grace", sdncontroller.DefaultNATNodeGoneGrace,
		"how long a deleted node's NAT port blocks stay leased (one TCP-established timeout)")

	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	var tlsOpts []func(*tls.Config)
	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, func(c *tls.Config) {
			setupLog.Info("disabling http/2")

			c.NextProtos = []string{"http/1.1"}
		})
	}

	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}
	if secureMetrics {
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	restCfg := ctrl.GetConfigOrDie()

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "sdn-controller.cozystack.io",
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	if gatewayImage != "" && gatewayNamespace == "" {
		setupLog.Error(nil, "--gateway-namespace (or POD_NAMESPACE) is required with --gateway-image")
		os.Exit(1)
	}

	// Health and readiness deliberately stay plain pings. A controller with no
	// aggregated apiserver in the cluster yet is not unhealthy and not
	// un-ready: it is doing every piece of work that is currently possible, and
	// flapping the pod NotReady for the length of the bootstrap window would
	// only hide that. The degraded state is reported in the log and in
	// cozyplane_controller_api_group_{served,controllers_started}.
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}

	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	// Every controller writes as one field manager, which the controllers check
	// to tell the labels and annotations they wrote from other managers'.
	c := client.WithFieldOwner(mgr.GetClient(), sdncontroller.FieldOwner)

	// The local layer's GC: reclaim underlay addresses whose pod is gone
	// (docs/api-groups.md). It reconciles a CRD-served kind, so it works on a
	// cluster with no aggregated apiserver at all.
	if err := (&localsdnctrl.FabricIPReconciler{
		Client: c,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "FabricIP")
		os.Exit(1)
	}

	// Everything on `sdn.cozystack.io` waits behind discovery. The CNI installs
	// before cert-manager, etcd and storage, so cozyplane's own aggregated
	// apiserver necessarily lands later; until it does, registering these
	// controllers would hang their caches and kill the manager, taking the
	// FabricIP GC above down with it. See internal/apigate and
	// docs/control-plane.md § "Bootstrap ordering".
	discoveryClient, err := discovery.NewDiscoveryClientForConfig(restCfg)
	if err != nil {
		setupLog.Error(err, "unable to build discovery client")
		os.Exit(1)
	}
	gateCfg := sdnControllerConfig{
		gatewayImage:     gatewayImage,
		gatewayNamespace: gatewayNamespace,
		internalCIDRs:    internalCIDRs,
		clusterDNS:       clusterDNS,
		natBlockSize:     natBlockSize,
		natNodeGoneGrace: natNodeGoneGrace,
	}
	gate := &apigate.Gate{
		Name: sdnv1alpha1.SchemeGroupVersion.String(),
		Prober: &apigate.DiscoveryProber{
			Client: discoveryClient,
			GV:     sdnv1alpha1.SchemeGroupVersion,
			// The kinds this process actually watches. Requiring them (rather
			// than just the group) keeps a half-registered apiserver — group
			// advertised, registries not installed — from opening the gate.
			Resources: []string{"vpcs", "vpcbindings", "vpcpeerings", "vpcgateways",
				"ports", "securitygroups", "servicevips", "floatingips",
				"natgateways", "routetables", "routes", "portclaims",
				"endpointservices", "vpcendpoints"},
		},
		Interval: apiGroupPollInterval,
		Register: func(context.Context) error { return setupSDNControllers(mgr, gateCfg) },
		Log:      ctrl.Log.WithName("apigate"),
	}
	if err := mgr.Add(gate); err != nil {
		setupLog.Error(err, "unable to add the sdn API gate")
		os.Exit(1)
	}

	setupLog.Info("starting sdn-controller")

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// sdnControllerConfig carries the flags the gated controllers need. It exists
// so the registration below can run long after the flags were parsed.
type sdnControllerConfig struct {
	gatewayImage     string
	gatewayNamespace string
	internalCIDRs    string
	clusterDNS       string
	natBlockSize     int
	natNodeGoneGrace time.Duration
}

// setupSDNControllers registers every controller that watches a
// `sdn.cozystack.io` kind — the group served only by the cozyplane aggregated
// apiserver. It is deliberately NOT called from main: an apigate.Gate calls it
// once discovery says the group answers, which may be minutes into the process's
// life on a fresh install (docs/control-plane.md § "Bootstrap ordering").
//
// controller-runtime accepts controllers added after the manager has started —
// the runnable group starts them on the spot — so this needs no second manager
// and no restart.
func setupSDNControllers(mgr manager.Manager, cfg sdnControllerConfig) error {
	c := client.WithFieldOwner(mgr.GetClient(), sdncontroller.FieldOwner)
	if err := (&sdncontroller.VPCReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
		// VNI allocation must read live, never the lagging informer cache —
		// a stale read hands two VPCs the same network id (isolation break).
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "VPC", err)
	}

	if err := (&sdncontroller.VPCBindingReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "VPCBinding", err)
	}

	if err := (&sdncontroller.VPCPeeringReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "VPCPeering", err)
	}

	if err := (&sdncontroller.PortGCReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
		// Claimant-gone checks confirm against the API server directly — a
		// stale cache read must not GC a just-created pod's newborn Port.
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "PortGC", err)
	}

	if err := (&sdncontroller.FloatingIPReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "FloatingIP", err)
	}

	if err := (&sdncontroller.PortClaimReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "PortClaim", err)
	}

	if err := (&sdncontroller.ServiceVIPReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "ServiceVIP", err)
	}

	if err := (&sdncontroller.VPCEndpointReconciler{
		Client: c,
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "VPCEndpoint", err)
	}

	if err := (&sdncontroller.SecurityGroupReconciler{
		Client: c,
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "SecurityGroup", err)
	}

	if err := (&sdncontroller.PortMembershipReconciler{
		Client: c,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "PortMembership", err)
	}

	if err := (&sdncontroller.VPCGatewayReconciler{
		Client: c,
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "VPCGateway", err)
	}

	if err := (&sdncontroller.NATGatewayReconciler{
		Client:    mgr.GetClient(),
		Scheme:    mgr.GetScheme(),
		Reader:    mgr.GetAPIReader(),
		BlockSize: cfg.natBlockSize,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "NATGateway", err)
	}

	if err := (&sdncontroller.RouteTableReconciler{
		Client: c,
		Reader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "RouteTable", err)
	}

	if err := (&sdncontroller.RouteReconciler{
		Client:        c,
		InternalCIDRs: strings.Split(cfg.internalCIDRs, ","),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "Route", err)
	}

	if err := (&sdncontroller.NATPortBlockGCReconciler{
		Client:        mgr.GetClient(),
		NodeGoneGrace: cfg.natNodeGoneGrace,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create controller %s: %w", "NATPortBlockGC", err)
	}

	if cfg.gatewayImage != "" {
		if err := (&sdncontroller.GatewayReconciler{
			Client: c,
			Scheme: mgr.GetScheme(),
			Config: sdncontroller.GatewayConfig{
				Image:         cfg.gatewayImage,
				Namespace:     cfg.gatewayNamespace,
				InternalCIDRs: cfg.internalCIDRs,
				ClusterDNS:    cfg.clusterDNS,
			},
		}).SetupWithManager(mgr); err != nil {
			return fmt.Errorf("unable to create controller %s: %w", "Gateway", err)
		}
	}
	return nil
}
