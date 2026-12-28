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

// cozyplane-responder is the per-node split-horizon DNS resolver for VPC pods
// (docs/services-in-vpc.md). It binds the node address on a reserved port; the
// datapath steers VPC pods' cluster-DNS queries here with the pod's fabric IP
// as source. It is deliberately less privileged than the agent: no bpffs, no
// netlink — informers and a DNS socket. The metadata endpoint
// (docs/vm-provisioning.md) will join this process later.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/miekg/dns"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnapi "github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	"github.com/lllamnyp/cozyplane/internal/responder"
	"github.com/lllamnyp/cozyplane/internal/retry"
	localclient "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/clientset/versioned"
	localinformers "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/informers/externalversions"
	sdnclient "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned"
	sdninformers "github.com/lllamnyp/cozyplane/pkg/generated/sdn/informers/externalversions"
)

const (
	fabricIPIndex = "fabricIP" // on FabricIPs: the underlay address
	podUIDIndex   = "podUID"   // on Ports and FabricIPs: the claiming pod
	podIndex      = "pod"
	svcIndex      = "service"
	localVPCIndex = "localVPC"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("responder: %v", err)
	}
}

func run() error {
	nodeName := os.Getenv("NODE_NAME")
	if nodeName == "" {
		return fmt.Errorf("NODE_NAME must be set (downward API)")
	}
	// The node's resolvers, forwarded to for non-cluster names.
	resolvConf := os.Getenv("RESOLV_CONF")
	if resolvConf == "" {
		resolvConf = "/etc/resolv.conf"
	}
	upstreams, err := upstreamsFromResolvConf(resolvConf)
	if err != nil {
		return err
	}
	log.Printf("upstreams %v", upstreams)

	cfg, err := rest.InClusterConfig()
	if err != nil {
		return fmt.Errorf("in-cluster config: %w", err)
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	local, err := localclient.NewForConfig(cfg)
	if err != nil {
		return err
	}
	sdn, err := sdnclient.NewForConfig(cfg)
	if err != nil {
		return err
	}

	// Bind exactly the node InternalIPs the agent programs into the datapath
	// (dns_steer's rewrite targets); same source of truth, no drift.
	node, err := retry.GetNode(context.Background(), kube, nodeName, retry.Backoff, func(err error) {
		log.Printf("waiting for the kube-apiserver at %s: %v", cfg.Host, err)
	})
	if err != nil {
		return err
	}
	nodeIP, nodeIP6 := nodeInternalIPs(node)
	if nodeIP == "" && nodeIP6 == "" {
		return fmt.Errorf("node %q has no InternalIP", nodeName)
	}

	stop := make(chan struct{})
	defer close(stop)

	sdnFactory := sdninformers.NewSharedInformerFactory(sdn, 0)
	peeringInf := sdnFactory.Sdn().V1alpha1().VPCPeerings().Informer()
	if err := peeringInf.AddIndexers(cache.Indexers{
		localVPCIndex: func(obj any) ([]string, error) {
			p, ok := obj.(*sdnv1alpha1.VPCPeering)
			if !ok {
				return nil, nil
			}
			return []string{p.Namespace + "/" + p.Spec.VPCRef.Name}, nil
		},
	}); err != nil {
		return err
	}
	vpcInf := sdnFactory.Sdn().V1alpha1().VPCs().Informer()
	svipInf := sdnFactory.Sdn().V1alpha1().ServiceVIPs().Informer()
	if err := svipInf.AddIndexers(cache.Indexers{
		svcIndex: func(obj any) ([]string, error) {
			sv, ok := obj.(*sdnv1alpha1.ServiceVIP)
			if !ok {
				return nil, nil
			}
			return []string{sv.Spec.ServiceRef.Namespace + "/" + sv.Spec.ServiceRef.Name}, nil
		},
	}); err != nil {
		return err
	}
	portInf := sdnFactory.Sdn().V1alpha1().Ports().Informer()
	if err := portInf.AddIndexers(cache.Indexers{
		podUIDIndex: portPodUID,
		podIndex: func(obj any) ([]string, error) {
			p, ok := obj.(*sdnv1alpha1.Port)
			if !ok || p.Spec.PodName == "" {
				return nil, nil
			}
			return []string{p.Spec.PodNamespace + "/" + p.Spec.PodName}, nil
		},
	}); err != nil {
		return err
	}

	kubeFactory := informers.NewSharedInformerFactory(kube, 0)
	svcInf := kubeFactory.Core().V1().Services().Informer()
	epsInf := kubeFactory.Discovery().V1().EndpointSlices().Informer()
	if err := epsInf.AddIndexers(cache.Indexers{
		svcIndex: func(obj any) ([]string, error) {
			s, ok := obj.(*discoveryv1.EndpointSlice)
			if !ok {
				return nil, nil
			}
			svc := s.Labels[discoveryv1.LabelServiceName]
			if svc == "" {
				return nil, nil
			}
			return []string{s.Namespace + "/" + svc}, nil
		},
	}); err != nil {
		return err
	}

	// The querying pod is identified by its UNDERLAY address (the source of the
	// steered DNS packet), which lives in its FabricIP claim — not on the Port
	// (docs/api-groups.md). Resolve address -> pod UID -> Port.
	localFactory := localinformers.NewSharedInformerFactory(local, 0)
	fipInf := localFactory.Local().V1alpha1().FabricIPs().Informer()
	if err := fipInf.AddIndexers(cache.Indexers{
		fabricIPIndex: func(obj any) ([]string, error) {
			f, ok := obj.(*localv1alpha1.FabricIP)
			if !ok || f.Spec.Address == "" {
				return nil, nil
			}
			return []string{canonIP(f.Spec.Address)}, nil
		},
		podUIDIndex: fabricIPPodUID,
	}); err != nil {
		return err
	}

	sdnFactory.Start(stop)
	localFactory.Start(stop)
	kubeFactory.Start(stop)
	if !cache.WaitForCacheSync(stop, portInf.HasSynced, svcInf.HasSynced, epsInf.HasSynced, peeringInf.HasSynced, svipInf.HasSynced, vpcInf.HasSynced, fipInf.HasSynced) {
		return fmt.Errorf("informer caches did not sync")
	}

	// Detected after the sync, which waits for the aggregated apiserver to
	// serve sdn.cozystack.io; the cluster DNS is up well before that.
	domain := os.Getenv("CLUSTER_DOMAIN")
	if domain == "" {
		svcIPs := func(ns, name string) []net.IP { return serviceClusterIPs(svcInf.GetIndexer(), ns, name) }
		if err := retry.Until(context.Background(), retry.Backoff, func(ctx context.Context) (err error) {
			domain, err = responder.DetectClusterDomain(ctx, svcIPs, "53")
			return err
		}, func(err error) {
			log.Printf("detecting the cluster domain (PTR of the kubernetes Service via kube-dns; set CLUSTER_DOMAIN to skip): %v", err)
		}); err != nil {
			return err
		}
	}
	log.Printf("cluster domain %q", domain)

	state := &informerState{ports: portInf.GetIndexer(), svcs: svcInf.GetIndexer(), eps: epsInf.GetIndexer(), peerings: peeringInf.GetIndexer(), svips: svipInf.GetIndexer(), fips: fipInf.GetIndexer(), vpcs: vpcInf.GetIndexer()}
	res := &responder.Resolver{Domain: domain, Upstreams: upstreams, State: state}

	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for _, ip := range []string{nodeIP, nodeIP6} {
		if ip == "" {
			continue
		}
		addr := net.JoinHostPort(ip, fmt.Sprint(datapath.ResolverPort))
		for _, proto := range []string{"udp", "tcp"} {
			srv := &dns.Server{Addr: addr, Net: proto, Handler: res, ReusePort: true}
			wg.Add(1)
			go func() {
				defer wg.Done()
				log.Printf("listening on %s/%s", addr, proto)
				if err := srv.ListenAndServe(); err != nil {
					errc <- fmt.Errorf("listen %s/%s: %w", addr, proto, err)
				}
			}()
		}
	}
	return <-errc
}

// portPodUID indexes a Port by its pod. Only the pod's primary interface has a
// fabric address and gets its DNS steered; a further interface's Port may be in
// another VPC, so it is left out.
func portPodUID(obj any) ([]string, error) {
	p, ok := obj.(*sdnv1alpha1.Port)
	if !ok || p.Labels[sdnv1alpha1.LabelPodInterface] != "" || p.Labels[sdnv1alpha1.LabelPodUID] == "" {
		return nil, nil
	}
	return []string{p.Labels[sdnv1alpha1.LabelPodUID]}, nil
}

// fabricIPPodUID indexes a FabricIP by its pod.
func fabricIPPodUID(obj any) ([]string, error) {
	f, ok := obj.(*localv1alpha1.FabricIP)
	if !ok || f.Spec.PodUID == "" {
		return nil, nil
	}
	return []string{f.Spec.PodUID}, nil
}

// nodeInternalIPs returns the node's InternalIP per family.
func nodeInternalIPs(node *corev1.Node) (v4, v6 string) {
	for _, a := range node.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		ip := net.ParseIP(a.Address)
		if ip == nil {
			continue
		}
		if ip.To4() != nil && v4 == "" {
			v4 = a.Address
		} else if ip.To4() == nil && v6 == "" {
			v6 = a.Address
		}
	}
	return v4, v6
}

// upstreamsFromResolvConf reads the node's forwarders — the same upstreams
// kube-dns itself uses.
func upstreamsFromResolvConf(path string) ([]string, error) {
	cc, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var ups []string
	for _, s := range cc.Servers {
		ups = append(ups, net.JoinHostPort(s, cc.Port))
	}
	if len(ups) == 0 {
		return nil, fmt.Errorf("no upstream nameservers in %s", path)
	}
	return ups, nil
}

// informerState implements responder.State over the shared informer indexes.
type informerState struct {
	fips     cache.Indexer
	ports    cache.Indexer
	svcs     cache.Indexer
	eps      cache.Indexer
	peerings cache.Indexer
	svips    cache.Indexer
	vpcs     cache.Indexer
}

func (s *informerState) VPC(ref sdnv1alpha1.VPCRef) *sdnv1alpha1.VPC {
	obj, ok, err := s.vpcs.GetByKey(ref.Namespace + "/" + ref.Name)
	if err != nil || !ok {
		return nil
	}
	vpc, ok := obj.(*sdnv1alpha1.VPC)
	if !ok {
		return nil
	}
	return vpc
}

// FabricIPFor walks PortByFabricIP's join the other way: the Port that claims
// ip in the VPC, its pod, the pod's fabric address. The bridge translates
// within one family, so only an address of ip's family will do.
func (s *informerState) FabricIPFor(vpc *sdnv1alpha1.VPC, ip string) string {
	obj, ok, err := s.ports.GetByKey(sdnapi.PortName(vpc.Status.VNI, ip))
	if err != nil || !ok {
		return ""
	}
	port, ok := obj.(*sdnv1alpha1.Port)
	if !ok || port.Spec.VPCRef.Namespace != vpc.Namespace || port.Spec.VPCRef.Name != vpc.Name ||
		port.Labels[sdnv1alpha1.LabelPodInterface] != "" || port.Labels[sdnv1alpha1.LabelPodUID] == "" {
		return ""
	}
	objs, err := s.fips.ByIndex(podUIDIndex, port.Labels[sdnv1alpha1.LabelPodUID])
	if err != nil {
		return ""
	}
	isV4 := net.ParseIP(ip).To4() != nil
	for _, obj := range objs {
		fip, ok := obj.(*localv1alpha1.FabricIP)
		if !ok {
			continue
		}
		if a := net.ParseIP(fip.Spec.Address); a != nil && (a.To4() != nil) == isV4 {
			return a.String()
		}
	}
	return ""
}

// ServiceVIPFor returns the VIP materialized for the service in the given
// VPC, nil while none exists (the controller may still be allocating).
func (s *informerState) ServiceVIPFor(ns, name string, vpc sdnv1alpha1.VPCRef) net.IP {
	return s.vipFor(ns, name, vpc, false)
}

// EndpointVIPFor returns the address of the VPC's VPCEndpoint to the service,
// or nil.
func (s *informerState) EndpointVIPFor(ns, name string, vpc sdnv1alpha1.VPCRef) net.IP {
	return s.vipFor(ns, name, vpc, true)
}

func (s *informerState) vipFor(ns, name string, vpc sdnv1alpha1.VPCRef, endpoint bool) net.IP {
	objs, err := s.svips.ByIndex(svcIndex, ns+"/"+name)
	if err != nil {
		return nil
	}
	for _, obj := range objs {
		sv, ok := obj.(*sdnv1alpha1.ServiceVIP)
		if !ok || sv.Spec.VPCRef != vpc || (sv.Spec.EndpointRef != nil) != endpoint {
			continue
		}
		return net.ParseIP(sv.Spec.IP)
	}
	return nil
}

// Peers lists the VPCs actively peered with vpc: its namespace holds one half
// of each of its peerings; a half whose status is Ready is matched by its
// reciprocal, both VPCs are Ready, and the CIDRs are disjoint (the status
// controller owns those semantics — one source of truth with the datapath).
func (s *informerState) Peers(vpc sdnv1alpha1.VPCRef) []sdnv1alpha1.VPCRef {
	objs, err := s.peerings.ByIndex(localVPCIndex, vpc.Namespace+"/"+vpc.Name)
	if err != nil {
		return nil
	}
	var out []sdnv1alpha1.VPCRef
	for _, obj := range objs {
		p, ok := obj.(*sdnv1alpha1.VPCPeering)
		if !ok || p.Status.Phase != sdnv1alpha1.VPCPeeringPhaseReady {
			continue
		}
		out = append(out, p.Spec.PeerRef)
	}
	return out
}

// serviceClusterIPs returns the ClusterIPs of the Service ns/name in svcs.
func serviceClusterIPs(svcs cache.Indexer, ns, name string) []net.IP {
	obj, ok, err := svcs.GetByKey(ns + "/" + name)
	if err != nil || !ok {
		return nil
	}
	svc, ok := obj.(*corev1.Service)
	if !ok {
		return nil
	}
	addrs := svc.Spec.ClusterIPs
	if len(addrs) == 0 && svc.Spec.ClusterIP != "" {
		addrs = []string{svc.Spec.ClusterIP}
	}
	var ips []net.IP
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

// PortByFabricIP identifies the querying VPC pod from the underlay source
// address of its DNS packet: FabricIP (address -> pod) then Port (pod -> VPC
// identity). Two lookups instead of one, and no denormalized address that can
// go stale when a pod is re-created or a VM migrates.
func (s *informerState) PortByFabricIP(ip string) *sdnv1alpha1.Port {
	fobjs, err := s.fips.ByIndex(fabricIPIndex, ip)
	if err != nil || len(fobjs) == 0 {
		return nil
	}
	fip, ok := fobjs[0].(*localv1alpha1.FabricIP)
	if !ok || fip.Spec.PodUID == "" {
		return nil
	}
	objs, err := s.ports.ByIndex(podUIDIndex, fip.Spec.PodUID)
	if err != nil || len(objs) == 0 {
		return nil
	}
	p, ok := objs[0].(*sdnv1alpha1.Port)
	if !ok {
		return nil
	}
	return p
}

func (s *informerState) Service(ns, name string) *corev1.Service {
	obj, ok, err := s.svcs.GetByKey(ns + "/" + name)
	if err != nil || !ok {
		return nil
	}
	svc, ok := obj.(*corev1.Service)
	if !ok {
		return nil
	}
	return svc
}

func (s *informerState) Endpoints(ns, svcName string, vpc sdnv1alpha1.VPCRef) []responder.Endpoint {
	objs, err := s.eps.ByIndex(svcIndex, ns+"/"+svcName)
	if err != nil {
		return nil
	}
	var out []responder.Endpoint
	seen := map[string]bool{} // a pod may appear in more than one slice
	for _, obj := range objs {
		slice, ok := obj.(*discoveryv1.EndpointSlice)
		if !ok {
			continue
		}
		for _, ep := range slice.Endpoints {
			if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" {
				continue
			}
			key := ep.TargetRef.Namespace + "/" + ep.TargetRef.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			ports, err := s.ports.ByIndex(podIndex, ep.TargetRef.Namespace+"/"+ep.TargetRef.Name)
			if err != nil {
				continue
			}
			for _, po := range ports {
				port, ok := po.(*sdnv1alpha1.Port)
				if !ok || port.Spec.VPCRef != vpc {
					continue // the structural authz: only same-VPC backends exist
				}
				ip := net.ParseIP(port.Spec.IP)
				if ip == nil {
					continue
				}
				hostname := ep.TargetRef.Name
				if ep.Hostname != nil && *ep.Hostname != "" {
					hostname = *ep.Hostname
				}
				ready := ep.Conditions.Ready == nil || *ep.Conditions.Ready
				out = append(out, responder.Endpoint{Hostname: hostname, IP: ip, Ready: ready})
			}
		}
	}
	return out
}

func canonIP(s string) string {
	if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
		return ip.String()
	}
	return s
}
