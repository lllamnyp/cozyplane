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
	"sync"

	"github.com/miekg/dns"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/lllamnyp/cozyplane/datapath"
	"github.com/lllamnyp/cozyplane/internal/responder"
	"github.com/lllamnyp/cozyplane/internal/retry"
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state, domain, err := responder.Watch(ctx, cfg, os.Getenv("CLUSTER_DOMAIN"))
	if err != nil {
		return err
	}

	res := &responder.Resolver{Domain: domain, Upstreams: upstreams, State: state}

	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for _, ip := range []string{nodeIP, nodeIP6} {
		if ip == "" {
			continue
		}
		for _, port := range []int{datapath.ResolverPort, datapath.VPCResolverPort} {
			addr := net.JoinHostPort(ip, fmt.Sprint(port))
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
	}
	return <-errc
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
