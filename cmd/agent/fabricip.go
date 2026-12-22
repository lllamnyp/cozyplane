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
	"fmt"
	"log/slog"
	"net"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	localinformers "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/informers/externalversions"
)

// The flat pool's delivery table (docs/api-groups.md).
//
// With a per-node carve-out, `remotes` needed one entry per node: a pod's
// address was inside its node's CIDR, so an LPM hit on the CIDR resolved the
// node. A flat pool has no such structure — an address says nothing about where
// it lives — so delivery keys on the ADDRESS: one /32 (or /128) per pod, exactly
// as VPC networks have always done (`SetRemote(net, hostCIDR(port.Spec.IP), …)`).
//
// The cost is churn: every pod create/delete now moves an entry on every node,
// where before only node joins did. So this is EVENT-SCOPED — one map write per
// event — and never a full rebuild, which at net-0 pod density would be a
// cluster-wide storm on every pod launch.

// fabricEffects are the datapath writes a FabricIP event makes on this node.
type fabricEffects struct {
	setRemote   func(addr string, node net.IP) error
	delRemote   func(addr string) error
	ensureLocal func(ip net.IP) (bool, error)
	dropLocal   func(ip net.IP) (bool, error)
}

// managerEffects writes FabricIP events to mgr's remotes and the host's local delivery.
func managerEffects(mgr *datapath.Manager) fabricEffects {
	return fabricEffects{
		setRemote:   func(addr string, node net.IP) error { return mgr.SetRemote(0, hostCIDR(addr), node) },
		delRemote:   func(addr string) error { return mgr.DelRemote(0, hostCIDR(addr)) },
		ensureLocal: datapath.EnsureDefaultLocalFromVeth,
		dropLocal:   datapath.DropDefaultLocal,
	}
}

// applyFabricIP routes a FabricIP's address to the node it names and delivers it locally there; a PortClaim's address is delivered nowhere else.
func applyFabricIP(fip *localv1alpha1.FabricIP, selfName string, nodeIPOf func(string) net.IP, fx fabricEffects, log *slog.Logger) {
	ip := net.ParseIP(fip.Spec.Address)
	if ip == nil {
		return
	}
	claimed := fip.Spec.ClaimRef != nil
	switch {
	case fip.Spec.Node == selfName:
		// A local pod is delivered by its host route and `locals`; a remotes entry would send it out the overlay and back.
		if err := fx.delRemote(fip.Spec.Address); err != nil {
			log.Debug("del remote (now local)", "addr", fip.Spec.Address, "err", err)
		}
		// A staged pod's route was withheld at ADD; it comes back when the address is handed here.
		if found, err := fx.ensureLocal(ip); err != nil {
			log.Error("deliver fabric IP locally", "addr", fip.Spec.Address, "err", err)
		} else if found && claimed {
			log.Info("claimed fabric IP delivered on this node", "addr", fip.Spec.Address, "pod", fip.Spec.PodName)
		}
		return
	case claimed:
		// A staged migration target, or a former source, must not answer for the address.
		if found, err := fx.dropLocal(ip); err != nil {
			log.Error("stop local delivery of claimed fabric IP", "addr", fip.Spec.Address, "err", err)
		} else if found {
			log.Info("claimed fabric IP not delivered on this node", "addr", fip.Spec.Address, "node", fip.Spec.Node)
		}
	}
	if fip.Spec.Node == "" {
		// A detached PortClaim address has no location to route to.
		if err := fx.delRemote(fip.Spec.Address); err != nil {
			log.Error("del remote (detached)", "addr", fip.Spec.Address, "err", err)
		}
		return
	}
	node := nodeIPOf(fip.Spec.Node)
	if node == nil {
		// The Node object has not arrived yet. The node watch re-applies on
		// every node event, so this resolves itself.
		return
	}
	if err := fx.setRemote(fip.Spec.Address, node); err != nil {
		log.Error("set remote", "addr", fip.Spec.Address, "node", fip.Spec.Node, "err", err)
	}
}

// watchFabricIPs mirrors every pod's underlay address into `remotes`, keyed by
// address. It blocks until the cache is synced: the datapath must know how to
// reach existing pods before this agent starts forwarding for new ones.
func watchFabricIPs(ctx context.Context, factory localinformers.SharedInformerFactory,
	mgr *datapath.Manager, nodeIPOf func(string) net.IP, selfName string, log *slog.Logger) error {
	inf := factory.Local().V1alpha1().FabricIPs().Informer()
	fx := managerEffects(mgr)

	apply := func(obj any) {
		if fip, ok := obj.(*localv1alpha1.FabricIP); ok {
			applyFabricIP(fip, selfName, nodeIPOf, fx, log)
		}
	}

	_, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    apply,
		UpdateFunc: func(_, newObj any) { apply(newObj) },
		DeleteFunc: func(obj any) {
			fip, ok := obj.(*localv1alpha1.FabricIP)
			if !ok {
				if tomb, ok2 := obj.(cache.DeletedFinalStateUnknown); ok2 {
					fip, ok = tomb.Obj.(*localv1alpha1.FabricIP)
				}
				if !ok {
					return
				}
			}
			if err := fx.delRemote(fip.Spec.Address); err != nil {
				log.Error("del remote", "addr", fip.Spec.Address, "err", err)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("add fabricip handler: %w", err)
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
		return fmt.Errorf("fabricip cache failed to sync")
	}
	log.Info("fabric IP watch synced (flat pool: remotes keyed per pod)")
	return nil
}

// fabricByPodUID resolves a pod's UNDERLAY address from the FabricIP store.
//
// This is the join that replaces `Port.spec.fabricIP` (docs/api-groups.md). The
// address lives in exactly one object; `Port` (tenant identity) and `FabricIP`
// (underlay claim) both point at the pod, and the pod UID is the key. A churned
// address — a VM migrates, a pod is re-created — updates one object, and the
// next resync programs the truth. There is no copy to go stale.
func fabricByPodUID(factory localinformers.SharedInformerFactory, podUID string) string {
	if podUID == "" {
		return ""
	}
	for _, obj := range factory.Local().V1alpha1().FabricIPs().Informer().GetStore().List() {
		fip, ok := obj.(*localv1alpha1.FabricIP)
		if !ok || fip.Spec.PodUID != podUID {
			continue
		}
		// A dual-stack pod holds one claim per family; the bridge keys on the
		// v4 fabric handle (the bridges map is v4 today), so prefer it.
		if ip := net.ParseIP(fip.Spec.Address); ip != nil && ip.To4() != nil {
			return fip.Spec.Address
		}
	}
	// No v4 claim: fall back to whatever family the pod does hold.
	for _, obj := range factory.Local().V1alpha1().FabricIPs().Informer().GetStore().List() {
		if fip, ok := obj.(*localv1alpha1.FabricIP); ok && fip.Spec.PodUID == podUID {
			return fip.Spec.Address
		}
	}
	return ""
}

// nodeIPIndex tracks node name -> underlay (Geneve) address, so a FabricIP can
// be resolved to a tunnel endpoint without a second API read.
//
// It is written by the Node informer and read from three other goroutines —
// the FabricIP informer (watchFabricIPs' nodeIPOf), the sdn informers
// (watchVPCGateways' shard table) and run() itself — each backed by a
// different SharedInformerFactory, so nothing serializes them. An unguarded
// map here is not a stale read: concurrent read+write is a runtime FATAL
// error, which takes the node's whole datapath manager down with it. Hence the
// mutex, matching nodePoolIndex.
type nodeIPIndex struct {
	mu     sync.Mutex
	byName map[string]net.IP
}

func newNodeIPIndex() *nodeIPIndex { return &nodeIPIndex{byName: map[string]net.IP{}} }

func (n *nodeIPIndex) set(node *corev1.Node) {
	ip := internalIP(node)
	if ip == "" {
		return
	}
	addr := net.ParseIP(ip)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.byName[node.Name] = addr
}

func (n *nodeIPIndex) get(name string) net.IP {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.byName[name]
}
