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
	"encoding/json"
	"log/slog"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	sdninformers "github.com/lllamnyp/cozyplane/pkg/generated/sdn/informers/externalversions"
)

// VLAN-backed VPCs (docs/vlan-vpc.md §5.1): each agent realizes the link of
// every bound ProviderNetwork that selects its node, publishes it to the
// datapath, and labels its node so the platform can schedule VMs there.

// vlanWant is one provider network this node should carry.
type vlanWant struct {
	name  string
	net   uint32
	iface string
	vid   int
	mtu   int
}

// desiredVLANNets decides which networks this node carries: selected by the
// node's labels, bound (both halves agree, docs/vlan-vpc.md §4.2) and with a
// VNI. Two networks on the same segment (the registry refuses that, but not
// atomically) resolve to the older one, so every node picks the same winner.
// The result is sorted by name.
func desiredVLANNets(pns []*sdnv1alpha1.ProviderNetwork, vpcOf func(ns, name string) *sdnv1alpha1.VPC, nodeLabels map[string]string) []vlanWant {
	sorted := append([]*sdnv1alpha1.ProviderNetwork(nil), pns...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		return a.Name < b.Name
	})
	type segment struct {
		iface string
		vid   int32
	}
	taken := map[segment]bool{}
	var out []vlanWant
	for _, pn := range sorted {
		sel, err := metav1.LabelSelectorAsSelector(&pn.Spec.Link.NodeSelector)
		if err != nil || !sel.Matches(labels.Set(nodeLabels)) {
			continue
		}
		if pn.Spec.VPCRef == nil {
			continue
		}
		vpc := vpcOf(pn.Spec.VPCRef.Namespace, pn.Spec.VPCRef.Name)
		if ok, _, _ := sdnv1alpha1.ProviderNetworkBinding(pn, vpc); !ok || vpc.Status.VNI == 0 {
			continue
		}
		seg := segment{pn.Spec.Link.Interface, pn.Spec.Link.VLANID}
		if taken[seg] {
			continue
		}
		taken[seg] = true
		out = append(out, vlanWant{
			name:  pn.Name,
			net:   uint32(vpc.Status.VNI),
			iface: pn.Spec.Link.Interface,
			vid:   int(pn.Spec.Link.VLANID),
			mtu:   int(pn.Spec.MTU),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// vlanLabelPatch computes the merge patch that makes the node's
// providernetwork labels exactly `ready`; nil when nothing changes.
func vlanLabelPatch(current map[string]string, ready map[string]bool) []byte {
	labelsPatch := map[string]any{}
	for k := range current {
		name, ok := strings.CutPrefix(k, sdnv1alpha1.LabelProviderNetworkPrefix)
		if ok && !ready[name] {
			labelsPatch[k] = nil
		}
	}
	for name := range ready {
		if _, ok := current[sdnv1alpha1.LabelProviderNetworkPrefix+name]; !ok {
			labelsPatch[sdnv1alpha1.LabelProviderNetworkPrefix+name] = ""
		}
	}
	if len(labelsPatch) == 0 {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"metadata": map[string]any{"labels": labelsPatch}})
	return b
}

// vlanRealized is a network this agent has realized.
type vlanRealized struct {
	net  uint32
	link datapath.VLANLink
}

func watchProviderNetworks(ctx context.Context, factory sdninformers.SharedInformerFactory, client kubernetes.Interface, mgr *datapath.Manager, nodeName string, log *slog.Logger) error {
	pns := factory.Sdn().V1alpha1().ProviderNetworks()
	vpcs := factory.Sdn().V1alpha1().VPCs()
	selfFactory := informers.NewSharedInformerFactoryWithOptions(client, 0,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = "metadata.name=" + nodeName
		}))
	self := selfFactory.Core().V1().Nodes()

	kick := make(chan struct{}, 1)
	trigger := func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	handler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { trigger() },
		UpdateFunc: func(_, _ any) { trigger() },
		DeleteFunc: func(any) { trigger() },
	}
	for _, inf := range []cache.SharedIndexInformer{pns.Informer(), vpcs.Informer(), self.Informer()} {
		if _, err := inf.AddEventHandler(handler); err != nil {
			return err
		}
	}

	realized := map[string]vlanRealized{}
	failing := map[string]string{} // name -> last error, to log each change once

	reconcile := func() {
		node, err := self.Lister().Get(nodeName)
		if err != nil {
			return
		}
		all, err := pns.Lister().List(labels.Everything())
		if err != nil {
			return
		}
		vpcOf := func(ns, name string) *sdnv1alpha1.VPC {
			v, err := vpcs.Lister().VPCs(ns).Get(name)
			if err != nil {
				return nil
			}
			return v
		}
		want := desiredVLANNets(all, vpcOf, node.Labels)
		wanted := map[string]vlanWant{}
		for _, w := range want {
			wanted[w.name] = w
		}

		// Tear down first: a network moved to another VPC (a revocation and a
		// new grant) must not keep the old net's entries on its link.
		for name, r := range realized {
			if w, ok := wanted[name]; ok && w.net == r.net {
				continue
			}
			if err := mgr.UnprogramVLANNet(r.net); err != nil {
				log.Error("unprogram VLAN net", "providerNetwork", name, "net", r.net, "err", err)
				continue
			}
			if _, keep := wanted[name]; !keep {
				if err := datapath.RemoveVLANLink(name, r.link.Ifindex); err != nil {
					log.Error("remove VLAN link", "providerNetwork", name, "err", err)
				}
			}
			delete(realized, name)
			log.Info("VLAN network released", "providerNetwork", name, "net", r.net)
		}
		// State a previous agent left behind: datapath entries and links for
		// networks this node no longer carries.
		if nets, err := mgr.VLANNets(); err == nil {
			wantNet := map[uint32]bool{}
			for _, w := range want {
				wantNet[w.net] = true
			}
			for n := range nets {
				if !wantNet[n] {
					if err := mgr.UnprogramVLANNet(n); err != nil {
						log.Error("unprogram stale VLAN net", "net", n, "err", err)
					}
				}
			}
		}
		if owned, err := datapath.OwnedVLANLinks(); err == nil {
			for name, idx := range owned {
				if _, ok := wanted[name]; !ok {
					if err := datapath.RemoveVLANLink(name, idx); err != nil {
						log.Error("remove stale VLAN link", "providerNetwork", name, "err", err)
					}
				}
			}
		}

		ready := map[string]bool{}
		for _, w := range want {
			l, err := mgr.EnsureVLANLink(w.name, w.iface, w.vid, w.mtu)
			if err == nil {
				err = mgr.ProgramVLANNet(w.net, l, l.MTU)
			}
			if err != nil {
				if failing[w.name] != err.Error() {
					failing[w.name] = err.Error()
					log.Error("realize VLAN network", "providerNetwork", w.name, "interface", w.iface, "vlanID", w.vid, "err", err)
				}
				continue
			}
			delete(failing, w.name)
			if err := mgr.EnsureVPCCounter(w.net); err != nil {
				log.Warn("seed vpc counter", "net", w.net, "err", err)
			}
			// Anti-spoofing drops count here (docs/vlan-vpc.md §5.8); the
			// security-group watcher seeds only grouped nets.
			if err := mgr.EnsureSGDrop(w.net); err != nil {
				log.Warn("seed sg_drops", "net", w.net, "err", err)
			}
			n, err := datapath.SyncVLANPorts(w.net, l.Ifindex)
			if err != nil {
				log.Error("sync VLAN ports", "providerNetwork", w.name, "err", err)
			}
			if dropped, err := datapath.SyncVLANFlood(w.net); err != nil {
				log.Error("sync VLAN broadcast list", "providerNetwork", w.name, "err", err)
			} else if dropped > 0 {
				log.Warn("more VLAN Ports on this node than the broadcast bound; the excess gets no broadcast",
					"providerNetwork", w.name, "bound", datapath.VLANFloodMax, "excess", dropped)
			}
			if _, was := realized[w.name]; !was {
				log.Info("VLAN network realized", "providerNetwork", w.name, "link", l.Name,
					"net", w.net, "shared", l.Shared, "ports", n)
			}
			realized[w.name] = vlanRealized{net: w.net, link: l}
			ready[w.name] = true
		}
		for name := range failing {
			if _, ok := wanted[name]; !ok {
				delete(failing, name)
			}
		}

		if patch := vlanLabelPatch(node.Labels, ready); patch != nil {
			if _, err := client.CoreV1().Nodes().Patch(ctx, nodeName, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
				log.Error("label node with realized provider networks", "err", err)
			}
		}
	}

	selfFactory.Start(ctx.Done())
	go func() {
		if !cache.WaitForCacheSync(ctx.Done(), pns.Informer().HasSynced, vpcs.Informer().HasSynced, self.Informer().HasSynced) {
			return
		}
		// A periodic pass repairs what no event announces: a parent link
		// that appeared late, a subinterface someone deleted.
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		reconcile()
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
				reconcile()
			case <-tick.C:
				reconcile()
			}
		}
	}()
	return nil
}
