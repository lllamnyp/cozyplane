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
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	localclientset "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/clientset/versioned"
	locallisters "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/listers/localsdn/v1alpha1"
)

// announceTarget is a local veth to listen on for a guest's announcement of an address.
type announceTarget struct {
	ifindex int
	mac     net.HardwareAddr
	ip      net.IP
}

// superviseAnnouncements keeps one listener per target desired returns, re-read every two seconds, and calls fire when a guest announces itself.
func superviseAnnouncements(ctx context.Context, desired func() (map[string]announceTarget, bool),
	fire func(key string, t announceTarget), log *slog.Logger) {
	var mu sync.Mutex
	running := map[string]context.CancelFunc{}

	reconcile := func() {
		want, ok := desired()
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for key, t := range want {
			if _, ok := running[key]; ok {
				continue
			}
			wctx, cancel := context.WithCancel(ctx)
			running[key] = cancel
			log.Info("watching for migrated guest announcement", "target", key, "ip", t.ip.String())
			go func(key string, t announceTarget) {
				err := datapath.WatchGuestAnnounce(wctx, t.ifindex, t.mac, t.ip)
				mu.Lock()
				delete(running, key) // let reconcile restart us if still desired
				mu.Unlock()
				if err == nil {
					fire(key, t)
				}
			}(key, t)
		}
		for key, cancel := range running {
			if _, ok := want[key]; !ok {
				cancel()
				delete(running, key)
			}
		}
	}

	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			reconcile()
		}
	}
}

// claimedFabricTargets maps each PortClaim address held on another node to the local default-network veth that also carries it.
func claimedFabricTargets(fips []*localv1alpha1.FabricIP, veths []datapath.LocalPortVeth, selfName string) map[string]announceTarget {
	elsewhere := map[string]*localv1alpha1.FabricIP{}
	for _, f := range fips {
		if f.Spec.ClaimRef == nil || f.Spec.Node == "" || f.Spec.Node == selfName {
			continue
		}
		if ip := net.ParseIP(f.Spec.Address); ip != nil {
			elsewhere[ip.String()] = f
		}
	}
	out := map[string]announceTarget{}
	for _, v := range veths {
		if v.Net != 0 {
			continue
		}
		for _, ip := range v.IPs {
			if f := elsewhere[ip.String()]; f != nil {
				out[f.Name] = announceTarget{ifindex: v.Ifindex, mac: v.MAC, ip: ip}
			}
		}
	}
	return out
}

// takeClaimedFabricIPs points every FabricIP of the claim that holds name at this node.
func takeClaimedFabricIPs(ctx context.Context, fips locallisters.FabricIPLister, lc localclientset.Interface, name, selfName string) error {
	f, err := fips.Get(name)
	if err != nil {
		return err
	}
	if f.Spec.ClaimRef == nil {
		return fmt.Errorf("fabricip %s no longer belongs to a portclaim", name)
	}
	uid := f.Spec.ClaimRef.UID
	siblings, err := fips.List(labels.SelectorFromSet(labels.Set{localv1alpha1.LabelFabricClaimUID: uid}))
	if err != nil {
		return err
	}
	patch := []byte(fmt.Sprintf(`{"spec":{"node":%q}}`, selfName))
	for _, s := range siblings {
		if s.Spec.ClaimRef == nil || s.Spec.ClaimRef.UID != uid || s.Spec.Node == selfName {
			continue
		}
		if _, err := lc.LocalV1alpha1().FabricIPs().Patch(ctx, s.Name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("take fabricip %s: %w", s.Name, err)
		}
	}
	return nil
}

// watchFabricGuestAnnouncements moves a default-network PortClaim's addresses to this node when its migrated guest announces itself here.
func watchFabricGuestAnnouncements(ctx context.Context, fips locallisters.FabricIPLister, lc localclientset.Interface, selfName string, log *slog.Logger) {
	desired := func() (map[string]announceTarget, bool) {
		veths, err := datapath.ListLocalPortVeths()
		if err != nil {
			log.Error("list local veths for guest-announcement watch", "err", err)
			return nil, false
		}
		all, err := fips.List(labels.Everything())
		if err != nil {
			return nil, false
		}
		return claimedFabricTargets(all, veths, selfName), true
	}
	fire := func(name string, t announceTarget) {
		if err := takeClaimedFabricIPs(ctx, fips, lc, name, selfName); err != nil {
			log.Error("take claimed fabric IPs on guest announcement", "fabricip", name, "err", err)
			return
		}
		log.Info("migration cutover driven by guest announcement", "fabricip", name, "ip", t.ip.String(), "node", selfName)
	}
	superviseAnnouncements(ctx, desired, fire, log)
}
