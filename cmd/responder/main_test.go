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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func newIndexer(t *testing.T, ix cache.Indexers, objs ...any) cache.Indexer {
	t.Helper()
	i := cache.NewIndexer(cache.MetaNamespaceKeyFunc, ix)
	for _, o := range objs {
		if err := i.Add(o); err != nil {
			t.Fatal(err)
		}
	}
	return i
}

func TestFabricIPFor(t *testing.T) {
	vpc := &sdnv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "a"},
		Status:     sdnv1alpha1.VPCStatus{VNI: 100},
	}
	port := func(vni int32, vpcName, ip, uid, iface string) *sdnv1alpha1.Port {
		p := &sdnv1alpha1.Port{ObjectMeta: metav1.ObjectMeta{Name: sdn.PortName(vni, ip), Labels: map[string]string{}}}
		p.Spec.VPCRef = sdnv1alpha1.VPCRef{Namespace: "team-a", Name: vpcName}
		p.Spec.IP = ip
		if uid != "" {
			p.Labels[sdnv1alpha1.LabelPodUID] = uid
		}
		if iface != "" {
			p.Labels[sdnv1alpha1.LabelPodInterface] = iface
		}
		return p
	}
	fip := func(addr, uid string) *localv1alpha1.FabricIP {
		return &localv1alpha1.FabricIP{
			ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName(addr)},
			Spec:       localv1alpha1.FabricIPSpec{Address: addr, PodUID: uid},
		}
	}
	s := &informerState{
		ports: newIndexer(t, cache.Indexers{podUIDIndex: portPodUID},
			port(100, "a", "10.0.0.53", "dns", ""),
			port(200, "b", "10.0.0.53", "other", ""), // same address, another VPC
			port(200, "b", "10.0.0.54", "other2", ""),
			port(100, "a", "fd00::53", "dns6", ""),
			port(100, "a", "10.0.0.60", "", ""), // a stopped VM's
			port(100, "a", "10.0.0.61", "multi", "net1"),
			port(200, "b", "10.0.1.5", "multi", ""),
		),
		fips: newIndexer(t, cache.Indexers{
			podUIDIndex:   fabricIPPodUID,
			fabricIPIndex: func(obj any) ([]string, error) { return []string{obj.(*localv1alpha1.FabricIP).Spec.Address}, nil },
		},
			fip("fd00:244::9", "dns"), fip("10.244.2.9", "dns"), // dual-stack
			fip("10.244.2.10", "other"), fip("10.244.2.11", "other2"),
			fip("10.244.2.12", "dns6"),
			fip("10.244.2.13", "multi"),
			fip("10.244.2.14", ""),
		),
	}
	for ip, want := range map[string]string{
		"10.0.0.53": "10.244.2.9",
		"10.0.0.54": "", // only another VPC has it
		"fd00::53":  "", // no fabric address of its family
		"10.0.0.60": "", // no pod
		"10.0.0.61": "", // not the primary interface
		"10.0.0.99": "", // nobody's
	} {
		if got := s.FabricIPFor(vpc, ip); got != want {
			t.Errorf("FabricIPFor(%s) = %q, want %q", ip, got, want)
		}
	}
	// A pod with interfaces in two VPCs queries as its primary one.
	if p := s.PortByFabricIP("10.244.2.13"); p == nil || p.Spec.VPCRef.Name != "b" {
		t.Errorf("PortByFabricIP = %v, want the primary interface's Port", p)
	}
}
