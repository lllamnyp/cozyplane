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

package responder

import (
	"net/http"
	"net/http/httptest"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func TestPortByFabricIPReturnsThePrimaryInterface(t *testing.T) {
	const addr, uid = "10.244.2.13", "multi"
	port := func(name, vpc, iface string) *sdnv1alpha1.Port {
		p := &sdnv1alpha1.Port{ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{sdnv1alpha1.LabelPodUID: uid},
		}}
		p.Spec.VPCRef = sdnv1alpha1.VPCRef{Namespace: "team-a", Name: vpc}
		if iface != "" {
			p.Labels[sdnv1alpha1.LabelPodInterface] = iface
		}
		return p
	}
	ports := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		podUIDIndex: func(obj any) ([]string, error) {
			return []string{obj.(*sdnv1alpha1.Port).Labels[sdnv1alpha1.LabelPodUID]}, nil
		},
	})
	fips := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		fabricIPIndex: func(obj any) ([]string, error) {
			return []string{obj.(*localv1alpha1.FabricIP).Spec.Address}, nil
		},
	})
	if err := fips.Add(&localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{Name: localv1alpha1.FabricIPName(addr)},
		Spec:       localv1alpha1.FabricIPSpec{Address: addr, PodUID: uid},
	}); err != nil {
		t.Fatal(err)
	}
	s := &informerState{ports: ports, fips: fips}

	for _, p := range []*sdnv1alpha1.Port{port("v200.10.0.1.5", "b", "net1"), port("v300.10.0.2.5", "c", "net2")} {
		if err := ports.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.PortByFabricIP(addr); got != nil {
		t.Fatalf("with only secondary interfaces: got the Port of VPC %q, want none", got.Spec.VPCRef.Name)
	}

	if err := ports.Add(port("v100.10.0.0.5", "a", "")); err != nil {
		t.Fatal(err)
	}
	if got := s.PortByFabricIP(addr); got == nil || got.Spec.VPCRef.Name != "a" {
		t.Fatalf("PortByFabricIP = %v, want the Port of the primary interface in VPC a", got)
	}
}

func TestTenantAPIAbsent(t *testing.T) {
	for status, want := range map[int]struct{ absent, fails bool }{
		http.StatusOK:                  {false, false},
		http.StatusNotFound:            {true, false},
		http.StatusServiceUnavailable:  {false, true}, // its API server is down, which says nothing about VPCs
		http.StatusForbidden:           {false, true},
		http.StatusInternalServerError: {false, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/apis/sdn.cozystack.io/v1alpha1" {
				t.Errorf("asked for %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"sdn.cozystack.io/v1alpha1","resources":[]}`))
		}))
		absent, err := TenantAPIAbsent(&rest.Config{Host: srv.URL})
		srv.Close()
		if absent != want.absent || (err != nil) != want.fails {
			t.Errorf("%d: absent %v, error %v; want %+v", status, absent, err, want)
		}
	}
}
