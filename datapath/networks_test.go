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

package datapath

import (
	"os"
	"reflect"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

func networksOf(t *testing.T, m *Manager) map[overlayLpmKey]uint32 {
	t.Helper()
	out := map[overlayLpmKey]uint32{}
	var k overlayLpmKey
	var v uint32
	it := m.objs.Networks.Iterate()
	for it.Next(&k, &v) {
		out[k] = v
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func networksManager(t *testing.T) *Manager {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a map")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("remove memlock: %v", err)
	}
	mp, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: 24, ValueSize: 4, MaxEntries: 64, Flags: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mp.Close() })
	m := &Manager{}
	m.objs.Networks = mp
	return m
}

func networksKey(t *testing.T, scope uint32, cidr string) overlayLpmKey {
	t.Helper()
	k, err := lpmKey(scope, cidr)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The own and the peer sync run at the same time and meet at one key when a leftover
// has the other's scope and range: neither may delete what the other wrote.
func TestSyncNetworksConcurrent(t *testing.T) {
	m := networksManager(t)
	k := networksKey(t, 100, "10.0.0.0/16")
	for _, tc := range []struct {
		name           string
		leftover, want uint32
		own            []OwnNet
		peers          []PeerNet
	}{
		{"a peer range over an own leftover", 100, 101, nil, []PeerNet{{Scope: 100, CIDR: "10.0.0.0/16", Net: 101}}},
		{"an own range over a peer leftover", 101, 100, []OwnNet{{100, "10.0.0.0/16"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 20000 {
				if err := m.objs.Networks.Put(k, tc.leftover); err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				wg.Go(func() { _, _, _ = m.SyncOwnNetworks(tc.own) })
				wg.Go(func() { _ = m.SyncPeerNetworks(tc.peers) })
				wg.Wait()
				var got uint32
				if err := m.objs.Networks.Lookup(k, &got); err != nil || got != tc.want {
					t.Fatalf("round %d: %d, %v; want %d", i, got, err, tc.want)
				}
			}
		})
	}
}

// A range the kernel refuses costs only its own VPC.
func TestSyncNetworksBadRange(t *testing.T) {
	m := networksManager(t)
	own := []OwnNet{{100, "::ffff:10.0.0.0/104"}}
	for vni := uint32(101); vni < 130; vni++ {
		own = append(own, OwnNet{vni, "10.0.0.0/16"})
	}
	added, _, err := m.SyncOwnNetworks(own)
	if err == nil || added != len(own)-1 || len(networksOf(t, m)) != len(own)-1 {
		t.Errorf("added %d of %d, %v; want an error and all but one", added, len(own), err)
	}
}

// Own ranges follow the VPCs that exist, a deleted VPC's included, and never touch
// peer entries; peer entries never touch own ranges.
func TestSyncNetworks(t *testing.T) {
	m := networksManager(t)
	mp := m.objs.Networks
	key := func(scope uint32, cidr string) overlayLpmKey { return networksKey(t, scope, cidr) }
	// Left by a deleted VPC whose number VPC 100 now has.
	if err := mp.Put(key(100, "10.0.0.0/8"), uint32(100)); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncPeerNetworks([]PeerNet{{Scope: 100, CIDR: "10.94.0.0/16", Net: 101}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		own            []OwnNet
		added, removed int
	}{
		{"a reused number", []OwnNet{{100, "10.92.0.0/24"}, {101, "10.94.0.0/16"}, {102, "fd00:92::/64"}}, 3, 1},
		{"no change", []OwnNet{{100, "10.92.0.0/24"}, {101, "10.94.0.0/16"}, {102, "fd00:92::/64"}}, 0, 0},
		{"a changed range", []OwnNet{{100, "10.93.0.0/24"}, {101, "10.94.0.0/16"}, {102, "fd00:92::/64"}}, 1, 1},
		{"deleted VPCs", []OwnNet{{101, "10.94.0.0/16"}}, 0, 2},
	} {
		added, removed, err := m.SyncOwnNetworks(tc.own)
		if err != nil || added != tc.added || removed != tc.removed {
			t.Errorf("%s: added %d, removed %d, %v; want %d, %d", tc.name, added, removed, err, tc.added, tc.removed)
		}
		want := map[overlayLpmKey]uint32{key(100, "10.94.0.0/16"): 101}
		for _, o := range tc.own {
			want[key(o.VNI, o.CIDR)] = o.VNI
		}
		if got := networksOf(t, m); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: map = %v, want %v", tc.name, got, want)
		}
	}
	if err := m.SyncPeerNetworks(nil); err != nil {
		t.Fatal(err)
	}
	if got, want := networksOf(t, m), map[overlayLpmKey]uint32{key(101, "10.94.0.0/16"): 101}; !reflect.DeepEqual(got, want) {
		t.Errorf("without peerings: map = %v, want %v", got, want)
	}
}
