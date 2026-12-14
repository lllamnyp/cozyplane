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
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"

	current "github.com/containernetworking/cni/pkg/types/100"
)

func TestParseNetworkSelections(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  []networkSelection
		err   string
	}{
		{name: "empty", value: "  "},
		{
			name:  "short form",
			value: "blue, other/red@pod1a2b3c4d5e6, green@data",
			want: []networkSelection{
				{Name: "blue", Namespace: "tenant", Interface: "net1"},
				{Name: "red", Namespace: "other", Interface: "pod1a2b3c4d5e6"},
				{Name: "green", Namespace: "tenant", Interface: "data"},
			},
		},
		{
			// What KubeVirt v1.9 writes on a virt-launcher pod.
			name:  "json from kubevirt",
			value: `[{"name":"virtualprivatecloud-blue","namespace":"tenant","interface":"pod16477688c0e"},{"name":"red","interface":"podb1f51a511f1","mac":"02:00:00:00:00:01"}]`,
			want: []networkSelection{
				{Name: "virtualprivatecloud-blue", Namespace: "tenant", Interface: "pod16477688c0e"},
				{Name: "red", Namespace: "tenant", Interface: "podb1f51a511f1", MAC: "02:00:00:00:00:01"},
			},
		},
		{name: "json without interface", value: `[{"name":"a"},{"name":"b"}]`, want: []networkSelection{
			{Name: "a", Namespace: "tenant", Interface: "net1"},
			{Name: "b", Namespace: "tenant", Interface: "net2"},
		}},
		{name: "broken json", value: `[{"name":`, err: "parse k8s.v1.cni.cncf.io/networks"},
		{name: "no name", value: `[{"namespace":"x"}]`, err: "names no network"},
		{name: "eth0 is taken", value: "blue@eth0", err: "requested twice"},
		{name: "duplicate interface", value: "a@x,b@x", err: "requested twice"},
		{name: "interface too long", value: "a@abcdefghijklmnop", err: "not a usable interface name"},
		{name: "ips are refused", value: `[{"name":"a","ips":["10.0.0.5/24"]}]`, err: "pin one through a PortClaim"},
		{name: "bad mac", value: `[{"name":"a","mac":"zz"}]`, err: "network tenant/a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseNetworkSelections(tc.value, "tenant")
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want one containing %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestVPCOfNAD(t *testing.T) {
	cases := []struct {
		name, config, want, err string
	}{
		{name: "plugin config", config: `{"cniVersion":"1.0.0","type":"cozyplane","vpc":"blue"}`, want: "blue"},
		{name: "config list", config: `{"cniVersion":"1.0.0","plugins":[{"type":"cozyplane","vpc":"owner/blue"}]}`, want: "owner/blue"},
		{name: "foreign plugin", config: `{"type":"macvlan","master":"eth1"}`, err: `for plugin "macvlan"`},
		{name: "no vpc", config: `{"type":"cozyplane"}`, err: "names no vpc"},
		{name: "not json", config: `nope`, err: "parse spec.config"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := vpcOfNAD("tenant/net", tc.config)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want one containing %q", err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// network-status must carry what KubeVirt reads: the interface name it keys entries by, the primary
// marked default, and each interface's own address and MAC.
func TestNetworkStatusEntries(t *testing.T) {
	fabric := net.ParseIP("10.244.1.7")
	primary := &current.Result{
		Interfaces: []*current.Interface{{Name: "eth0", Mac: "02:aa:00:00:00:01", Sandbox: "/var/run/netns/x"}},
		IPs:        []*current.IPConfig{{Interface: current.Int(0), Address: net.IPNet{IP: fabric, Mask: net.CIDRMask(32, 32)}}},
	}
	vpcIP := net.ParseIP("192.168.10.5")
	secondary := &current.Result{
		Interfaces: []*current.Interface{{Name: "pod16477688c0e", Mac: "02:bb:00:00:00:02", Sandbox: "/var/run/netns/x"}},
		IPs:        []*current.IPConfig{{Interface: current.Int(0), Address: net.IPNet{IP: vpcIP, Mask: net.CIDRMask(32, 32)}}},
	}
	got := []networkStatus{
		statusOf(clusterNetworkName(""), "eth0", primary, true),
		statusOf("tenant/virtualprivatecloud-blue", "pod16477688c0e", secondary, false),
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"name":"cozyplane","interface":"eth0","ips":["10.244.1.7"],"mac":"02:aa:00:00:00:01","default":true,"dns":{}},` +
		`{"name":"tenant/virtualprivatecloud-blue","interface":"pod16477688c0e","ips":["192.168.10.5"],"mac":"02:bb:00:00:00:02","dns":{}}]`
	if string(raw) != want {
		t.Errorf("network-status =\n%s\nwant\n%s", raw, want)
	}
}

func TestMultiNetworkModeDefaultsToNative(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"type":"cozyplane"}`:                           true,
		`{"type":"cozyplane","multiNetwork":"native"}`:   true,
		`{"type":"cozyplane","multiNetwork":"delegate"}`: false,
	} {
		conf, err := loadConf([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got := conf.nativeMultiNetwork(); got != want {
			t.Errorf("%s: native = %v, want %v", raw, got, want)
		}
	}
}
