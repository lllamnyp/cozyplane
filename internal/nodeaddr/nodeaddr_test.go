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

package nodeaddr

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestInternal(t *testing.T) {
	in, ex := corev1.NodeInternalIP, corev1.NodeExternalIP
	for name, c := range map[string]struct {
		addrs  []corev1.NodeAddress
		v4, v6 string
	}{
		"external address of the other family": {[]corev1.NodeAddress{{Type: ex, Address: "2001:db8::5"}, {Type: in, Address: "10.0.0.1"}}, "10.0.0.1", ""},
		"dual stack":                           {[]corev1.NodeAddress{{Type: in, Address: "10.0.0.1"}, {Type: in, Address: "fd00::1"}}, "10.0.0.1", "fd00::1"},
		"first of several":                     {[]corev1.NodeAddress{{Type: in, Address: "10.0.0.1"}, {Type: in, Address: "10.0.0.2"}}, "10.0.0.1", ""},
		"only external":                        {[]corev1.NodeAddress{{Type: ex, Address: "192.0.2.1"}}, "", ""},
	} {
		node := &corev1.Node{Status: corev1.NodeStatus{Addresses: c.addrs}}
		if v4, v6 := InternalV4(node), InternalV6(node); v4 != c.v4 || v6 != c.v6 {
			t.Errorf("%s: got %q, %q; want %q, %q", name, v4, v6, c.v4, c.v6)
		}
	}
}
