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

import "testing"

func TestSecondaryVethNames(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	seen := map[string]bool{}
	for i := range MaxSecondaryVeths {
		name := SecondaryVethName(id, i)
		if len(name) > 15 {
			t.Errorf("%q exceeds the kernel's interface name length", name)
		}
		if !isPortVeth(name) {
			t.Errorf("%q is not recognized as a cozyplane host veth", name)
		}
		if seen[name] {
			t.Errorf("%q names two interfaces", name)
		}
		seen[name] = true
	}
	if SecondaryVethName("012345678Xabcdef", 0) == SecondaryVethName(id, 0) {
		t.Error("two sandboxes share a secondary host veth name")
	}
}
