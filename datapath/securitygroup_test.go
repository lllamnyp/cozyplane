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
	"net"
	"testing"
)

func cidr(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// A v4 range sits behind the NAT64 /96, so it never covers a v6 address; the
// v6 all-addresses range covers both families.
func TestSGCidrKeyPrefix(t *testing.T) {
	for _, tc := range []struct {
		cidr string
		want uint32
	}{
		{"0.0.0.0/0", sgCidrFixed + 96},
		{"10.0.0.0/24", sgCidrFixed + 96 + 24},
		{"203.0.113.7/32", sgCidrFixed + 128},
		{"::/0", sgCidrFixed},
		{"fd00::/64", sgCidrFixed + 64},
	} {
		k, err := sgCidrKey(SGCidr{Net: 101, Group: 300, Proto: 6, Port: 443, CIDR: cidr(tc.cidr)})
		if err != nil {
			t.Fatalf("%s: %v", tc.cidr, err)
		}
		if k.Prefixlen != tc.want {
			t.Errorf("%s: prefixlen %d, want %d", tc.cidr, k.Prefixlen, tc.want)
		}
		if k.Net != 101 || k.Group != 300 || k.Proto != 6 || k.Port != htons(443) {
			t.Errorf("%s: fixed part %+v", tc.cidr, k)
		}
	}
}

// A v4 range and the same bytes of a NAT64 v6 range are one key: the address is
// stored once, in NAT64 form.
func TestSGCidrKeyNAT64(t *testing.T) {
	v4, err := sgCidrKey(SGCidr{Net: 1, Group: 1, CIDR: cidr("10.1.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	v6, err := sgCidrKey(SGCidr{Net: 1, Group: 1, CIDR: cidr("64:ff9b::a01:200/120")})
	if err != nil {
		t.Fatal(err)
	}
	if v4 != v6 {
		t.Errorf("v4 key %+v != NAT64 key %+v", v4, v6)
	}
}
