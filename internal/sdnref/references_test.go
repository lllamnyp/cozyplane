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

package sdnref

import (
	"slices"
	"strings"
	"testing"
)

func TestParseSecurityGroups(t *testing.T) {
	for _, test := range []struct {
		value string
		want  []string
		ok    bool
	}{
		{"", nil, true},
		{"  ", nil, true},
		{"web", []string{"web"}, true},
		{"web, db ,cache", []string{"web", "db", "cache"}, true},
		{strings.TrimSuffix(strings.Repeat("g,", 16), ","), nil, false},
		{"web,,db", nil, false},
		{"web,", nil, false},
		{"web,web", nil, false},
		{"Web", nil, false},
		{strings.Repeat("a,", 16) + "a", nil, false},
		{strings.Repeat("x", 1<<20), nil, false},
	} {
		got, err := ParseSecurityGroups(test.value)
		if (err == nil) != test.ok || !slices.Equal(got, test.want) {
			t.Errorf("%.20q: got %v, %v", test.value, got, err)
		}
		if err != nil && len(err.Error()) > 512 {
			t.Errorf("%.20q: a %d-byte error", test.value, len(err.Error()))
		}
	}
}
