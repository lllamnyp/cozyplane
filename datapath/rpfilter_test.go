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
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// withProcSys points procSysRoot at a temp tree holding
// net/ipv4/conf/<dev>/rp_filter for each entry, formatted as procfs prints it.
func withProcSys(t *testing.T, rpFilter map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for dev, val := range rpFilter {
		dir := filepath.Join(root, "net/ipv4/conf", dev)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "rp_filter"), []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prev := procSysRoot
	procSysRoot = root
	t.Cleanup(func() { procSysRoot = prev })
	return root
}

func rpFilterOf(t *testing.T, root, dev string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "net/ipv4/conf", dev, "rp_filter"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A host that rewrote rp_filter on cozyplane's devices gets 0 back; the
// host's own interfaces and the default template are left as they are.
func TestReassertRPFilter(t *testing.T) {
	root := withProcSys(t, map[string]string{
		"all":            "2",
		"default":        "2",
		GeneveDevice:     "2",
		"cph0123456789a": "1",
		"cpg0123456789a": "2",
		"cph11111111111": "0",
		"eth0":           "2",
	})
	untouched := filepath.Join(root, "net/ipv4/conf/cph11111111111/rp_filter")
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(untouched, past, past); err != nil {
		t.Fatal(err)
	}

	fixed, err := reassertRPFilter()
	if err != nil {
		t.Fatalf("reassertRPFilter: %v", err)
	}
	slices.Sort(fixed)
	want := []string{"all", "cpg0123456789a", "cph0123456789a", GeneveDevice}
	slices.Sort(want)
	if !slices.Equal(fixed, want) {
		t.Errorf("fixed %v, want %v", fixed, want)
	}
	for _, dev := range want {
		if got := rpFilterOf(t, root, dev); got != "0" {
			t.Errorf("%s rp_filter = %q, want 0", dev, got)
		}
	}
	for _, dev := range []string{"default", "eth0"} {
		if got := rpFilterOf(t, root, dev); got != "2\n" {
			t.Errorf("%s rp_filter = %q, want it left at 2", dev, got)
		}
	}
	if fi, err := os.Stat(untouched); err != nil {
		t.Fatal(err)
	} else if !fi.ModTime().Equal(past) {
		t.Errorf("a device already at 0 was rewritten")
	}
}

// A device that cannot be read is reported, and the devices after it are
// still fixed.
func TestReassertRPFilterKeepsGoingAfterAnError(t *testing.T) {
	root := withProcSys(t, map[string]string{"cph0123456789a": "2"})
	// A directory in place of the file fails the read with something other
	// than ErrNotExist; cpg sorts before cph, so the failure comes first.
	if err := os.MkdirAll(filepath.Join(root, "net/ipv4/conf/cpg0123456789a/rp_filter"), 0o755); err != nil {
		t.Fatal(err)
	}

	fixed, err := reassertRPFilter()
	if err == nil {
		t.Error("want an error for the unreadable device")
	}
	if !slices.Equal(fixed, []string{"cph0123456789a"}) {
		t.Errorf("fixed %v, want [cph0123456789a]", fixed)
	}
	if got := rpFilterOf(t, root, "cph0123456789a"); got != "0" {
		t.Errorf("cph0123456789a rp_filter = %q, want 0", got)
	}
}

// Neither a Geneve device that does not exist yet nor a veth that vanished
// between the directory listing and the read is an error.
func TestReassertRPFilterMissingDevice(t *testing.T) {
	root := withProcSys(t, map[string]string{"all": "0"})
	if err := os.MkdirAll(filepath.Join(root, "net/ipv4/conf/cph22222222222"), 0o755); err != nil {
		t.Fatal(err)
	}

	fixed, err := reassertRPFilter()
	if err != nil || len(fixed) != 0 {
		t.Errorf("got %v, %v; want nothing fixed and no error", fixed, err)
	}
}
