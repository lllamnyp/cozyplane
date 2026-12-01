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
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func TestVPCRefKeyMatchesTheVPCAnnotationSyntax(t *testing.T) {
	for _, c := range []struct{ vpcNS, vpc, podNS, want string }{
		{"team-a", "vpc-a", "team-a", "vpc-a"},
		{"", "vpc-a", "team-a", "vpc-a"},
		{"team-b", "vpc-b", "team-a", "team-b/vpc-b"},
	} {
		if got := vpcRefKey(c.vpcNS, c.vpc, c.podNS); got != c.want {
			t.Errorf("vpcRefKey(%q, %q, %q) = %q, want %q", c.vpcNS, c.vpc, c.podNS, got, c.want)
		}
		ns, name := parseVPCRef(vpcRefKey(c.vpcNS, c.vpc, c.podNS), c.podNS)
		if name != c.vpc || (ns != c.vpcNS && c.vpcNS != "") {
			t.Errorf("key for %s/%s does not parse back as the same VPC: %s/%s", c.vpcNS, c.vpc, ns, name)
		}
	}
}

func decodeVPCIPs(t *testing.T, s string) map[string]string {
	t.Helper()
	m := map[string]string{}
	if s == "" {
		return m
	}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("annotation %q is not a JSON object: %v", s, err)
	}
	return m
}

func TestWithVPCIP(t *testing.T) {
	ip := net.ParseIP("10.1.0.7")
	for _, c := range []struct {
		name  string
		cur   string
		key   string
		ip    net.IP
		reset bool
		want  map[string]string
	}{
		{"first entry", "", "vpc-b", ip, false, map[string]string{"vpc-b": "10.1.0.7"}},
		{"keeps the others", `{"vpc-a":"10.0.0.5"}`, "vpc-b", ip, false, map[string]string{"vpc-a": "10.0.0.5", "vpc-b": "10.1.0.7"}},
		{"replaces its own", `{"vpc-b":"10.1.0.9"}`, "vpc-b", ip, false, map[string]string{"vpc-b": "10.1.0.7"}},
		{"reset drops the rest", `{"vpc-x":"192.0.2.1"}`, "vpc-a", net.ParseIP("10.0.0.5"), true, map[string]string{"vpc-a": "10.0.0.5"}},
		{"removes its own", `{"vpc-a":"10.0.0.5","vpc-b":"10.1.0.7"}`, "vpc-b", nil, false, map[string]string{"vpc-a": "10.0.0.5"}},
		{"garbage is replaced", `not json`, "vpc-b", ip, false, map[string]string{"vpc-b": "10.1.0.7"}},
		{"v6", "", "team-b/vpc-6", net.ParseIP("fd00::7"), false, map[string]string{"team-b/vpc-6": "fd00::7"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := decodeVPCIPs(t, withVPCIP(c.cur, c.key, c.ip, c.reset))
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
		})
	}
	if got := withVPCIP(`{"vpc-b":"10.1.0.7"}`, "vpc-b", nil, false); got != "" {
		t.Errorf("removing the last entry left %q, want no annotation", got)
	}
}

func podWith(annotations map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "launcher", ResourceVersion: "1", Annotations: annotations}}
}

func readPod(t *testing.T, core *k8sfake.Clientset) *corev1.Pod {
	t.Helper()
	pod, err := core.CoreV1().Pods("team-a").Get(t.Context(), "launcher", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get pod: %v", err)
	}
	return pod
}

// The primary interface starts the map and writes vpc-ip and vpc-mac in the same patch; a secondary one adds its
// entry beside it; its DEL removes only its own entry.
func TestStampVPCIPsAcrossThePodsInterfaces(t *testing.T) {
	core := k8sfake.NewClientset(podWith(map[string]string{sdnv1alpha1.AnnotationVPCIPs: `{"forged":"10.9.9.9"}`}))

	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "vpc-a", net.ParseIP("10.0.0.5"), true, map[string]string{
		sdnv1alpha1.AnnotationVPCIP:  "10.0.0.5",
		sdnv1alpha1.AnnotationVPCMAC: "02:00:00:00:00:05",
	}); err != nil {
		t.Fatalf("primary stamp: %v", err)
	}
	pod := readPod(t, core)
	if got := decodeVPCIPs(t, pod.Annotations[sdnv1alpha1.AnnotationVPCIPs]); len(got) != 1 || got["vpc-a"] != "10.0.0.5" {
		t.Fatalf("after the primary ADD the map is %v, want only vpc-a", got)
	}
	if pod.Annotations[sdnv1alpha1.AnnotationVPCIP] != "10.0.0.5" || pod.Annotations[sdnv1alpha1.AnnotationVPCMAC] != "02:00:00:00:00:05" {
		t.Fatalf("vpc-ip/vpc-mac not written with the map: %v", pod.Annotations)
	}

	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "team-b/vpc-b", net.ParseIP("10.1.0.7"), false, nil); err != nil {
		t.Fatalf("secondary stamp: %v", err)
	}
	got := decodeVPCIPs(t, readPod(t, core).Annotations[sdnv1alpha1.AnnotationVPCIPs])
	if len(got) != 2 || got["vpc-a"] != "10.0.0.5" || got["team-b/vpc-b"] != "10.1.0.7" {
		t.Fatalf("after the secondary ADD the map is %v", got)
	}

	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "team-b/vpc-b", nil, false, nil); err != nil {
		t.Fatalf("secondary unstamp: %v", err)
	}
	pod = readPod(t, core)
	got = decodeVPCIPs(t, pod.Annotations[sdnv1alpha1.AnnotationVPCIPs])
	if len(got) != 1 || got["vpc-a"] != "10.0.0.5" {
		t.Fatalf("after the secondary DEL the map is %v, want only vpc-a", got)
	}
	if pod.Annotations[sdnv1alpha1.AnnotationVPCIP] != "10.0.0.5" {
		t.Fatal("the secondary DEL touched the primary address")
	}
}

func TestStampVPCIPsDropsTheAnnotationWhenEmpty(t *testing.T) {
	core := k8sfake.NewClientset(podWith(map[string]string{sdnv1alpha1.AnnotationVPCIPs: `{"vpc-b":"10.1.0.7"}`}))
	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "vpc-b", nil, false, nil); err != nil {
		t.Fatalf("unstamp: %v", err)
	}
	if v, ok := readPod(t, core).Annotations[sdnv1alpha1.AnnotationVPCIPs]; ok {
		t.Fatalf("annotation left as %q", v)
	}
}

// The map is shared between interfaces: a patch computed from a stale read must not overwrite another writer's
// entry, so it carries the resourceVersion and a conflict is retried from a fresh read.
func TestStampVPCIPsRetriesOnConflict(t *testing.T) {
	core := k8sfake.NewClientset(podWith(nil))
	conflicts := 1
	var patches []string
	core.PrependReactor("patch", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p := a.(k8stesting.PatchAction).GetPatch()
		patches = append(patches, string(p))
		if conflicts > 0 {
			conflicts--
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, "launcher", nil)
		}
		return false, nil, nil
	})
	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "vpc-b", net.ParseIP("10.1.0.7"), false, nil); err != nil {
		t.Fatalf("stamp: %v", err)
	}
	if len(patches) != 2 {
		t.Fatalf("sent %d patches, want a retry after the conflict", len(patches))
	}
	var body struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(patches[0]), &body); err != nil || body.Metadata.ResourceVersion == "" {
		t.Fatalf("patch %s carries no resourceVersion precondition", patches[0])
	}
	if got := decodeVPCIPs(t, readPod(t, core).Annotations[sdnv1alpha1.AnnotationVPCIPs]); got["vpc-b"] != "10.1.0.7" {
		t.Fatalf("map after the retry is %v", got)
	}
}

func TestStampVPCIPsSkipsAnUnchangedPod(t *testing.T) {
	core := k8sfake.NewClientset(podWith(map[string]string{sdnv1alpha1.AnnotationVPCIPs: `{"vpc-b":"10.1.0.7"}`}))
	patched := false
	core.PrependReactor("patch", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		patched = true
		return false, nil, nil
	})
	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "vpc-b", net.ParseIP("10.1.0.7"), false, nil); err != nil {
		t.Fatalf("stamp: %v", err)
	}
	if patched {
		t.Error("a sandbox re-ADD with the same address patched the pod again")
	}
}

// DEL runs while the pod is being deleted: a pod that is already gone is not an error.
func TestStampVPCIPsIgnoresAMissingPod(t *testing.T) {
	core := k8sfake.NewClientset()
	if err := stampVPCIPs(t.Context(), core, "team-a", "launcher", "vpc-b", nil, false, nil); err != nil {
		t.Fatalf("stamp on a missing pod: %v", err)
	}
}
