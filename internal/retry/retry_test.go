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

package retry

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var fast = wait.Backoff{Duration: time.Millisecond, Factor: 2, Cap: 4 * time.Millisecond, Steps: 100}

// GetNode keeps retrying past the backoff cap while the apiserver is unreachable, instead of failing the caller.
func TestGetNodeRetriesUntilReachable(t *testing.T) {
	kube := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}})
	failures := 10
	kube.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failures > 0 {
			failures--
			return true, nil, errors.New("dial tcp: lookup api.example.org: no such host")
		}
		return false, nil, nil
	})
	var logged int
	n, err := GetNode(context.Background(), kube, "n1", fast, func(error) { logged++ })
	if err != nil {
		t.Fatal(err)
	}
	if n.Name != "n1" || logged != 10 {
		t.Fatalf("node %q after %d logged failures", n.Name, logged)
	}
}

// Until gives up only when its context ends, returning the last error with it.
func TestUntilStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	last := errors.New("still unreachable")
	err := Until(ctx, fast, func(context.Context) error { return last }, func(error) {})
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, last) {
		t.Fatalf("got %v", err)
	}
}
