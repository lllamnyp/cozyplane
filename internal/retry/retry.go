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

// Package retry repeats a startup step until it succeeds, so a component
// waits out an unreachable apiserver or cluster DNS instead of exiting.
package retry

import (
	"context"
	"errors"
	"math"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
)

// Backoff paces Until: 1s doubling to a 30s cap.
var Backoff = wait.Backoff{Duration: time.Second, Factor: 2, Cap: 30 * time.Second, Steps: math.MaxInt32}

// Until calls fn until it returns nil, passing each error to logf and sleeping per backoff; it fails only when ctx ends.
func Until(ctx context.Context, backoff wait.Backoff, fn func(context.Context) error, logf func(error)) error {
	for {
		err := fn(ctx)
		if err == nil {
			return nil
		}
		logf(err)
		t := time.NewTimer(backoff.Step())
		select {
		case <-ctx.Done():
			t.Stop()
			return errors.Join(ctx.Err(), err)
		case <-t.C:
		}
	}
}

// GetNode gets the named Node, retrying every failure until it succeeds or ctx ends.
func GetNode(ctx context.Context, kube kubernetes.Interface, name string, backoff wait.Backoff, logf func(error)) (*corev1.Node, error) {
	var node *corev1.Node
	err := Until(ctx, backoff, func(ctx context.Context) error {
		n, err := kube.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		node = n
		return err
	}, logf)
	return node, err
}
