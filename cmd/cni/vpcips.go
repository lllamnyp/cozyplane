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

// The per-VPC address map (AnnotationVPCIPs): every VPC interface of a pod
// records its address there, keyed by the VPC, so a consumer that has to pick
// one interface (a floating IP for a VM's second NIC) reads the address
// instead of guessing it.

import (
	"context"
	"encoding/json"
	"net"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// vpcIPsAttempts bounds the read-modify-write loop: a pod's interfaces are
// attached one after another, so a conflict means some other writer touched
// the pod, and a handful of retries outlasts it.
const vpcIPsAttempts = 5

// vpcRefKey names a VPC the way the pod's sdn.cozystack.io/vpc annotation and
// a network configuration's "vpc" do: "<vpc>" in the pod's namespace,
// "<owner-ns>/<vpc>" otherwise.
func vpcRefKey(vpcNS, vpcName, podNS string) string {
	if vpcNS == "" || vpcNS == podNS {
		return vpcName
	}
	return vpcNS + "/" + vpcName
}

// withVPCIP returns the annotation value cur with key set to ip, or with key
// removed when ip is nil. reset starts from an empty map, dropping entries
// written by anyone but this plugin. An unreadable value is replaced rather
// than preserved, since only the plugin writes it. The empty string means no
// entry is left.
func withVPCIP(cur, key string, ip net.IP, reset bool) string {
	m := map[string]string{}
	if !reset && cur != "" {
		if err := json.Unmarshal([]byte(cur), &m); err != nil {
			m = map[string]string{}
		}
	}
	if ip == nil {
		delete(m, key)
	} else {
		m[key] = ip.String()
	}
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m) // map keys marshal sorted, so equal maps give equal strings
	if err != nil {
		return ""
	}
	return string(b)
}

// stampVPCIPs records ip as the pod's address in the VPC named by key, or
// forgets the entry when ip is nil. set holds further annotations to write in
// the same patch (the primary interface's vpc-ip and vpc-mac), so a reader
// never sees the primary address in one annotation and not yet in the other.
//
// The map is shared by all of the pod's interfaces, so the patch carries the
// resourceVersion it was computed from and is retried on conflict, instead of
// overwriting an entry another interface wrote in between. A pod that is gone
// has nothing left to record.
func stampVPCIPs(ctx context.Context, core kubernetes.Interface, podNS, podName, key string, ip net.IP, reset bool, set map[string]string) error {
	pods := core.CoreV1().Pods(podNS)
	var err error
	for range vpcIPsAttempts {
		pod, gerr := pods.Get(ctx, podName, metav1.GetOptions{})
		if apierrors.IsNotFound(gerr) {
			return nil
		}
		if gerr != nil {
			return gerr
		}
		cur, had := pod.Annotations[sdnv1alpha1.AnnotationVPCIPs]
		next := withVPCIP(cur, key, ip, reset)
		annotations := map[string]any{}
		for k, v := range set {
			if pod.Annotations[k] != v {
				annotations[k] = v
			}
		}
		switch {
		case next == "" && had:
			annotations[sdnv1alpha1.AnnotationVPCIPs] = nil
		case next != "" && next != cur:
			annotations[sdnv1alpha1.AnnotationVPCIPs] = next
		}
		if len(annotations) == 0 {
			return nil
		}
		patch, merr := json.Marshal(map[string]any{"metadata": map[string]any{
			"resourceVersion": pod.ResourceVersion,
			"annotations":     annotations,
		}})
		if merr != nil {
			return merr
		}
		_, err = pods.Patch(ctx, podName, k8stypes.MergePatchType, patch, metav1.PatchOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return err
		}
	}
	return err
}
