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

// Package nodeaddr picks the node addresses that the agent programs into the datapath and cozyplane-dns listens on.
package nodeaddr

import (
	"net"

	corev1 "k8s.io/api/core/v1"
)

// InternalV4 returns the node's first IPv4 InternalIP, or "".
func InternalV4(node *corev1.Node) string { return internal(node, true) }

// InternalV6 returns the node's first IPv6 InternalIP, or "".
func InternalV6(node *corev1.Node) string { return internal(node, false) }

func internal(node *corev1.Node, v4 bool) string {
	for _, a := range node.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		if ip := net.ParseIP(a.Address); ip != nil && (ip.To4() != nil) == v4 {
			return a.Address
		}
	}
	return ""
}
