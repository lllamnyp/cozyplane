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

package sdn

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

func kubeAPIService() *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.1",
			Ports:     []corev1.ServicePort{{Name: "https", Protocol: corev1.ProtocolTCP, Port: 443}},
		},
	}
}

func kubeAPISlice(name string, family discoveryv1.AddressType, addrs ...string) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: name,
			Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
		},
		AddressType: family,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("https"), Port: ptr.To[int32](6443)}},
		Endpoints:   []discoveryv1.Endpoint{{Addresses: addrs}},
	}
}

func kubeAPIOffer() *sdnv1alpha1.EndpointService {
	return &sdnv1alpha1.EndpointService{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-apiserver"},
		Spec: sdnv1alpha1.EndpointServiceSpec{
			ServiceRef: sdnv1alpha1.ServiceRef{Namespace: "default", Name: "kubernetes"},
		},
	}
}

func vpcEndpoint(ns, name, vpc, offer string) *sdnv1alpha1.VPCEndpoint {
	return &sdnv1alpha1.VPCEndpoint{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 1},
		Spec: sdnv1alpha1.VPCEndpointSpec{
			VPCRef:              sdnv1alpha1.LocalVPCRef{Name: vpc},
			EndpointServiceName: offer,
		},
	}
}

func endpointClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(svcScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&sdnv1alpha1.ServiceVIP{}, &sdnv1alpha1.VPCEndpoint{}).
		Build()
}

func reconcileEndpoint(t *testing.T, c client.Client, ns, name string) *sdnv1alpha1.VPCEndpoint {
	t.Helper()
	key := types.NamespacedName{Namespace: ns, Name: name}
	if _, err := (&VPCEndpointReconciler{Client: c}).Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	ep := &sdnv1alpha1.VPCEndpoint{}
	if err := c.Get(context.Background(), key, ep); err != nil {
		return nil
	}
	return ep
}

func readyReason(ep *sdnv1alpha1.VPCEndpoint) string {
	if c := meta.FindStatusCondition(ep.Status.Conditions, sdnv1alpha1.VPCEndpointConditionReady); c != nil {
		return c.Reason
	}
	return ""
}

func TestVPCEndpointMaterializes(t *testing.T) {
	c := endpointClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		kubeAPIService(), kubeAPIOffer(),
		kubeAPISlice("kubernetes", discoveryv1.AddressTypeIPv4, "192.0.2.11", "192.0.2.10"),
		kubeAPISlice("kubernetes-v6", discoveryv1.AddressTypeIPv6, "2001:db8::10"),
		vpcEndpoint("team-a", "api", "vpc-a", "kube-apiserver"),
	)
	ep := reconcileEndpoint(t, c, "team-a", "api")
	if ep.Status.IP != "10.0.0.254" || readyReason(ep) != sdnv1alpha1.VPCEndpointReasonReady {
		t.Fatalf("status = %q / %q, want 10.0.0.254 / Ready", ep.Status.IP, readyReason(ep))
	}

	vips := vipsInVPC(t, c, "team-a", "vpc-a")
	if len(vips) != 1 {
		t.Fatalf("want 1 ServiceVIP, got %d", len(vips))
	}
	v := vips[0]
	if v.Spec.EndpointRef == nil || *v.Spec.EndpointRef != (sdnv1alpha1.VPCEndpointRef{Namespace: "team-a", Name: "api"}) {
		t.Fatalf("endpointRef = %v", v.Spec.EndpointRef)
	}
	if v.Spec.ServiceRef != (sdnv1alpha1.ServiceRef{Namespace: "default", Name: "kubernetes"}) {
		t.Fatalf("serviceRef = %v", v.Spec.ServiceRef)
	}
	if v.Labels[sdnv1alpha1.LabelServiceName] != "" {
		t.Fatal("an endpoint VIP must not carry the Service labels the ServiceVIP controller reaps by")
	}
	want := []sdnv1alpha1.VIPBackend{
		{IP: "192.0.2.10", Ports: []sdnv1alpha1.VIPBackendPort{{Protocol: "TCP", Port: 443, TargetPort: 6443}}},
		{IP: "192.0.2.11", Ports: []sdnv1alpha1.VIPBackendPort{{Protocol: "TCP", Port: 443, TargetPort: 6443}}},
	}
	if len(v.Status.Backends) != 2 || !backendEqual(v.Status.Backends[0], want[0]) || !backendEqual(v.Status.Backends[1], want[1]) {
		t.Fatalf("backends = %+v, want the v4 endpoints with their target port", v.Status.Backends)
	}

	// A second reconcile keeps the address.
	if again := reconcileEndpoint(t, c, "team-a", "api"); again.Status.IP != "10.0.0.254" {
		t.Fatalf("address changed to %q", again.Status.IP)
	}
}

func TestVPCEndpointSurvivesServiceVIPReconcile(t *testing.T) {
	c := endpointClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		kubeAPIService(), kubeAPIOffer(),
		kubeAPISlice("kubernetes", discoveryv1.AddressTypeIPv4, "192.0.2.10"),
		vpcEndpoint("team-a", "api", "vpc-a", "kube-apiserver"),
	)
	reconcileEndpoint(t, c, "team-a", "api")
	// The offered Service is not attached to any VPC: its own reconcile detaches.
	reconcileSVC(t, c, "default", "kubernetes")
	if n := len(vipsInVPC(t, c, "team-a", "vpc-a")); n != 1 {
		t.Fatalf("the ServiceVIP controller removed the endpoint's VIP (%d left)", n)
	}
}

func TestVPCEndpointUnresolved(t *testing.T) {
	headlessSvc := kubeAPIService()
	headlessSvc.Spec.ClusterIP = corev1.ClusterIPNone
	cases := []struct {
		name   string
		objs   []client.Object
		reason string
	}{
		{"no VPC", []client.Object{kubeAPIService(), kubeAPIOffer()}, sdnv1alpha1.VPCEndpointReasonVPCNotFound},
		{"VPC without a VNI", []client.Object{readyVPC("team-a", "vpc-a", "10.0.0.0/24", 0), kubeAPIService(), kubeAPIOffer()},
			sdnv1alpha1.VPCEndpointReasonVPCNotReady},
		{"no EndpointService", []client.Object{readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101), kubeAPIService()},
			sdnv1alpha1.VPCEndpointReasonEndpointServiceNotFound},
		{"no Service", []client.Object{readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101), kubeAPIOffer()},
			sdnv1alpha1.VPCEndpointReasonServiceNotFound},
		{"headless Service", []client.Object{readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101), headlessSvc, kubeAPIOffer()},
			sdnv1alpha1.VPCEndpointReasonServiceHeadless},
		{"no endpoints", []client.Object{readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101), kubeAPIService(), kubeAPIOffer()},
			sdnv1alpha1.VPCEndpointReasonNoBackends},
		{"endpoints of the other family only", []client.Object{readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101), kubeAPIService(), kubeAPIOffer(),
			kubeAPISlice("kubernetes-v6", discoveryv1.AddressTypeIPv6, "2001:db8::10")},
			sdnv1alpha1.VPCEndpointReasonNoBackends},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := endpointClient(t, append(tc.objs, vpcEndpoint("team-a", "api", "vpc-a", "kube-apiserver"))...)
			ep := reconcileEndpoint(t, c, "team-a", "api")
			if got := readyReason(ep); got != tc.reason {
				t.Fatalf("Ready reason = %q, want %q", got, tc.reason)
			}
			if cond := meta.FindStatusCondition(ep.Status.Conditions, sdnv1alpha1.VPCEndpointConditionReady); cond.Status != metav1.ConditionFalse {
				t.Fatalf("Ready = %s, want False", cond.Status)
			}
		})
	}
}

func TestVPCEndpointReleasesAddress(t *testing.T) {
	ctx := context.Background()
	c := endpointClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		kubeAPIService(), kubeAPIOffer(),
		kubeAPISlice("kubernetes", discoveryv1.AddressTypeIPv4, "192.0.2.10"),
		vpcEndpoint("team-a", "api", "vpc-a", "kube-apiserver"),
	)
	reconcileEndpoint(t, c, "team-a", "api")

	// Withdrawing the offer releases the address and says why.
	if err := c.Delete(ctx, kubeAPIOffer()); err != nil {
		t.Fatal(err)
	}
	ep := reconcileEndpoint(t, c, "team-a", "api")
	if ep.Status.IP != "" || readyReason(ep) != sdnv1alpha1.VPCEndpointReasonEndpointServiceNotFound {
		t.Fatalf("status = %q / %q after the offer was withdrawn", ep.Status.IP, readyReason(ep))
	}
	if n := len(vipsInVPC(t, c, "team-a", "vpc-a")); n != 0 {
		t.Fatalf("%d ServiceVIPs left after the offer was withdrawn", n)
	}

	// Restoring it and then deleting the endpoint releases the address again.
	if err := c.Create(ctx, kubeAPIOffer()); err != nil {
		t.Fatal(err)
	}
	reconcileEndpoint(t, c, "team-a", "api")
	if err := c.Delete(ctx, vpcEndpoint("team-a", "api", "vpc-a", "kube-apiserver")); err != nil {
		t.Fatal(err)
	}
	reconcileEndpoint(t, c, "team-a", "api")
	if n := len(vipsInVPC(t, c, "team-a", "vpc-a")); n != 0 {
		t.Fatalf("%d ServiceVIPs left after the endpoint was deleted", n)
	}
}

func TestVPCEndpointYieldsAddressToPort(t *testing.T) {
	c := endpointClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		kubeAPIService(), kubeAPIOffer(),
		kubeAPISlice("kubernetes", discoveryv1.AddressTypeIPv4, "192.0.2.10"),
		vpcEndpoint("team-a", "api", "vpc-a", "kube-apiserver"),
	)
	reconcileEndpoint(t, c, "team-a", "api")
	port := &sdnv1alpha1.Port{
		ObjectMeta: metav1.ObjectMeta{Name: "p101.10-0-0-254"},
		Spec:       sdnv1alpha1.PortSpec{VPCRef: sdnv1alpha1.VPCRef{Namespace: "team-a", Name: "vpc-a"}, IP: "10.0.0.254"},
	}
	if err := c.Create(context.Background(), port); err != nil {
		t.Fatal(err)
	}
	reconcileEndpoint(t, c, "team-a", "api")
	ep := reconcileEndpoint(t, c, "team-a", "api")
	if ep.Status.IP != "10.0.0.253" {
		t.Fatalf("address = %q, want the endpoint moved to 10.0.0.253", ep.Status.IP)
	}
}
