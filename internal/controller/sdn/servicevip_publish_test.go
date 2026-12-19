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
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// plainService is a ClusterIP Service with no vpc annotation: a chart-owned
// Service that only a ServiceVIPClaim attaches.
func plainService(ns, name string) *corev1.Service {
	svc := clusterIPService(ns, name, "")
	svc.Annotations = nil
	svc.Spec.Ports = []corev1.ServicePort{{Name: "pg", Protocol: corev1.ProtocolTCP, Port: 5432}}
	return svc
}

func vipClaim(ns, name, vpc, svc string) *sdnv1alpha1.ServiceVIPClaim {
	return &sdnv1alpha1.ServiceVIPClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       sdnv1alpha1.ServiceVIPClaimSpec{VPCRef: sdnv1alpha1.VPCRef{Namespace: ns, Name: vpc}, ServiceName: svc},
	}
}

func labelledPod(ns, name string, l map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: l}}
}

// endpoints is an IPv4 EndpointSlice of svc: one ready endpoint per pod,
// each at the given address, with the "pg" port targeting 5432.
func endpoints(ns, svc string, podAddr map[string]string) *discoveryv1.EndpointSlice {
	name, port := "pg", int32(5432)
	es := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: svc + "-x", Labels: map[string]string{discoveryv1.LabelServiceName: svc}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: &name, Port: &port}},
	}
	pods := make([]string, 0, len(podAddr))
	for p := range podAddr {
		pods = append(pods, p)
	}
	slices.Sort(pods)
	for _, p := range pods {
		es.Endpoints = append(es.Endpoints, discoveryv1.Endpoint{
			Addresses: []string{podAddr[p]},
			TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: ns, Name: p},
		})
	}
	return es
}

func podPort(vpcNS, vpc string, vni int32, ip, podNS, pod string) *sdnv1alpha1.Port {
	return &sdnv1alpha1.Port{
		ObjectMeta: metav1.ObjectMeta{
			Name:   sdn.PortName(vni, ip),
			Labels: map[string]string{sdnv1alpha1.LabelVPC: vpc, sdnv1alpha1.LabelVPCNamespace: vpcNS},
		},
		Spec: sdnv1alpha1.PortSpec{VPCRef: sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpc}, IP: ip, PodNamespace: podNS, PodName: pod},
	}
}

func group(ns, name, vpc string, id int32, sel map[string]string) *sdnv1alpha1.SecurityGroup {
	return &sdnv1alpha1.SecurityGroup{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: sdnv1alpha1.SecurityGroupSpec{
			VPCRef:      sdnv1alpha1.LocalVPCRef{Name: vpc},
			PodSelector: metav1.LabelSelector{MatchLabels: sel},
		},
		Status: sdnv1alpha1.SecurityGroupStatus{ID: id},
	}
}

func getVIPClaim(t *testing.T, c client.Client, ns, name string) *sdnv1alpha1.ServiceVIPClaim {
	t.Helper()
	cl := &sdnv1alpha1.ServiceVIPClaim{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, cl); err != nil {
		t.Fatalf("get claim: %v", err)
	}
	return cl
}

var pgLabels = map[string]string{"app": "pg"}

// A claim attaches a Service it does not author: the default-network backends
// are served at their fabric addresses, the claim reports the VIP, and the
// chart-owned Service is left untouched.
func TestServiceVIPClaimPublishesDefaultNetwork(t *testing.T) {
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		binding("team-a", "team-a", "vpc-a"),
		plainService("team-a", "pg-rw"),
		vipClaim("team-a", "pg", "vpc-a", "pg-rw"),
		labelledPod("team-a", "pg-1", pgLabels),
		endpoints("team-a", "pg-rw", map[string]string{"pg-1": "10.42.1.7"}),
	)
	reconcileSVC(t, c, "team-a", "pg-rw")

	vips := vipsInVPC(t, c, "team-a", "vpc-a")
	if len(vips) != 1 {
		t.Fatalf("want 1 ServiceVIP, got %d", len(vips))
	}
	v := vips[0]
	if v.Status.BackendNetwork != sdnv1alpha1.VIPBackendNetworkDefault {
		t.Errorf("backendNetwork = %q, want Default", v.Status.BackendNetwork)
	}
	if len(v.Status.Backends) != 1 || v.Status.Backends[0].IP != "10.42.1.7" ||
		len(v.Status.Backends[0].Ports) != 1 || v.Status.Backends[0].Ports[0].TargetPort != 5432 {
		t.Errorf("backends = %+v, want the pod's fabric address on 5432", v.Status.Backends)
	}
	cl := getVIPClaim(t, c, "team-a", "pg")
	if cl.Status.IP != v.Spec.IP || cl.Status.BackendNetwork != sdnv1alpha1.VIPBackendNetworkDefault {
		t.Errorf("claim status = %+v, want IP %s on the Default network", cl.Status, v.Spec.IP)
	}
	if !meta.IsStatusConditionTrue(cl.Status.Conditions, sdnv1alpha1.ServiceVIPClaimConditionAttached) ||
		!meta.IsStatusConditionTrue(cl.Status.Conditions, sdnv1alpha1.ServiceVIPClaimConditionBackendsResolved) {
		t.Errorf("claim conditions = %+v, want Attached and BackendsResolved", cl.Status.Conditions)
	}
	if _, ok := reportedVIP(t, c, "team-a", "pg-rw"); ok {
		t.Error("a claim-only attachment annotated the Service it does not own")
	}
}

// A pod with a Port in another VPC is never a backend: publishing must not
// open a path into a VPC the namespace has no binding for.
func TestServiceVIPClaimSkipsOtherVPCPods(t *testing.T) {
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		binding("team-a", "team-a", "vpc-a"),
		plainService("team-a", "pg-rw"),
		vipClaim("team-a", "pg", "vpc-a", "pg-rw"),
		labelledPod("team-a", "pg-1", pgLabels),
		podPort("team-b", "vpc-b", 102, "10.9.0.2", "team-a", "pg-1"),
		endpoints("team-a", "pg-rw", map[string]string{"pg-1": "10.42.1.7"}),
	)
	reconcileSVC(t, c, "team-a", "pg-rw")
	v := vipsInVPC(t, c, "team-a", "vpc-a")[0]
	if len(v.Status.Backends) != 0 {
		t.Errorf("backends = %+v, want none: the pod is in another VPC", v.Status.Backends)
	}
	cl := getVIPClaim(t, c, "team-a", "pg")
	if meta.IsStatusConditionTrue(cl.Status.Conditions, sdnv1alpha1.ServiceVIPClaimConditionBackendsResolved) {
		t.Error("BackendsResolved is True with no backend")
	}
}

// Backends in the VPC win over default-network ones, and the drop is reported.
func TestServiceVIPMixedBackendsPreferTheVPC(t *testing.T) {
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		binding("team-a", "team-a", "vpc-a"),
		plainService("team-a", "pg-rw"),
		vipClaim("team-a", "pg", "vpc-a", "pg-rw"),
		labelledPod("team-a", "pg-1", pgLabels),
		labelledPod("team-a", "pg-2", pgLabels),
		podPort("team-a", "vpc-a", 101, "10.0.0.5", "team-a", "pg-2"),
		endpoints("team-a", "pg-rw", map[string]string{"pg-1": "10.42.1.7", "pg-2": "10.42.1.8"}),
	)
	reconcileSVC(t, c, "team-a", "pg-rw")
	v := vipsInVPC(t, c, "team-a", "vpc-a")[0]
	if v.Status.BackendNetwork != sdnv1alpha1.VIPBackendNetworkVPC || len(v.Status.Backends) != 1 || v.Status.Backends[0].IP != "10.0.0.5" {
		t.Errorf("status = %+v, want the VPC backend 10.0.0.5 only", v.Status)
	}
	if !meta.IsStatusConditionTrue(v.Status.Conditions, sdnv1alpha1.ServiceVIPConditionMixedBackends) {
		t.Errorf("conditions = %+v, want MixedBackends", v.Status.Conditions)
	}
}

// A published VIP is a member of the groups whose selector matches every
// backend pod; a group covering only some backends is left out.
func TestServiceVIPGroupsMatchEveryBackend(t *testing.T) {
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		binding("team-a", "team-a", "vpc-a"),
		plainService("team-a", "pg-rw"),
		vipClaim("team-a", "pg", "vpc-a", "pg-rw"),
		labelledPod("team-a", "pg-1", map[string]string{"app": "pg", "role": "primary"}),
		labelledPod("team-a", "pg-2", map[string]string{"app": "pg"}),
		group("team-a", "db", "vpc-a", 3, map[string]string{"app": "pg"}),
		group("team-a", "primary", "vpc-a", 4, map[string]string{"role": "primary"}),
		group("team-a", "other-vpc", "vpc-b", 5, map[string]string{"app": "pg"}),
		group("team-a", "no-id", "vpc-a", 0, map[string]string{"app": "pg"}),
		endpoints("team-a", "pg-rw", map[string]string{"pg-1": "10.42.1.7", "pg-2": "10.42.1.8"}),
	)
	reconcileSVC(t, c, "team-a", "pg-rw")
	v := vipsInVPC(t, c, "team-a", "vpc-a")[0]
	if !slices.Equal(v.Status.Groups, []int32{3}) {
		t.Errorf("groups = %v, want [3]", v.Status.Groups)
	}
}

// Without a VPCBinding the claim is refused and says why.
func TestServiceVIPClaimNeedsBinding(t *testing.T) {
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		plainService("team-a", "pg-rw"),
		vipClaim("team-a", "pg", "vpc-a", "pg-rw"),
	)
	reconcileSVC(t, c, "team-a", "pg-rw")
	if vips := vipsInVPC(t, c, "team-a", "vpc-a"); len(vips) != 0 {
		t.Fatalf("want no VIP without a binding, got %d", len(vips))
	}
	cond := meta.FindStatusCondition(getVIPClaim(t, c, "team-a", "pg").Status.Conditions, sdnv1alpha1.ServiceVIPClaimConditionAttached)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "NoBinding" {
		t.Errorf("Attached = %+v, want False/NoBinding", cond)
	}
}

// Deleting the claim reaps the VIP it caused.
func TestServiceVIPClaimDeletionDetaches(t *testing.T) {
	claim := vipClaim("team-a", "pg", "vpc-a", "pg-rw")
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		binding("team-a", "team-a", "vpc-a"),
		plainService("team-a", "pg-rw"),
		claim,
	)
	reconcileSVC(t, c, "team-a", "pg-rw")
	if n := len(vipsInVPC(t, c, "team-a", "vpc-a")); n != 1 {
		t.Fatalf("want 1 VIP before the deletion, got %d", n)
	}
	if err := c.Delete(context.Background(), claim); err != nil {
		t.Fatal(err)
	}
	reconcileSVC(t, c, "team-a", "pg-rw")
	if n := len(vipsInVPC(t, c, "team-a", "vpc-a")); n != 0 {
		t.Errorf("want no VIP after the claim is gone, got %d", n)
	}
}

// The annotation and a claim naming the same VPC share one VIP; a claim on a
// second VPC gets its own.
func TestServiceVIPAnnotationAndClaims(t *testing.T) {
	svc := plainService("team-a", "pg-rw")
	svc.Annotations = map[string]string{sdnv1alpha1.AnnotationVPC: "vpc-a"}
	c := svcClient(t,
		readyVPC("team-a", "vpc-a", "10.0.0.0/24", 101),
		readyVPC("team-a", "vpc-b", "10.1.0.0/24", 102),
		binding("team-a", "team-a", "vpc-a"),
		binding("team-a", "team-a", "vpc-b"),
		svc,
		vipClaim("team-a", "pg-a", "vpc-a", "pg-rw"),
		vipClaim("team-a", "pg-b", "vpc-b", "pg-rw"),
	)
	reconcileSVC(t, c, "team-a", "pg-rw")
	a, b := vipsInVPC(t, c, "team-a", "vpc-a"), vipsInVPC(t, c, "team-a", "vpc-b")
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("VIPs = %d in vpc-a, %d in vpc-b; want one each", len(a), len(b))
	}
	if ip, _ := reportedVIP(t, c, "team-a", "pg-rw"); ip != a[0].Spec.IP {
		t.Errorf("annotation reports %q, want the annotated VPC's VIP %s", ip, a[0].Spec.IP)
	}
	if got := getVIPClaim(t, c, "team-a", "pg-b").Status.IP; got != b[0].Spec.IP {
		t.Errorf("pg-b reports %q, want %s", got, b[0].Spec.IP)
	}
}

// A claim, a SecurityGroup and a backend pod's relabel enqueue the Service.
func TestServiceVIPWatchesClaimsGroupsAndPods(t *testing.T) {
	published := &sdnv1alpha1.ServiceVIP{
		ObjectMeta: metav1.ObjectMeta{Name: "sv101.10-0-0-254", Labels: map[string]string{
			sdnv1alpha1.LabelVPC: "vpc-a", sdnv1alpha1.LabelVPCNamespace: "team-a",
			sdnv1alpha1.LabelServiceNamespace: "team-a", sdnv1alpha1.LabelServiceName: "pg-rw",
		}},
		Status: sdnv1alpha1.ServiceVIPStatus{BackendNetwork: sdnv1alpha1.VIPBackendNetworkDefault},
	}
	c := svcClient(t, published, vipClaim("team-a", "pg", "vpc-a", "pg-rw"))
	r := &ServiceVIPReconciler{Client: c}
	want := []string{"team-a/pg-rw"}
	keys := func(reqs []ctrl.Request) []string {
		var out []string
		for _, q := range reqs {
			out = append(out, q.String())
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	if got := keys(r.servicesNaming(context.Background(), "team-a", "vpc-a")); !slices.Equal(got, want) {
		t.Errorf("VPC event enqueued %v, want %v", got, want)
	}
	if got := keys(r.publishedServices(context.Background(), client.MatchingLabels{
		sdnv1alpha1.LabelVPC: "vpc-a", sdnv1alpha1.LabelVPCNamespace: "team-a"})); !slices.Equal(got, want) {
		t.Errorf("SecurityGroup event enqueued %v, want %v", got, want)
	}
	if got := keys(r.publishedServices(context.Background(), client.MatchingLabels{
		sdnv1alpha1.LabelServiceNamespace: "team-b"})); len(got) != 0 {
		t.Errorf("a pod in another namespace enqueued %v", got)
	}
}
