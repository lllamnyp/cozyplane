// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// kpr must skip a Service delegated to another proxy (the service-proxy-name
// label), so it never double-programs what cozy-proxy owns (docs/public-ip.md).
func TestHandledByProxy(t *testing.T) {
	labelled := func(v string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{
			Labels: map[string]string{serviceProxyNameLabel: v}}}
	}
	unlabelled := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web"}}

	cases := []struct {
		name      string
		svc       *corev1.Service
		proxyName string
		want      bool
	}{
		{"default proxy owns unlabelled", unlabelled, "", true},
		{"default proxy skips a delegated Service", labelled("cozy-proxy"), "", false},
		{"named proxy owns its own label", labelled("cozyplane"), "cozyplane", true},
		{"named proxy skips another's label", labelled("cozy-proxy"), "cozyplane", false},
		{"named proxy skips unlabelled", unlabelled, "cozyplane", false},
	}
	for _, c := range cases {
		if got := handledByProxy(c.svc, c.proxyName); got != c.want {
			t.Errorf("%s: handledByProxy = %v, want %v", c.name, got, c.want)
		}
	}
}

// The filter is enforced in computeService: a delegated Service yields no rows,
// so apply() prunes any it previously owned.
func TestComputeServiceSkipsDelegated(t *testing.T) {
	svc := lbSvc(corev1.ServiceExternalTrafficPolicyCluster,
		corev1.LoadBalancerIngress{IP: "203.0.113.9"})
	svc.Labels = map[string]string{serviceProxyNameLabel: "cozy-proxy"}
	// A default-proxy kpr (empty name) must produce nothing for it.
	if rows, _ := computeRows(svc, slice("node-a", ""), "node-a", nil, false); len(rows) == 0 {
		t.Fatal("test setup: an unfiltered delegated LB Service should still produce rows")
	}
	r := &vipReconciler{serviceProxyName: ""}
	rows, srcs, err := r.computeService(svc)
	if err != nil {
		t.Fatalf("computeService: %v", err)
	}
	if len(rows) != 0 || len(srcs) != 0 {
		t.Errorf("delegated Service must yield no rows, got %d rows, %d srcs", len(rows), len(srcs))
	}
}

func lbSvc(etp corev1.ServiceExternalTrafficPolicy, ingress ...corev1.LoadBalancerIngress) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ClusterIP:             "10.96.0.50",
			ClusterIPs:            []string{"10.96.0.50"},
			ExternalTrafficPolicy: etp,
			Ports: []corev1.ServicePort{
				{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80},
			},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{Ingress: ingress},
		},
	}
}

func slice(node1, node2 string) []*discoveryv1.EndpointSlice {
	ready := true
	port := int32(8080)
	name := "http"
	return []*discoveryv1.EndpointSlice{{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "default", Name: "web-1"},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: &name, Port: &port}},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"10.244.0.10"}, NodeName: &node1, Conditions: discoveryv1.EndpointConditions{Ready: &ready}},
			{Addresses: []string{"10.244.1.10"}, NodeName: &node2, Conditions: discoveryv1.EndpointConditions{Ready: &ready}},
		},
	}}
}

func keyFor(ip string, port uint16) svcKey {
	a, _ := addr128(net.ParseIP(ip))
	return svcKey{Net: 0, Vip: a, Proto: 6, Port: htons(port)}
}

func TestLBRows(t *testing.T) {
	lbIP := "198.51.100.7"
	svc := lbSvc(corev1.ServiceExternalTrafficPolicyLocal, corev1.LoadBalancerIngress{IP: lbIP})
	slices := slice("node-a", "node-b")

	// node-a: one local backend -> one LB row with only 10.244.0.10.
	rows, _ := computeRows(svc, slices, "node-a", nil, false)
	lbKey := keyFor(lbIP, 80)
	v, ok := rows[lbKey]
	if !ok {
		t.Fatalf("no LB row on node-a: %v", rows)
	}
	if v.N != 1 {
		t.Fatalf("LB row backend count = %d, want 1 (local only)", v.N)
	}
	want, _ := addr128(net.ParseIP("10.244.0.10"))
	if v.Be[0].IP != want || v.Be[0].Port != htons(8080) {
		t.Fatalf("LB backend = %v:%d, want local 10.244.0.10:8080", v.Be[0].IP, v.Be[0].Port)
	}
	// The ClusterIP row keeps the cluster-wide set.
	cv, ok := rows[keyFor("10.96.0.50", 80)]
	if !ok || cv.N != 2 {
		t.Fatalf("ClusterIP row = %+v, want 2 cluster-wide backends", cv)
	}

	// A node with no local backend gets no LB row (Local's contract).
	rows, _ = computeRows(svc, slices, "node-c", nil, false)
	if _, ok := rows[lbKey]; ok {
		t.Fatal("node-c has an LB row despite no local backend")
	}

	// etp: Cluster with the DSR opt-in carries the cluster-wide backend set
	// (remote ones DSR).
	cluster := lbSvc(corev1.ServiceExternalTrafficPolicyCluster,
		corev1.LoadBalancerIngress{IP: lbIP})
	rows, _ = computeRows(cluster, slices, "node-a", nil, true)
	if v, ok := rows[lbKey]; !ok || v.N != 2 {
		t.Fatalf("etp Cluster LB row = %+v ok=%v, want the cluster-wide 2 backends", rows[lbKey], ok)
	}

	// Without the opt-in, Cluster degrades to node-local delivery: the local
	// backend on node-a, no row at all on backend-less node-c.
	rows, _ = computeRows(cluster, slices, "node-a", nil, false)
	if v, ok := rows[lbKey]; !ok || v.N != 1 || v.Be[0].IP != want {
		t.Fatalf("gated-off Cluster LB row = %+v ok=%v, want the 1 local backend", rows[lbKey], ok)
	}
	rows, _ = computeRows(cluster, slices, "node-c", nil, false)
	if _, ok := rows[lbKey]; ok {
		t.Fatal("gated-off Cluster produced an LB row on a backend-less node")
	}

	// ipMode: Proxy means the LB proxies — no interception.
	proxy := corev1.LoadBalancerIPModeProxy
	rows, _ = computeRows(lbSvc(corev1.ServiceExternalTrafficPolicyLocal,
		corev1.LoadBalancerIngress{IP: lbIP, IPMode: &proxy}), slices, "node-a", nil, false)
	if _, ok := rows[lbKey]; ok {
		t.Fatal("ipMode Proxy produced an LB row")
	}

	// Empty nodeName (env unset) disables LB rows but keeps ClusterIP rows.
	rows, _ = computeRows(svc, slices, "", nil, false)
	if _, ok := rows[lbKey]; ok {
		t.Fatal("empty nodeName produced an LB row")
	}
	if _, ok := rows[keyFor("10.96.0.50", 80)]; !ok {
		t.Fatal("empty nodeName dropped the ClusterIP row")
	}
}

func TestNodePortAndSourceRangeRows(t *testing.T) {
	lbIP := "198.51.100.7"
	svc := lbSvc(corev1.ServiceExternalTrafficPolicyLocal, corev1.LoadBalancerIngress{IP: lbIP})
	svc.Spec.Ports[0].NodePort = 30080
	svc.Spec.LoadBalancerSourceRanges = []string{"192.0.2.0/24", "bogus"}
	slices := slice("node-a", "node-b")
	nodeAddrs := []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("fd00::5")}

	rows, srcs := computeRows(svc, slices, "node-a", nodeAddrs, false)

	// NodePort row keyed by the node's v4 address x nodePort, local backends.
	npKey := keyFor("10.0.0.5", 30080)
	if v, ok := rows[npKey]; !ok || v.N != 1 {
		t.Fatalf("NodePort row = %+v ok=%v, want 1 local backend", rows[npKey], ok)
	}
	// The v6 node address has no v6 backends in the fixture: no row.
	if _, ok := rows[keyFor("fd00::5", 30080)]; ok {
		t.Fatal("v6 NodePort row despite no v6 backends")
	}
	// The LB row carries the src-ranges flag; the NodePort row does not.
	lbKey := keyFor(lbIP, 80)
	if rows[lbKey].Flags&svcFSrcRanges == 0 {
		t.Fatal("LB row missing SVC_F_SRC_RANGES")
	}
	if rows[npKey].Flags&svcFSrcRanges != 0 {
		t.Fatal("NodePort row wrongly range-flagged")
	}
	// One LPM entry: the valid /24 in NAT64 form (prefixlen 128+96+24);
	// the bogus range is ignored.
	if len(srcs) != 1 {
		t.Fatalf("lb_src entries = %d, want 1: %v", len(srcs), srcs)
	}
	want, _ := addr128(net.ParseIP("192.0.2.0"))
	lb128, _ := addr128(net.ParseIP(lbIP))
	if _, ok := srcs[lbSrcKey{Prefixlen: 128 + 96 + 24, Vip: lb128, Client: want}]; !ok {
		t.Fatalf("missing expected lb_src key: %v", srcs)
	}

	// etp Cluster (DSR opted in): rows carry the cluster-wide set, sourceRanges
	// still apply, and NodePort rows exist too (Cluster is NodePort's upstream
	// default).
	cl := lbSvc(corev1.ServiceExternalTrafficPolicyCluster, corev1.LoadBalancerIngress{IP: lbIP})
	cl.Spec.Ports[0].NodePort = 30080
	cl.Spec.LoadBalancerSourceRanges = []string{"192.0.2.0/24"}
	rows, srcs = computeRows(cl, slices, "node-a", nodeAddrs, true)
	if v, ok := rows[keyFor(lbIP, 80)]; !ok || v.N != 2 || v.Flags&svcFSrcRanges == 0 {
		t.Fatalf("etp Cluster LB row = %+v ok=%v, want 2 backends + range flag", v, ok)
	}
	if v, ok := rows[keyFor("10.0.0.5", 30080)]; !ok || v.N != 2 {
		t.Fatalf("etp Cluster NodePort row = %+v ok=%v, want 2 backends", v, ok)
	}
	if len(srcs) != 1 {
		t.Fatalf("etp Cluster lb_src entries = %d, want 1: %v", len(srcs), srcs)
	}

	// Gated off, the same service's rows degrade to the node-local backend.
	rows, _ = computeRows(cl, slices, "node-a", nodeAddrs, false)
	if v, ok := rows[keyFor(lbIP, 80)]; !ok || v.N != 1 {
		t.Fatalf("gated-off Cluster LB row = %+v ok=%v, want 1 local backend", v, ok)
	}
	if v, ok := rows[keyFor("10.0.0.5", 30080)]; !ok || v.N != 1 {
		t.Fatalf("gated-off Cluster NodePort row = %+v ok=%v, want 1 local backend", v, ok)
	}
}

// A frontend whose Service has no ready backend anywhere gets a reject row
// (N 0, svcFReject), so the datapath refuses instead of dropping. Only when
// some node has a ready backend does a node without one keep no row.
func TestRejectRows(t *testing.T) {
	lbIP := "198.51.100.7"
	lbKey := keyFor(lbIP, 80)
	isReject := func(v svcVal, ok bool) bool { return ok && v.N == 0 && v.Flags&svcFReject != 0 }
	nodeAddrs := []net.IP{net.ParseIP("10.0.0.5")}

	// The zone's case: the mirrored Service has no EndpointSlice at all.
	for _, etp := range []corev1.ServiceExternalTrafficPolicy{
		corev1.ServiceExternalTrafficPolicyCluster, corev1.ServiceExternalTrafficPolicyLocal,
	} {
		svc := lbSvc(etp, corev1.LoadBalancerIngress{IP: lbIP})
		svc.Spec.Ports[0].NodePort = 30080
		for _, dsr := range []bool{false, true} {
			rows, _ := computeRows(svc, nil, "node-a", nodeAddrs, dsr)
			if v, ok := rows[lbKey]; !isReject(v, ok) {
				t.Errorf("etp %s dsr %v: LB row n=%d flags=%d ok=%v, want a reject row", etp, dsr, v.N, v.Flags, ok)
			}
			// ClusterIP and NodePort keep no row: socket-LB and the host stack
			// already refuse those.
			if _, ok := rows[keyFor("10.96.0.50", 80)]; ok {
				t.Errorf("etp %s: ClusterIP row with no backends", etp)
			}
			if _, ok := rows[keyFor("10.0.0.5", 30080)]; ok {
				t.Errorf("etp %s: NodePort row with no backends", etp)
			}
		}
	}

	// Endpoints that exist but are not Ready count as none.
	notReady := slice("node-a", "node-b")
	f := false
	for i := range notReady[0].Endpoints {
		notReady[0].Endpoints[i].Conditions.Ready = &f
	}
	rows, _ := computeRows(lbSvc(corev1.ServiceExternalTrafficPolicyCluster,
		corev1.LoadBalancerIngress{IP: lbIP}), notReady, "node-a", nil, false)
	if v, ok := rows[lbKey]; !isReject(v, ok) {
		t.Errorf("not-Ready endpoints: LB row n=%d flags=%d ok=%v, want a reject row", v.N, v.Flags, ok)
	}

	// A ready backend elsewhere: this node has none, so no row (Local's
	// contract, and Cluster without DSR) — never a reject.
	elsewhere := slice("node-b", "node-b")
	for _, etp := range []corev1.ServiceExternalTrafficPolicy{
		corev1.ServiceExternalTrafficPolicyCluster, corev1.ServiceExternalTrafficPolicyLocal,
	} {
		rows, _ := computeRows(lbSvc(etp, corev1.LoadBalancerIngress{IP: lbIP}), elsewhere, "node-a", nil, false)
		if v, ok := rows[lbKey]; ok {
			t.Errorf("etp %s, backend only on node-b: node-a LB row n=%d flags=%d, want none", etp, v.N, v.Flags)
		}
	}

	// loadBalancerSourceRanges still firewalls a refused frontend.
	ranged := lbSvc(corev1.ServiceExternalTrafficPolicyCluster, corev1.LoadBalancerIngress{IP: lbIP})
	ranged.Spec.LoadBalancerSourceRanges = []string{"192.0.2.0/24"}
	rows, srcs := computeRows(ranged, nil, "node-a", nil, false)
	if v, ok := rows[lbKey]; !isReject(v, ok) || v.Flags&svcFSrcRanges == 0 {
		t.Errorf("ranged reject row n=%d flags=%d ok=%v, want reject + range flag", v.N, v.Flags, ok)
	}
	if len(srcs) != 1 {
		t.Errorf("ranged reject: %d lb_src entries, want 1", len(srcs))
	}

	// Per family: a v4-only backend set refuses the Service's v6 ingress IP.
	dual := lbSvc(corev1.ServiceExternalTrafficPolicyCluster,
		corev1.LoadBalancerIngress{IP: lbIP}, corev1.LoadBalancerIngress{IP: "2001:db8:42::7"})
	rows, _ = computeRows(dual, slice("node-a", "node-b"), "node-a", nil, false)
	if v, ok := rows[lbKey]; !ok || v.N != 1 {
		t.Errorf("dual-stack v4 LB row n=%d ok=%v, want the local backend", v.N, ok)
	}
	if v, ok := rows[keyFor("2001:db8:42::7", 80)]; !isReject(v, ok) {
		t.Errorf("dual-stack v6 LB row n=%d flags=%d ok=%v, want a reject row", v.N, v.Flags, ok)
	}

	// externalIPs follow the LB rule, without the range flag.
	ext := extIPSvc(corev1.ServiceExternalTrafficPolicyCluster, "10.20.0.16")
	ext.Spec.LoadBalancerSourceRanges = []string{"192.0.2.0/24"}
	rows, _ = computeRows(ext, nil, "node-a", nil, false)
	if v, ok := rows[keyFor("10.20.0.16", 80)]; !isReject(v, ok) || v.Flags&svcFSrcRanges != 0 {
		t.Errorf("externalIP row n=%d flags=%d ok=%v, want a plain reject row", v.N, v.Flags, ok)
	}

	// No node name disables external rows, reject rows included.
	rows, _ = computeRows(lbSvc(corev1.ServiceExternalTrafficPolicyCluster,
		corev1.LoadBalancerIngress{IP: lbIP}), nil, "", nil, false)
	if v, ok := rows[lbKey]; ok {
		t.Errorf("empty nodeName produced an LB row (n=%d flags=%d)", v.N, v.Flags)
	}
}

// extIPSvc is Cozystack's stock host-ingress shape: a plain ClusterIP Service
// carrying spec.externalIPs — not a LoadBalancer, and with no NodePort.
func extIPSvc(etp corev1.ServiceExternalTrafficPolicy, externalIPs ...string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeClusterIP,
			ClusterIP:             "10.96.0.50",
			ClusterIPs:            []string{"10.96.0.50"},
			ExternalIPs:           externalIPs,
			ExternalTrafficPolicy: etp,
			Ports: []corev1.ServicePort{
				{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80},
			},
		},
	}
}

// kube-proxy and Cilium both program spec.externalIPs; kpr replaces them, so a
// Service carrying one must get a row for it or that address answers nothing.
// Regression for the host ingress being unreachable on every public hostname
// while the same node served 6443 fine.
func TestExternalIPRows(t *testing.T) {
	extIP := "10.20.0.16"
	slices := slice("node-a", "node-b")

	// The frontend is (externalIP, service port) — not a NodePort — and it is
	// written even though the Service is a plain ClusterIP.
	svc := extIPSvc(corev1.ServiceExternalTrafficPolicyLocal, extIP)
	rows, srcs := computeRows(svc, slices, "node-a", nil, false)
	extKey := keyFor(extIP, 80)
	v, ok := rows[extKey]
	if !ok {
		t.Fatalf("no externalIP row on node-a: %v", rows)
	}
	want, _ := addr128(net.ParseIP("10.244.0.10"))
	if v.N != 1 || v.Be[0].IP != want || v.Be[0].Port != htons(8080) {
		t.Fatalf("externalIP backend = %v:%d n=%d, want local 10.244.0.10:8080", v.Be[0].IP, v.Be[0].Port, v.N)
	}
	// The ClusterIP row is untouched and keeps the cluster-wide set.
	if cv, ok := rows[keyFor("10.96.0.50", 80)]; !ok || cv.N != 2 {
		t.Fatalf("ClusterIP row = %+v, want 2 cluster-wide backends", cv)
	}
	// loadBalancerSourceRanges does not apply to externalIPs (upstream), so no
	// source rows and no range flag.
	if len(srcs) != 0 {
		t.Errorf("externalIPs produced %d source-range rows, want 0", len(srcs))
	}
	if v.Flags&svcFSrcRanges != 0 {
		t.Error("externalIP row carries the source-range flag")
	}

	// Every externalIP the Service lists gets its own row.
	multi := extIPSvc(corev1.ServiceExternalTrafficPolicyLocal, extIP, "10.20.0.17")
	rows, _ = computeRows(multi, slices, "node-a", nil, false)
	for _, ip := range []string{extIP, "10.20.0.17"} {
		if _, ok := rows[keyFor(ip, 80)]; !ok {
			t.Errorf("no row for externalIP %s", ip)
		}
	}

	// Backend selection matches the LB path: Local yields no row on a node with
	// no local backend...
	rows, _ = computeRows(svc, slices, "node-c", nil, false)
	if _, ok := rows[extKey]; ok {
		t.Error("node-c has an externalIP row despite no local backend")
	}
	// ...and Cluster with the DSR opt-in carries the cluster-wide set.
	cluster := extIPSvc(corev1.ServiceExternalTrafficPolicyCluster, extIP)
	rows, _ = computeRows(cluster, slices, "node-a", nil, true)
	if v, ok := rows[extKey]; !ok || v.N != 2 {
		t.Fatalf("etp Cluster externalIP row = %+v ok=%v, want the cluster-wide 2 backends", rows[extKey], ok)
	}

	// An empty nodeName — NODE_NAME absent from the DaemonSet — matches no
	// endpoint, so every externalIP row disappears while the ClusterIP row
	// survives. That asymmetry shipped to a cluster once: the chart omitted
	// NODE_NAME, kpr looked healthy, and no external address was ever served.
	rows, _ = computeRows(svc, slices, "", nil, false)
	if _, ok := rows[extKey]; ok {
		t.Error("empty nodeName produced an externalIP row")
	}
	if _, ok := rows[keyFor("10.96.0.50", 80)]; !ok {
		t.Error("empty nodeName dropped the ClusterIP row")
	}

	// A garbage entry is skipped without taking the good ones with it.
	bad := extIPSvc(corev1.ServiceExternalTrafficPolicyLocal, "not-an-ip", extIP)
	rows, _ = computeRows(bad, slices, "node-a", nil, false)
	if _, ok := rows[extKey]; !ok {
		t.Error("an unparseable externalIP dropped the valid one")
	}
}

// Without a node name no endpoint can match, so every external frontend goes
// unserved while ClusterIPs keep working — a kpr that looks healthy. The
// hostname is the node's own on a hostNetwork pod, so it closes that gap
// instead of leaving it to the manifest.
func TestResolveNodeName(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	host := func(h string, err error) func() (string, error) {
		return func() (string, error) { return h, err }
	}

	if n, fb := resolveNodeName(env(map[string]string{"NODE_NAME": "node0"}), host("ignored", nil)); n != "node0" || fb {
		t.Errorf("NODE_NAME set = %q,%v; want node0,false", n, fb)
	}
	if n, fb := resolveNodeName(env(nil), host("node1", nil)); n != "node1" || !fb {
		t.Errorf("NODE_NAME unset = %q,%v; want node1,true", n, fb)
	}
	// Nothing to go on: the caller must refuse rather than serve no frontend.
	if n, _ := resolveNodeName(env(nil), host("", nil)); n != "" {
		t.Errorf("empty hostname = %q; want \"\"", n)
	}
	if n, _ := resolveNodeName(env(nil), host("node2", errors.New("boom"))); n != "" {
		t.Errorf("hostname error = %q; want \"\"", n)
	}
}
