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
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"net"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	localclientset "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/clientset/versioned"
)

// Underlay IPAM (docs/api-groups.md). The address is claimed by CREATING a
// FabricIP whose name is the address: the API server's name uniqueness is the
// lock, so the claim is atomic cluster-wide with no per-node range, no file
// store, and no possibility of double-allocation.
//
// This replaces the `host-local` plugin, whose on-disk reservations are
// released only by a CNI DEL — so a pod that vanishes while kubelet is down
// leaks its address across the reboot, invisibly and forever. A FabricIP is an
// object: the controller reaps it when its pod is gone.

// Labels for the reverse lookups: release-by-pod (DEL) and GC-by-pod
// (controller). The UID is the load-bearing one — a reused pod name must never
// let a stale DEL reap the new pod's address.
const (
	labelFabricPodUID = localv1alpha1.LabelFabricPodUID
	labelFabricPodNS  = localv1alpha1.LabelFabricPodNamespace
	labelFabricNode   = localv1alpha1.LabelFabricNode
)

func localClient() (localclientset.Interface, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", datapath.PluginKubeconfig)
	if err != nil {
		return nil, err
	}
	cfg.Timeout = apiRequestTimeout
	return localclientset.NewForConfig(cfg)
}

// poolFor returns the pools to allocate from: the FLAT cluster-wide supernet
// when the agent published one, else this node's slice of it
// (docs/api-groups.md — the slice is the pre-flat fallback).
//
// A node's range is a Flannel-era artifact of file-based IPAM, which can only
// be safe within a range it exclusively owns. A FabricIP claim is atomic
// cluster-wide, so there is nothing left to carve — and nothing to exhaust
// per-node while the cluster has room.
func poolFor(state *datapath.AgentState) []string {
	if len(state.ClusterPodCIDRs) > 0 {
		return state.ClusterPodCIDRs
	}
	if len(state.PodCIDRs) > 0 {
		return state.PodCIDRs
	}
	return []string{state.PodCIDR}
}

// poolOfFamily narrows a pool set to one family — a VPC pod's fabric handle
// follows the VPC's family where the cluster has it.
func poolOfFamily(pools []string, wantV6 bool) []string {
	var out []string
	for _, c := range pools {
		if v6, err := cidrIsV6(c); err == nil && v6 == wantV6 {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return pools[:1] // the cluster has no pool of that family; fall back
	}
	return out
}

// claimFabricIPs allocates one address per pool (a v4 and, dual-stack, a v6).
// It walks candidates and lets Create decide: AlreadyExists means someone else
// holds it, so try the next. Nothing is reserved that is not created, so a
// crashed plugin leaks nothing.
func claimFabricIPs(ctx context.Context, client localclientset.Interface, cidrs []string, node, podNS, podName, podUID string) ([]net.IP, error) {
	var claimed []net.IP
	for _, cidr := range cidrs {
		ip, err := claimOne(ctx, client, cidr, podUID, func(addr net.IP) *localv1alpha1.FabricIP {
			return podFabricIP(addr, node, podNS, podName, podUID)
		})
		if err != nil {
			// Roll back whatever we already took for this pod: a half-addressed
			// pod is worse than a failed ADD, and the addresses would leak
			// until the controller's GC noticed.
			cctx, ccancel := cleanupContext(ctx)
			_ = releaseFabricIPs(cctx, client, podUID)
			ccancel()
			return nil, err
		}
		claimed = append(claimed, ip)
	}
	if len(claimed) == 0 {
		return nil, fmt.Errorf("no pod CIDR to allocate from")
	}
	return claimed, nil
}

// podFabricIP is an ordinary pod's claim on addr.
func podFabricIP(addr net.IP, node, podNS, podName, podUID string) *localv1alpha1.FabricIP {
	return &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{
			Name: localv1alpha1.FabricIPName(addr.String()),
			Labels: map[string]string{
				labelFabricPodUID: podUID,
				labelFabricPodNS:  podNS,
				labelFabricNode:   node,
			},
		},
		Spec: localv1alpha1.FabricIPSpec{
			Address:      addr.String(),
			Node:         node,
			PodNamespace: podNS,
			PodName:      podName,
			PodUID:       podUID,
		},
	}
}

// claimOne creates the FabricIP newFIP builds for the first free address of cidr, starting the walk at an offset derived from seed.
func claimOne(ctx context.Context, client localclientset.Interface, cidr, seed string, newFIP func(net.IP) *localv1alpha1.FabricIP) (net.IP, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("parse pod CIDR %q: %w", cidr, err)
	}

	// Where to start walking. A flat pool is large (a /16 is 65k addresses) and
	// every node allocates from all of it, so a linear walk from the bottom
	// would make every node race for the same low addresses and burn a Create
	// conflict per contender. Start at an offset derived from the pod's UID:
	// spread by construction, no coordination, and still a plain walk — so the
	// pool is fully used, not merely sampled.
	ones, bits := ipnet.Mask.Size()
	// span saturates: a v6 /56 has 2^72 addresses, which does not fit a uint64
	// (and does not need to — we only ever walk a bounded number of candidates).
	span := ^uint64(0)
	if shift := uint(bits - ones); shift < 64 {
		span = uint64(1) << shift
	}
	start := uint64(2)
	if span > 4 {
		h := fnv.New64a()
		_, _ = h.Write([]byte(seed))
		// Skip the network address and the node-gateway convention (.0/.1).
		start = 2 + h.Sum64()%(span-2)
	}

	// Bound the walk. In a healthy pool the first candidate wins; a long run of
	// conflicts means the pool is full or something is badly wrong, and hammering
	// the API server for 65k Creates is not how we should find that out.
	maxTries := uint64(256)
	if span < maxTries {
		maxTries = span
	}

	candidate := addOffset(ipnet.IP, start)
	for tried := uint64(0); tried < maxTries; tried++ {
		if !ipnet.Contains(candidate) || isReserved(ipnet, candidate) {
			candidate = addOffset(ipnet.IP, 2) // wrapped past the end: restart low
			continue
		}
		_, err := client.LocalV1alpha1().FabricIPs().Create(ctx, newFIP(candidate), metav1.CreateOptions{})
		if err == nil {
			return candidate, nil
		}
		if !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("claim fabric IP %s: %w", candidate, err)
		}
		candidate = nextIP(candidate)
	}
	return nil, fmt.Errorf("pod pool %s: no free address found in %d attempts (pool full, or claims are leaking)", cidr, maxTries)
}

// isReserved keeps the network address and the .1 gateway convention out of the
// pool.
func isReserved(ipnet *net.IPNet, ip net.IP) bool {
	base := ipnet.IP.Mask(ipnet.Mask)
	if ip.Equal(base) {
		return true
	}
	return ip.Equal(addOffset(base, 1))
}

// addOffset returns base + n (big-endian, both families).
func addOffset(base net.IP, n uint64) net.IP {
	out := make(net.IP, len(base))
	copy(out, base)
	for i := len(out) - 1; i >= 0 && n > 0; i-- {
		sum := uint64(out[i]) + n&0xff
		out[i] = byte(sum)
		n >>= 8
		n += sum >> 8
	}
	return out
}

// releaseFabricIPs drops every address held by this pod UID.
//
// One DeleteCollection, not a list-then-delete walk: this runs on the rollback
// path of a failed ADD, under the plugin's shortest timeout budget and usually
// while the API server is the unhealthy thing, so it should cost one round trip.
// The SA is granted `deletecollection` for it (chart/cozyplane/templates/agent.yaml),
// a verb that reaches nothing the `list` and `delete` it already holds could not.
//
// Best-effort in that it may never run at all (the node dies mid-ADD) — the
// controller's GC reaps the claim once the pod is gone. But a claim leaked while
// its pod still LIVES is invisible to that GC forever, so the error is returned
// rather than dropped; see bringup-field-notes.md §9 for how that bit.
func releaseFabricIPs(ctx context.Context, client localclientset.Interface, podUID string) error {
	if podUID == "" {
		return nil
	}
	if err := client.LocalV1alpha1().FabricIPs().DeleteCollection(ctx,
		metav1.DeleteOptions{},
		metav1.ListOptions{LabelSelector: labelFabricPodUID + "=" + podUID}); err != nil {
		return fmt.Errorf("release fabric IP claims: %w", err)
	}
	return nil
}

// claimFabricIP is a default-network PortClaim's claim on addr, held by the pod on node.
func claimFabricIP(addr net.IP, mac net.HardwareAddr, claim *sdnv1alpha1.PortClaim, node, podNS, podName, podUID string) *localv1alpha1.FabricIP {
	return &localv1alpha1.FabricIP{
		ObjectMeta: metav1.ObjectMeta{
			Name: localv1alpha1.FabricIPName(addr.String()),
			Labels: map[string]string{
				localv1alpha1.LabelFabricClaimNamespace: claim.Namespace,
				localv1alpha1.LabelFabricClaimName:      claim.Name,
				localv1alpha1.LabelFabricClaimUID:       string(claim.UID),
			},
		},
		Spec: localv1alpha1.FabricIPSpec{
			Address:      addr.String(),
			Node:         node,
			PodNamespace: podNS,
			PodName:      podName,
			PodUID:       podUID,
			MAC:          mac.String(),
			ClaimRef:     &localv1alpha1.PortClaimRef{Namespace: claim.Namespace, Name: claim.Name, UID: string(claim.UID)},
		},
	}
}

// bindClaimFabricIPs returns a default-network PortClaim's addresses and MAC for the pod, creating any it lacks, and whether the pod stages as a migration target.
func bindClaimFabricIPs(ctx context.Context, client localclientset.Interface, pools []string, node, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim) ([]net.IP, net.HardwareAddr, bool, error) {
	fips, err := ownedFabricIPs(ctx, client, claim)
	if err != nil {
		return nil, nil, false, err
	}
	if len(fips) == 0 {
		mac := genMAC()
		if s := cmp.Or(claim.Status.MAC, claim.Spec.MAC); s != "" {
			if mac, err = net.ParseMAC(s); err != nil {
				return nil, nil, false, fmt.Errorf("PortClaim %s/%s: MAC %q: %w", claim.Namespace, claim.Name, s, err)
			}
		}
		ips, err := completeClaimFabricIPs(ctx, client, pools, nil, mac, node, podNS, podName, podUID, claim)
		if err == nil && len(ips) == 0 {
			err = fmt.Errorf("no pod CIDR to allocate from")
		}
		return ips, mac, false, err
	}

	mac, err := net.ParseMAC(fips[0].Spec.MAC)
	if err != nil {
		return nil, nil, false, fmt.Errorf("FabricIP %s of PortClaim %s/%s has invalid MAC %q: %w", fips[0].Name, claim.Namespace, claim.Name, fips[0].Spec.MAC, err)
	}
	ips := make([]net.IP, 0, len(fips))
	for i := range fips {
		ip := net.ParseIP(fips[i].Spec.Address)
		if ip == nil {
			return nil, nil, false, fmt.Errorf("FabricIP %s has invalid address %q", fips[i].Name, fips[i].Spec.Address)
		}
		ips = append(ips, ip)
	}

	// A live holder on another node makes this pod a migration target; one on this node hands the address over, as for a VPC Port.
	if h := &fips[0]; h.Spec.Node != "" && h.Spec.Node != node && fabricHolderLive(ctx, h, podUID) {
		return orderByPools(ips, pools), mac, true, nil
	}
	for i := range fips {
		f := &fips[i]
		if f.Spec.Node == node && f.Spec.PodUID == podUID {
			continue
		}
		f.Spec.Node, f.Spec.PodNamespace, f.Spec.PodName, f.Spec.PodUID = node, podNS, podName, podUID
		if _, err := client.LocalV1alpha1().FabricIPs().Update(ctx, f, metav1.UpdateOptions{}); err != nil {
			return nil, nil, false, fmt.Errorf("take over FabricIP %s of PortClaim %s/%s: %w", f.Name, claim.Namespace, claim.Name, err)
		}
	}
	ips, err = completeClaimFabricIPs(ctx, client, pools, ips, mac, node, podNS, podName, podUID, claim)
	return ips, mac, false, err
}

// ownedFabricIPs lists the FabricIPs whose claimRef is the claim.
func ownedFabricIPs(ctx context.Context, client localclientset.Interface, claim *sdnv1alpha1.PortClaim) ([]localv1alpha1.FabricIP, error) {
	list, err := client.LocalV1alpha1().FabricIPs().List(ctx, metav1.ListOptions{
		LabelSelector: localv1alpha1.LabelFabricClaimUID + "=" + string(claim.UID),
	})
	if err != nil {
		return nil, fmt.Errorf("list FabricIPs of PortClaim %s/%s: %w", claim.Namespace, claim.Name, err)
	}
	return slices.DeleteFunc(list.Items, func(f localv1alpha1.FabricIP) bool {
		return f.Spec.ClaimRef == nil || f.Spec.ClaimRef.UID != string(claim.UID)
	}), nil
}

// completeClaimFabricIPs creates the claim's FabricIP for each pool family it lacks, taking the claim's pinned address of that family when it has one.
func completeClaimFabricIPs(ctx context.Context, client localclientset.Interface, pools []string, have []net.IP, mac net.HardwareAddr, node, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim) (ips []net.IP, err error) {
	newFIP := func(addr net.IP) *localv1alpha1.FabricIP {
		return claimFabricIP(addr, mac, claim, node, podNS, podName, podUID)
	}
	var created []net.IP
	defer func() {
		if err != nil {
			cctx, ccancel := cleanupContext(ctx)
			defer ccancel()
			for _, ip := range created {
				_ = client.LocalV1alpha1().FabricIPs().Delete(cctx, localv1alpha1.FabricIPName(ip.String()), metav1.DeleteOptions{})
			}
		}
	}()

	pinned := claim.Status.IPs
	if len(pinned) == 0 && claim.Status.IP != "" {
		pinned = []string{claim.Status.IP}
	}
	pinnedOf := map[bool]net.IP{}
	for _, s := range pinned {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("PortClaim %s/%s: pinned address %q is not an IP", claim.Namespace, claim.Name, s)
		}
		pinnedOf[isV6(ip)] = ip
	}
	hasFamily := func(v6 bool) bool {
		return slices.ContainsFunc(have, func(ip net.IP) bool { return isV6(ip) == v6 }) ||
			slices.ContainsFunc(created, func(ip net.IP) bool { return isV6(ip) == v6 })
	}
	allocated := false
	for _, cidr := range pools {
		v6, err := cidrIsV6(cidr)
		if err != nil {
			return nil, err
		}
		if hasFamily(v6) {
			continue
		}
		if ip := pinnedOf[v6]; ip != nil {
			_, err := client.LocalV1alpha1().FabricIPs().Create(ctx, newFIP(ip), metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				return nil, fmt.Errorf("PortClaim %s/%s: address %s is held by another pod", claim.Namespace, claim.Name, ip)
			}
			if err != nil {
				return nil, fmt.Errorf("claim fabric IP %s: %w", ip, err)
			}
			created = append(created, ip)
			continue
		}
		ip, err := claimOne(ctx, client, cidr, string(claim.UID), newFIP)
		if err != nil {
			return nil, err
		}
		created, allocated = append(created, ip), true
	}
	if allocated {
		// Two pods binding the claim at once each walk to an address; the one that finds more than its own backs off.
		owned, err := ownedFabricIPs(ctx, client, claim)
		if err != nil {
			return nil, err
		}
		if len(owned) != len(have)+len(created) {
			return nil, fmt.Errorf("PortClaim %s/%s: another pod bound the claim at the same time; retrying", claim.Namespace, claim.Name)
		}
	}
	return orderByPools(append(slices.Clone(have), created...), pools), nil
}

// fabricHolderLive reports whether the FabricIP's recorded pod, if not selfUID, still runs; unreadable counts as running.
func fabricHolderLive(ctx context.Context, f *localv1alpha1.FabricIP, selfUID string) bool {
	if f.Spec.PodNamespace == "" || f.Spec.PodName == "" || f.Spec.PodUID == selfUID {
		return false
	}
	pod, err := getPod(ctx, f.Spec.PodNamespace, f.Spec.PodName)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		return true
	}
	return string(pod.UID) == f.Spec.PodUID && pod.DeletionTimestamp == nil &&
		pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed
}

// orderByPools sorts ips into the family order of pools, the order a pod's addresses are reported in.
func orderByPools(ips []net.IP, pools []string) []net.IP {
	rank := func(ip net.IP) int {
		for i, c := range pools {
			if v6, err := cidrIsV6(c); err == nil && v6 == isV6(ip) {
				return i
			}
		}
		return len(pools)
	}
	out := slices.Clone(ips)
	slices.SortStableFunc(out, func(a, b net.IP) int { return rank(a) - rank(b) })
	return out
}
