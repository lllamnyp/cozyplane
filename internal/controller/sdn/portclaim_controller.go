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
	"fmt"
	"net/netip"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"

	localv1alpha1 "github.com/lllamnyp/cozyplane/api/localsdn/v1alpha1"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// PodPortClaimIndex indexes pods by the PortClaims their annotations name.
const PodPortClaimIndex = "sdn.cozystack.io/port-claim"

// PodPortClaim is the PodPortClaimIndex index function: the pod's primary PortClaim and those of its secondary interfaces.
func PodPortClaim(obj client.Object) []string {
	a := obj.GetAnnotations()
	names := sdnv1alpha1.SecondaryPortClaims(a[sdnv1alpha1.AnnotationPortClaims])
	if v := a[sdnv1alpha1.AnnotationPortClaim]; v != "" && !slices.Contains(names, v) {
		names = append(names, v)
	}
	return names
}

// PortClaimReconciler ties a claimed Port to its PortClaim's lifetime and active pod (docs/live-migration.md).
type PortClaimReconciler struct {
	client.Client

	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=portclaims,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=portclaims/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=portclaims/finalizers,verbs=update
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=ports,verbs=get;list;watch;update;patch;delete
// +kubebuilder:rbac:groups=local.sdn.cozystack.io,resources=fabricips,verbs=get;list;watch;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch

// Reconcile converges one PortClaim and the Port or FabricIPs bound to it.
func (r *PortClaimReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	claim := &sdnv1alpha1.PortClaim{}
	if err := r.Get(ctx, req.NamespacedName, claim); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		claim = nil
	}

	var ports sdnv1alpha1.PortList
	if err := r.List(ctx, &ports, client.MatchingLabels{
		sdnv1alpha1.LabelClaimNamespace: req.Namespace,
		sdnv1alpha1.LabelClaimName:      req.Name,
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("list ports of portclaim %s: %w", req, err)
	}
	var fips localv1alpha1.FabricIPList
	if err := r.List(ctx, &fips, client.MatchingLabels{
		localv1alpha1.LabelFabricClaimNamespace: req.Namespace,
		localv1alpha1.LabelFabricClaimName:      req.Name,
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("list fabricips of portclaim %s: %w", req, err)
	}
	fips.Items = slices.DeleteFunc(fips.Items, func(f localv1alpha1.FabricIP) bool {
		ref := f.Spec.ClaimRef
		return ref == nil || ref.Namespace != req.Namespace || ref.Name != req.Name
	})

	if claim == nil || !claim.DeletionTimestamp.IsZero() {
		return r.release(ctx, req, claim, ports.Items, fips.Items)
	}

	// FabricIPs of an earlier claim with the same name outlived it.
	var own []localv1alpha1.FabricIP
	for i := range fips.Items {
		f := &fips.Items[i]
		if f.Spec.ClaimRef.UID == string(claim.UID) {
			own = append(own, *f)
			continue
		}
		if err := r.releaseFabricIP(ctx, f, nil, "fabric IP of a deleted portclaim"); err != nil {
			return ctrl.Result{}, err
		}
	}
	if claim.Spec.VPCRef == nil {
		return r.reconcileDefault(ctx, claim, ports.Items, own)
	}

	// A Port of an earlier claim with the same name outlived it.
	var port *sdnv1alpha1.Port
	for i := range ports.Items {
		p := &ports.Items[i]
		if p.Labels[sdnv1alpha1.LabelClaimUID] == string(claim.UID) {
			port = p
			continue
		}
		if err := r.deletePort(ctx, p, "port of a deleted portclaim"); err != nil {
			return ctrl.Result{}, err
		}
	}
	if port == nil {
		adopted, err := r.adopt(ctx, claim)
		if err != nil {
			return ctrl.Result{}, err
		}
		port = adopted
	}

	var holder *corev1.Pod
	if port != nil && port.DeletionTimestamp.IsZero() {
		var err error
		if holder, err = r.bind(ctx, claim, port); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, err
		}
	}
	var ident *claimIdentity
	if port != nil {
		ident = &claimIdentity{ips: []string{port.Spec.IP}, mac: port.Spec.MAC}
	}
	return ctrl.Result{}, r.updateStatus(ctx, claim, ident, holder)
}

// claimIdentity is the addresses and MAC a claim's Port or FabricIPs hold.
type claimIdentity struct {
	ips []string
	mac string
}

// reconcileDefault converges a default-network claim and its FabricIPs.
func (r *PortClaimReconciler) reconcileDefault(ctx context.Context, claim *sdnv1alpha1.PortClaim, ports []sdnv1alpha1.Port, own []localv1alpha1.FabricIP) (ctrl.Result, error) {
	for i := range ports {
		if err := r.deletePort(ctx, &ports[i], "port of a deleted portclaim"); err != nil {
			return ctrl.Result{}, err
		}
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(claim.Namespace),
		client.MatchingFields{PodPortClaimIndex: claim.Name}); err != nil {
		return ctrl.Result{}, fmt.Errorf("list pods of portclaim %s/%s: %w", claim.Namespace, claim.Name, err)
	}
	live := livePods(pods.Items)
	repaired, err := r.repairFabricIPs(ctx, claim, own, live)
	if err != nil {
		return ctrl.Result{}, err
	}
	own = append(own, repaired...)

	var holder *corev1.Pod
	if len(own) > 0 {
		var err error
		if holder, err = r.bindFabricIPs(ctx, own, live); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, err
		}
	}
	var ident *claimIdentity
	if len(own) > 0 {
		ident = &claimIdentity{ips: fabricAddrs(own, holder), mac: own[0].Spec.MAC}
	}
	return ctrl.Result{}, r.updateStatus(ctx, claim, ident, holder)
}

// repairFabricIPs takes back into the claim the records the agent re-created, as ordinary FabricIPs, for a pinned address its live pod still holds.
func (r *PortClaimReconciler) repairFabricIPs(ctx context.Context, claim *sdnv1alpha1.PortClaim, own []localv1alpha1.FabricIP, live []*corev1.Pod) ([]localv1alpha1.FabricIP, error) {
	if len(claim.Status.IPs) == 0 || claim.Status.MAC == "" {
		return nil, nil
	}
	owned := map[string]bool{}
	for i := range own {
		owned[own[i].Name] = true
	}
	holders := map[string]bool{}
	for _, p := range live {
		holders[string(p.UID)] = true
	}
	var repaired []localv1alpha1.FabricIP
	for _, addr := range claim.Status.IPs {
		if owned[localv1alpha1.FabricIPName(addr)] {
			continue
		}
		f := &localv1alpha1.FabricIP{}
		if err := r.Get(ctx, types.NamespacedName{Name: localv1alpha1.FabricIPName(addr)}, f); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, fmt.Errorf("get fabricip of %s: %w", addr, err)
		}
		if f.Spec.ClaimRef != nil || !holders[f.Spec.PodUID] {
			continue
		}
		delete(f.Labels, localv1alpha1.LabelFabricPodUID)
		delete(f.Labels, localv1alpha1.LabelFabricPodNamespace)
		delete(f.Labels, localv1alpha1.LabelFabricNode)
		if f.Labels == nil {
			f.Labels = map[string]string{}
		}
		f.Labels[localv1alpha1.LabelFabricClaimNamespace] = claim.Namespace
		f.Labels[localv1alpha1.LabelFabricClaimName] = claim.Name
		f.Labels[localv1alpha1.LabelFabricClaimUID] = string(claim.UID)
		f.Spec.MAC = claim.Status.MAC
		f.Spec.ClaimRef = &localv1alpha1.PortClaimRef{Namespace: claim.Namespace, Name: claim.Name, UID: string(claim.UID)}
		if err := r.Update(ctx, f); err != nil {
			return nil, fmt.Errorf("repair fabricip %s: %w", f.Name, err)
		}
		log.FromContext(ctx).Info("took a re-created fabric IP back into its portclaim", "fabricip", f.Name, "portclaim", claim.Namespace+"/"+claim.Name)
		repaired = append(repaired, *f)
	}
	return repaired, nil
}

// bindFabricIPs points a default-network claim's FabricIPs at its active pod or detaches them, and returns the pod holding them.
func (r *PortClaimReconciler) bindFabricIPs(ctx context.Context, own []localv1alpha1.FabricIP, live []*corev1.Pod) (*corev1.Pod, error) {
	active := activePod(live, own[0].Spec.Node)
	for _, p := range live {
		if string(p.UID) == own[0].Spec.PodUID && p.Spec.NodeName == own[0].Spec.Node {
			active = p // of two pods on the node, the one that took the address last keeps it
		}
	}
	for i := range own {
		f := &own[i]
		switch {
		case active == nil && (f.Spec.Node == "" || len(live) > 0):
			continue // detached already, or several candidates and none current
		case active == nil:
			f.Spec.Node = ""
		case f.Spec.Node == active.Spec.NodeName && f.Spec.PodUID == string(active.UID):
			continue
		default:
			f.Spec.Node = active.Spec.NodeName
			f.Spec.PodNamespace, f.Spec.PodName, f.Spec.PodUID = active.Namespace, active.Name, string(active.UID)
		}
		if err := r.Update(ctx, f); err != nil {
			return active, err
		}
		if active == nil {
			log.FromContext(ctx).Info("detached claimed fabric IP; no pod holds it", "fabricip", f.Name)
		} else {
			log.FromContext(ctx).Info("claimed fabric IP re-pointed", "fabricip", f.Name, "node", active.Spec.NodeName, "pod", active.Name)
		}
	}
	return active, nil
}

// fabricAddrs lists the FabricIPs' addresses in the order the holder reports them, else IPv4 first.
func fabricAddrs(fips []localv1alpha1.FabricIP, holder *corev1.Pod) []string {
	rank := func(addr string) int {
		if holder != nil {
			for i, ip := range holder.Status.PodIPs {
				if ip.IP == addr {
					return i
				}
			}
		}
		if a, err := netip.ParseAddr(addr); err == nil && a.Is4() {
			return len(fips)
		}
		return len(fips) + 1
	}
	addrs := make([]string, 0, len(fips))
	for i := range fips {
		addrs = append(addrs, fips[i].Spec.Address)
	}
	slices.SortStableFunc(addrs, func(a, b string) int { return rank(a) - rank(b) })
	return addrs
}

// release deletes a gone or terminating claim's Ports and releases its FabricIPs, then drops its finalizer.
func (r *PortClaimReconciler) release(ctx context.Context, req ctrl.Request, claim *sdnv1alpha1.PortClaim, ports []sdnv1alpha1.Port, fips []localv1alpha1.FabricIP) (ctrl.Result, error) {
	for i := range ports {
		if err := r.deletePort(ctx, &ports[i], "portclaim deleted"); err != nil {
			return ctrl.Result{}, err
		}
	}
	if len(fips) > 0 {
		var pods corev1.PodList
		if err := r.List(ctx, &pods, client.InNamespace(req.Namespace),
			client.MatchingFields{PodPortClaimIndex: req.Name}); err != nil {
			return ctrl.Result{}, fmt.Errorf("list pods of portclaim %s: %w", req, err)
		}
		live := livePods(pods.Items)
		if len(live) > 1 {
			// A migration's two pods share the address; an ordinary FabricIP can name only one, so wait for the other to end.
			log.FromContext(ctx).Info("holding the portclaim's addresses until one pod holds them", "portclaim", req, "pods", len(live))
			return ctrl.Result{}, nil
		}
		for i := range fips {
			if err := r.releaseFabricIP(ctx, &fips[i], live, "portclaim deleted"); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	if claim == nil || len(ports) > 0 || len(fips) > 0 || !slices.Contains(claim.Finalizers, sdnv1alpha1.FinalizerPortClaim) {
		return ctrl.Result{}, nil // the Port's deletion or the FabricIPs' release re-enqueues the claim
	}
	claim.Finalizers = slices.DeleteFunc(claim.Finalizers, func(f string) bool { return f == sdnv1alpha1.FinalizerPortClaim })
	if err := r.Update(ctx, claim); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, fmt.Errorf("release portclaim finalizer: %w", err)
	}
	return ctrl.Result{}, nil
}

// appendNewFamilies adds to pinned each address of a family pinned does not have yet.
func appendNewFamilies(pinned, addrs []string) []string {
	is4 := func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Is4() }
	out := slices.Clone(pinned)
	for _, a := range addrs {
		if !slices.ContainsFunc(out, func(p string) bool { return is4(p) == is4(a) }) {
			out = append(out, a)
		}
	}
	return out
}

// releaseFabricIP hands an attached claimed FabricIP to its recorded pod, else the claim's only live pod, as that pod's own; otherwise it deletes it.
func (r *PortClaimReconciler) releaseFabricIP(ctx context.Context, f *localv1alpha1.FabricIP, live []*corev1.Pod, why string) error {
	if !f.DeletionTimestamp.IsZero() {
		return nil
	}
	holder, err := r.fabricHolder(ctx, f)
	if err != nil {
		return err
	}
	if holder == nil && len(live) == 1 && f.Spec.Node != "" {
		holder = live[0]
	}
	if holder == nil {
		if err := r.Delete(ctx, f); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete fabricip %s: %w", f.Name, err)
		}
		log.FromContext(ctx).Info("deleted claimed fabric IP", "fabricip", f.Name, "reason", why)
		return nil
	}
	delete(f.Labels, localv1alpha1.LabelFabricClaimNamespace)
	delete(f.Labels, localv1alpha1.LabelFabricClaimName)
	delete(f.Labels, localv1alpha1.LabelFabricClaimUID)
	f.Labels[localv1alpha1.LabelFabricPodUID] = string(holder.UID)
	f.Labels[localv1alpha1.LabelFabricPodNamespace] = holder.Namespace
	f.Labels[localv1alpha1.LabelFabricNode] = holder.Spec.NodeName
	f.Spec.MAC, f.Spec.ClaimRef = "", nil
	f.Spec.Node, f.Spec.PodNamespace, f.Spec.PodName, f.Spec.PodUID = holder.Spec.NodeName, holder.Namespace, holder.Name, string(holder.UID)
	if err := r.Update(ctx, f); err != nil {
		return fmt.Errorf("release fabricip %s to its pod: %w", f.Name, err)
	}
	log.FromContext(ctx).Info("released claimed fabric IP to the pod holding it", "fabricip", f.Name, "pod", holder.Name, "reason", why)
	return nil
}

// fabricHolder returns the live pod a FabricIP records, or nil.
func (r *PortClaimReconciler) fabricHolder(ctx context.Context, f *localv1alpha1.FabricIP) (*corev1.Pod, error) {
	if f.Spec.PodNamespace == "" || f.Spec.PodName == "" || f.Spec.Node == "" {
		return nil, nil
	}
	pod := &corev1.Pod{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: f.Spec.PodNamespace, Name: f.Spec.PodName}, pod); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if string(pod.UID) != f.Spec.PodUID || len(livePods([]corev1.Pod{*pod})) == 0 {
		return nil, nil
	}
	return pod, nil
}

func (r *PortClaimReconciler) deletePort(ctx context.Context, p *sdnv1alpha1.Port, why string) error {
	if !p.DeletionTimestamp.IsZero() {
		return nil
	}
	if err := r.Delete(ctx, p); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete port %s: %w", p.Name, err)
	}
	log.FromContext(ctx).Info("deleted claimed port", "port", p.Name, "reason", why)
	return nil
}

// adopt binds a pre-PortClaim VM Port whose vm-name is the claim's name to the claim.
func (r *PortClaimReconciler) adopt(ctx context.Context, claim *sdnv1alpha1.PortClaim) (*sdnv1alpha1.Port, error) {
	if claim.Spec.VPCRef == nil {
		return nil, nil
	}
	var legacy sdnv1alpha1.PortList
	if err := r.List(ctx, &legacy, client.MatchingLabels{
		sdnv1alpha1.LabelVMName:       claim.Name,
		sdnv1alpha1.LabelPodNamespace: claim.Namespace,
		sdnv1alpha1.LabelVPCNamespace: claim.Spec.VPCRef.Namespace,
		sdnv1alpha1.LabelVPC:          claim.Spec.VPCRef.Name,
	}); err != nil {
		return nil, fmt.Errorf("list legacy ports for portclaim %s/%s: %w", claim.Namespace, claim.Name, err)
	}
	for i := range legacy.Items {
		p := &legacy.Items[i]
		if !p.DeletionTimestamp.IsZero() || p.Labels[sdnv1alpha1.LabelClaimUID] != "" ||
			(claim.Spec.IP != "" && claim.Spec.IP != p.Spec.IP) {
			continue
		}
		delete(p.Labels, sdnv1alpha1.LabelVMName)
		p.Labels[sdnv1alpha1.LabelClaimNamespace] = claim.Namespace
		p.Labels[sdnv1alpha1.LabelClaimName] = claim.Name
		p.Labels[sdnv1alpha1.LabelClaimUID] = string(claim.UID)
		if claim.Spec.MAC != "" {
			p.Spec.MAC = claim.Spec.MAC
		}
		if err := r.Update(ctx, p); err != nil {
			return nil, fmt.Errorf("adopt port %s: %w", p.Name, err)
		}
		log.FromContext(ctx).Info("adopted legacy VM port", "port", p.Name, "portclaim", claim.Namespace+"/"+claim.Name)
		return p, nil
	}
	return nil, nil
}

// bind points the Port at the claim's active pod or detaches it, and returns the pod holding it.
func (r *PortClaimReconciler) bind(ctx context.Context, claim *sdnv1alpha1.PortClaim, port *sdnv1alpha1.Port) (*corev1.Pod, error) {
	// A secondary address is held by the pods that name its parent.
	named := claim.Name
	if claim.Spec.ParentRef != nil {
		named = claim.Spec.ParentRef.Name
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(claim.Namespace),
		client.MatchingFields{PodPortClaimIndex: named}); err != nil {
		return nil, fmt.Errorf("list pods of portclaim %s/%s: %w", claim.Namespace, claim.Name, err)
	}
	candidates := pods.Items
	if p, err := r.preClaimPod(ctx, claim, port); err != nil {
		return nil, err
	} else if p != nil {
		candidates = append(candidates, *p)
	}
	live := livePods(candidates)
	active := activePod(live, port.Spec.Node)

	if active == nil {
		if port.Spec.Node == "" || len(live) > 0 {
			return nil, nil // detached already, or several candidates and none current
		}
		port.Spec.Node, port.Spec.NodeIP = "", ""
		if err := r.Update(ctx, port); err != nil {
			return nil, err
		}
		log.FromContext(ctx).Info("detached claimed port; no pod holds it", "port", port.Name)
		return nil, nil
	}

	nodeIP, err := r.nodeInternalIP(ctx, active.Spec.NodeName)
	if err != nil {
		return active, err
	}
	if port.Spec.Node == active.Spec.NodeName && port.Spec.NodeIP == nodeIP &&
		port.Labels[sdnv1alpha1.LabelPodUID] == string(active.UID) {
		return active, nil
	}
	moved := port.Spec.Node != active.Spec.NodeName
	port.Spec.Node = active.Spec.NodeName
	port.Spec.NodeIP = nodeIP
	port.Spec.PodNamespace = active.Namespace
	port.Spec.PodName = active.Name
	port.Labels[sdnv1alpha1.LabelPodNamespace] = active.Namespace
	port.Labels[sdnv1alpha1.LabelPodName] = active.Name
	port.Labels[sdnv1alpha1.LabelPodUID] = string(active.UID)
	if err := r.Update(ctx, port); err != nil {
		return active, err
	}
	if moved {
		log.FromContext(ctx).Info("claimed port re-pointed", "port", port.Name, "node", active.Spec.NodeName, "pod", active.Name)
	}
	return active, nil
}

// preClaimPod returns the pod the Port records when it exists and names no PortClaim, such as a pod started before its Port was adopted.
func (r *PortClaimReconciler) preClaimPod(ctx context.Context, claim *sdnv1alpha1.PortClaim, port *sdnv1alpha1.Port) (*corev1.Pod, error) {
	name, uid := port.Labels[sdnv1alpha1.LabelPodName], port.Labels[sdnv1alpha1.LabelPodUID]
	if name == "" || uid == "" || port.Labels[sdnv1alpha1.LabelPodNamespace] != claim.Namespace {
		return nil, nil
	}
	pod := &corev1.Pod{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: claim.Namespace, Name: name}, pod); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if string(pod.UID) != uid || len(PodPortClaim(pod)) > 0 {
		return nil, nil
	}
	return pod, nil
}

// livePods returns the pods that are scheduled and neither terminating nor finished.
func livePods(pods []corev1.Pod) []*corev1.Pod {
	var live []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp == nil && p.Spec.NodeName != "" &&
			p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
			live = append(live, p)
		}
	}
	return live
}

// activePod returns the live pod on the Port's node, else the only live pod, else nil.
func activePod(live []*corev1.Pod, node string) *corev1.Pod {
	for _, p := range live {
		if node != "" && p.Spec.NodeName == node {
			return p
		}
	}
	if len(live) == 1 {
		return live[0]
	}
	return nil
}

func (r *PortClaimReconciler) updateStatus(ctx context.Context, claim *sdnv1alpha1.PortClaim, ident *claimIdentity, holder *corev1.Pod) error {
	status := *claim.Status.DeepCopy()
	if ident != nil && len(ident.ips) > 0 {
		if len(status.IPs) == 0 && status.IP != "" {
			status.IPs = []string{status.IP}
		}
		status.IPs = appendNewFamilies(status.IPs, ident.ips)
		status.IP, status.MAC = status.IPs[0], ident.mac
	}
	cond := metav1.Condition{Type: sdnv1alpha1.PortClaimConditionBound, Status: metav1.ConditionTrue,
		Reason: "PodBound", Message: "a live pod holds the claim's address", ObservedGeneration: claim.Generation}
	switch {
	case ident == nil:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "NoPort", "no pod has bound the claim yet"
	case holder == nil:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "Detached", "the claim's address is reserved; no pod holds it"
	case len(PodPortClaim(holder)) == 0:
		cond.Reason, cond.Message = "PreClaimPod", "a pod that does not name the claim holds its Port; restart the workload before migrating it"
	}
	meta.SetStatusCondition(&status.Conditions, cond)
	if status.IP == claim.Status.IP && slices.Equal(status.IPs, claim.Status.IPs) && status.MAC == claim.Status.MAC &&
		meta.IsStatusConditionPresentAndEqual(claim.Status.Conditions, cond.Type, cond.Status) &&
		meta.FindStatusCondition(claim.Status.Conditions, cond.Type).Reason == cond.Reason &&
		meta.FindStatusCondition(claim.Status.Conditions, cond.Type).ObservedGeneration == cond.ObservedGeneration {
		return nil
	}
	claim.Status = status
	if err := r.Status().Update(ctx, claim); err != nil && !apierrors.IsConflict(err) {
		return fmt.Errorf("update portclaim status: %w", err)
	}
	return nil
}

func (r *PortClaimReconciler) nodeInternalIP(ctx context.Context, name string) (string, error) {
	var node corev1.Node
	if err := r.Get(ctx, types.NamespacedName{Name: name}, &node); err != nil {
		return "", fmt.Errorf("get node %q: %w", name, err)
	}
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeInternalIP {
			return a.Address, nil
		}
	}
	return "", fmt.Errorf("node %q has no InternalIP", name)
}

// SetupWithManager registers the reconciler, re-enqueued by changes to its Ports and pods.
func (r *PortClaimReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &corev1.Pod{}, PodPortClaimIndex, PodPortClaim); err != nil {
		return fmt.Errorf("index pods by portclaim: %w", err)
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&sdnv1alpha1.PortClaim{}).
		Watches(&sdnv1alpha1.Port{}, handler.EnqueueRequestsFromMapFunc(mapPortToClaim)).
		Watches(&localv1alpha1.FabricIP{}, handler.EnqueueRequestsFromMapFunc(mapFabricIPToClaim)).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.mapPodToClaim)).
		Named("portclaim").
		Complete(r)
}

// mapPortToClaim enqueues the claim a Port belongs to, or the one that would adopt it.
func mapPortToClaim(_ context.Context, obj client.Object) []ctrl.Request {
	l := obj.GetLabels()
	switch {
	case l[sdnv1alpha1.LabelClaimName] != "":
		return []ctrl.Request{{NamespacedName: types.NamespacedName{Namespace: l[sdnv1alpha1.LabelClaimNamespace], Name: l[sdnv1alpha1.LabelClaimName]}}}
	case l[sdnv1alpha1.LabelVMName] != "":
		return []ctrl.Request{{NamespacedName: types.NamespacedName{Namespace: l[sdnv1alpha1.LabelPodNamespace], Name: l[sdnv1alpha1.LabelVMName]}}}
	}
	return nil
}

// mapFabricIPToClaim enqueues the claim a FabricIP belongs to.
func mapFabricIPToClaim(_ context.Context, obj client.Object) []ctrl.Request {
	f, ok := obj.(*localv1alpha1.FabricIP)
	if !ok || f.Spec.ClaimRef == nil {
		return nil
	}
	return []ctrl.Request{{NamespacedName: types.NamespacedName{Namespace: f.Spec.ClaimRef.Namespace, Name: f.Spec.ClaimRef.Name}}}
}

// mapPodToClaim enqueues the claims a pod's annotations name, or the claim of the Port an ending pre-claim pod holds.
func (r *PortClaimReconciler) mapPodToClaim(ctx context.Context, obj client.Object) []ctrl.Request {
	if names := PodPortClaim(obj); len(names) > 0 {
		reqs := make([]ctrl.Request, 0, len(names))
		for _, name := range names {
			reqs = append(reqs, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: obj.GetNamespace(), Name: name}})
		}
		// Their secondary addresses move with them.
		var claims sdnv1alpha1.PortClaimList
		if err := r.List(ctx, &claims, client.InNamespace(obj.GetNamespace())); err != nil {
			return reqs
		}
		for i := range claims.Items {
			if ref := claims.Items[i].Spec.ParentRef; ref != nil && slices.Contains(names, ref.Name) {
				reqs = append(reqs, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&claims.Items[i])})
			}
		}
		return reqs
	}
	if pod, ok := obj.(*corev1.Pod); !ok || len(livePods([]corev1.Pod{*pod})) > 0 {
		return nil
	}
	var ports sdnv1alpha1.PortList
	if err := r.List(ctx, &ports, client.MatchingLabels{sdnv1alpha1.LabelPodUID: string(obj.GetUID())}); err != nil {
		return nil
	}
	var reqs []ctrl.Request
	for i := range ports.Items {
		reqs = append(reqs, mapPortToClaim(ctx, &ports.Items[i])...)
	}
	return reqs
}
