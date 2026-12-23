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
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/sdnref"
)

// SecurityGroupReconciler allocates each SecurityGroup an id unique in its VPC and reports readiness.
type SecurityGroupReconciler struct {
	client.Client

	// Reader reads live for ALLOCATION (never the lagging informer cache — the
	// VNI-duplicate lesson). Falls back to Client (tests).
	Reader client.Reader
}

// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=securitygroups,verbs=get;list;watch;update
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=securitygroups/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=ports,verbs=get;list;watch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=ports/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

func (r *SecurityGroupReconciler) reader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

func (r *SecurityGroupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var sg sdnv1alpha1.SecurityGroup
	if err := r.Get(ctx, req.NamespacedName, &sg); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if sg.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}

	// Allocate an id, or repair a duplicate (younger claim yields), or keep the
	// current one.
	id := sg.Status.ID
	if !sdnref.ObjectName(sg.Spec.VPCRef.Name) {
		id = 0 // a name no VPC can have holds no id
	} else if id == 0 {
		var err error
		if id, err = r.allocateID(ctx, &sg); err != nil {
			return ctrl.Result{}, err
		}
	} else if lost, err := r.lostIDToDuplicate(ctx, &sg); err != nil {
		return ctrl.Result{}, err
	} else if lost {
		id = 0 // release and re-allocate next pass
	}

	changed := sg.Status.ID != id
	sg.Status.ID = id
	phase := sdnv1alpha1.SecurityGroupPhasePending
	if id != 0 {
		phase = sdnv1alpha1.SecurityGroupPhaseReady
	}
	if sg.Status.Phase != phase {
		sg.Status.Phase = phase
		changed = true
	}
	if changed {
		if err := r.Status().Update(ctx, &sg); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, fmt.Errorf("update SecurityGroup status: %w", err)
		}
		logger.Info("SecurityGroup id assigned", "name", sg.Name, "namespace", sg.Namespace, "id", id)
	}
	return ctrl.Result{}, nil
}

// allocateID returns the lowest id not used by another SecurityGroup of sg's VPC, or 0 when none is free.
func (r *SecurityGroupReconciler) allocateID(ctx context.Context, sg *sdnv1alpha1.SecurityGroup) (int32, error) {
	used, err := r.usedIDs(ctx, sg)
	if err != nil {
		return 0, err
	}
	for id := int32(1); id <= sdnv1alpha1.MaxSecurityGroupsPerVPC; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, nil // VPC is out of group ids
}

// usedIDs is the set of ids taken by other SecurityGroups in sg's VPC.
func (r *SecurityGroupReconciler) usedIDs(ctx context.Context, sg *sdnv1alpha1.SecurityGroup) (map[int32]bool, error) {
	var list sdnv1alpha1.SecurityGroupList
	if err := r.reader().List(ctx, &list, client.InNamespace(sg.Namespace)); err != nil {
		return nil, fmt.Errorf("list SecurityGroups: %w", err)
	}
	used := map[int32]bool{}
	for i := range list.Items {
		o := &list.Items[i]
		if o.Name == sg.Name || o.Spec.VPCRef.Name != sg.Spec.VPCRef.Name {
			continue
		}
		if o.Status.ID != 0 {
			used[o.Status.ID] = true
		}
	}
	return used, nil
}

// lostIDToDuplicate reports whether sg shares its id with another group in the
// same VPC that wins the deterministic tiebreak (older creationTimestamp, then
// name). Exactly one side yields, so repair converges without a fight.
func (r *SecurityGroupReconciler) lostIDToDuplicate(ctx context.Context, sg *sdnv1alpha1.SecurityGroup) (bool, error) {
	var list sdnv1alpha1.SecurityGroupList
	if err := r.reader().List(ctx, &list, client.InNamespace(sg.Namespace)); err != nil {
		return false, fmt.Errorf("list SecurityGroups: %w", err)
	}
	for i := range list.Items {
		o := &list.Items[i]
		if o.Name == sg.Name || o.Spec.VPCRef.Name != sg.Spec.VPCRef.Name || o.Status.ID != sg.Status.ID {
			continue
		}
		if sgClaimOlder(o, sg) {
			return true, nil // the other group's claim wins; yield
		}
	}
	return false, nil
}

// sgClaimOlder reports whether a's claim beats b's: older creationTimestamp
// first, then name as a stable tiebreak.
func sgClaimOlder(a, b *sdnv1alpha1.SecurityGroup) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// mapPortToSG re-enqueues nothing for the SecurityGroup controller; SG changes
// re-enqueue Ports through the membership controller instead.

func (r *SecurityGroupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sdnv1alpha1.SecurityGroup{}).
		Named("securitygroup").
		Complete(r)
}

// PortMembershipReconciler resolves the SecurityGroups a Port names into Port.status.groups.
type PortMembershipReconciler struct {
	client.Client
}

// declaredGroups returns the SecurityGroup names a Port is attached to: its PortClaim's, or else its pod's annotation.
func (r *PortMembershipReconciler) declaredGroups(ctx context.Context, port *sdnv1alpha1.Port) ([]string, error) {
	if ns, name := port.Labels[sdnv1alpha1.LabelClaimNamespace], port.Labels[sdnv1alpha1.LabelClaimName]; ns != "" && name != "" {
		var claim sdnv1alpha1.PortClaim
		if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &claim); err != nil {
			return nil, client.IgnoreNotFound(err)
		}
		if ref := claim.Spec.ParentRef; ref != nil {
			var parent sdnv1alpha1.PortClaim
			if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &parent); err != nil {
				return nil, client.IgnoreNotFound(err)
			}
			return parent.Spec.SecurityGroups, nil
		}
		return claim.Spec.SecurityGroups, nil
	}
	// The annotation speaks for the pod's primary interface; its group names belong to that interface's VPC.
	if port.Labels[sdnv1alpha1.LabelPodInterface] != "" {
		return nil, nil
	}
	value := port.Annotations[sdnv1alpha1.AnnotationSecurityGroups]
	if ns, name := port.Labels[sdnv1alpha1.LabelPodNamespace], port.Labels[sdnv1alpha1.LabelPodName]; ns != "" && name != "" {
		var pod corev1.Pod
		if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &pod); err == nil && pod.DeletionTimestamp == nil {
			value = pod.Annotations[sdnv1alpha1.AnnotationSecurityGroups]
		}
	}
	return sdnref.ParseSecurityGroups(value)
}

func (r *PortMembershipReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var port sdnv1alpha1.Port
	if err := r.Get(ctx, req.NamespacedName, &port); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if port.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}

	cond := metav1.Condition{
		Type:               sdnv1alpha1.PortConditionGroupsResolved,
		Status:             metav1.ConditionTrue,
		Reason:             "Resolved",
		ObservedGeneration: port.Generation,
	}
	var ids []int32
	names, err := r.declaredGroups(ctx, &port)
	if err != nil {
		// An invalid declaration closes the Port: an unfiltered one would be the opposite of what was asked.
		ids = []int32{sdnv1alpha1.SecurityGroupIDUnresolved}
		cond.Status = metav1.ConditionFalse
		cond.Reason = "InvalidAnnotation"
		cond.Message = fmt.Sprintf("%s: %v", sdnv1alpha1.AnnotationSecurityGroups, err)
	} else if len(names) != 0 {
		var groups sdnv1alpha1.SecurityGroupList
		if err := r.List(ctx, &groups, client.InNamespace(port.Spec.VPCRef.Namespace)); err != nil {
			return ctrl.Result{}, fmt.Errorf("list SecurityGroups: %w", err)
		}
		byName := map[string]int32{}
		for i := range groups.Items {
			sg := &groups.Items[i]
			if sg.Spec.VPCRef.Name == port.Spec.VPCRef.Name && sg.Status.ID != 0 {
				byName[sg.Name] = sg.Status.ID
			}
		}
		var missing []string
		for _, name := range names {
			if id, ok := byName[name]; ok {
				ids = append(ids, id)
			} else {
				missing = append(missing, name)
			}
		}
		if len(missing) != 0 {
			ids = append(ids, sdnv1alpha1.SecurityGroupIDUnresolved)
			cond.Status = metav1.ConditionFalse
			cond.Reason = "GroupNotFound"
			cond.Message = fmt.Sprintf("no SecurityGroup with an id in VPC %s/%s: %s", port.Spec.VPCRef.Namespace, port.Spec.VPCRef.Name, strings.Join(missing, ", "))
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}

	// A Port that names no groups carries the condition only to report that an earlier problem is gone.
	changed := false
	if len(ids) != 0 || apimeta.FindStatusCondition(port.Status.Conditions, cond.Type) != nil {
		changed = apimeta.SetStatusCondition(&port.Status.Conditions, cond)
	}
	if slices.Equal(port.Status.Groups, ids) && !changed {
		return ctrl.Result{}, nil
	}
	port.Status.Groups = ids
	if err := r.Status().Update(ctx, &port); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, fmt.Errorf("update Port status.groups: %w", err)
	}
	logger.Info("Port membership resolved", "port", port.Name, "groups", ids)
	return ctrl.Result{}, nil
}

// mapSGToPorts re-enqueues every Port in a SecurityGroup's VPC: the group's id may have changed.
func (r *PortMembershipReconciler) mapSGToPorts(ctx context.Context, obj client.Object) []ctrl.Request {
	sg, ok := obj.(*sdnv1alpha1.SecurityGroup)
	if !ok {
		return nil
	}
	var ports sdnv1alpha1.PortList
	if err := r.List(ctx, &ports); err != nil {
		return nil
	}
	var reqs []ctrl.Request
	for i := range ports.Items {
		p := &ports.Items[i]
		if p.Spec.VPCRef.Namespace == sg.Namespace && p.Spec.VPCRef.Name == sg.Spec.VPCRef.Name {
			reqs = append(reqs, ctrl.Request{NamespacedName: types.NamespacedName{Name: p.Name}})
		}
	}
	return reqs
}

// mapPodToPorts re-enqueues the Ports of a pod: its annotation may have changed.
func (r *PortMembershipReconciler) mapPodToPorts(ctx context.Context, obj client.Object) []ctrl.Request {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return nil
	}
	var ports sdnv1alpha1.PortList
	if err := r.List(ctx, &ports, client.MatchingLabels{
		sdnv1alpha1.LabelPodNamespace: pod.Namespace,
		sdnv1alpha1.LabelPodName:      pod.Name,
	}); err != nil {
		return nil
	}
	var reqs []ctrl.Request
	for i := range ports.Items {
		reqs = append(reqs, ctrl.Request{NamespacedName: types.NamespacedName{Name: ports.Items[i].Name}})
	}
	return reqs
}

// mapClaimToPorts re-enqueues the Ports of a PortClaim's namespace that belong to a claim: the claim's or its secondary addresses'.
func (r *PortMembershipReconciler) mapClaimToPorts(ctx context.Context, obj client.Object) []ctrl.Request {
	var ports sdnv1alpha1.PortList
	if err := r.List(ctx, &ports, client.MatchingLabels{sdnv1alpha1.LabelClaimNamespace: obj.GetNamespace()}); err != nil {
		return nil
	}
	var reqs []ctrl.Request
	for i := range ports.Items {
		reqs = append(reqs, ctrl.Request{NamespacedName: types.NamespacedName{Name: ports.Items[i].Name}})
	}
	return reqs
}

func (r *PortMembershipReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sdnv1alpha1.Port{}).
		Watches(&sdnv1alpha1.SecurityGroup{}, handler.EnqueueRequestsFromMapFunc(r.mapSGToPorts)).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.mapPodToPorts)).
		Watches(&sdnv1alpha1.PortClaim{}, handler.EnqueueRequestsFromMapFunc(r.mapClaimToPorts)).
		Named("portmembership").
		Complete(r)
}
