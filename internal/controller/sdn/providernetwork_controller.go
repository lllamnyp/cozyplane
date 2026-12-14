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

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// ProviderNetworkReconciler reports, on each ProviderNetwork, whether its two
// halves agree (Bound), the bound VPC's network id, and how many selected
// nodes realized the link (docs/vlan-vpc.md §4.1). Status only: the agents and
// the CNI key the datapath on the two specs, never on this.
type ProviderNetworkReconciler struct {
	client.Client
}

// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=providernetworks,verbs=get;list;watch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=providernetworks/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch

// Reconcile recomputes one network's status.
func (r *ProviderNetworkReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	pn := &sdnv1alpha1.ProviderNetwork{}
	if err := r.Get(ctx, req.NamespacedName, pn); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	var vpc *sdnv1alpha1.VPC
	if ref := pn.Spec.VPCRef; ref != nil {
		v := &sdnv1alpha1.VPC{}
		err := r.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, v)
		switch {
		case err == nil:
			vpc = v
		case !apierrors.IsNotFound(err):
			return ctrl.Result{}, fmt.Errorf("get VPC %s/%s: %w", ref.Namespace, ref.Name, err)
		}
	}
	bound, reason, msg := sdnv1alpha1.ProviderNetworkBinding(pn, vpc)

	sel, err := metav1.LabelSelectorAsSelector(&pn.Spec.Link.NodeSelector)
	if err != nil {
		return ctrl.Result{}, nil // the registry validates selectors; nothing to retry
	}
	var nodes corev1.NodeList
	if err := r.List(ctx, &nodes, client.MatchingLabelsSelector{Selector: sel}); err != nil {
		return ctrl.Result{}, fmt.Errorf("list nodes: %w", err)
	}
	var selected, ready int32
	for i := range nodes.Items {
		selected++
		if _, ok := nodes.Items[i].Labels[pn.NodeLabel()]; ok {
			ready++
		}
	}

	st := pn.Status.DeepCopy()
	st.VPCVNI = 0
	if bound {
		st.VPCVNI = vpc.Status.VNI
	}
	st.Nodes = sdnv1alpha1.ProviderNetworkNodes{Ready: ready, Selected: selected}
	apimeta.SetStatusCondition(&st.Conditions, metav1.Condition{
		Type: sdnv1alpha1.ProviderNetworkConditionBound, Status: condStatus(bound),
		Reason: reason, Message: msg, ObservedGeneration: pn.Generation,
	})
	realized := bound && selected > 0 && ready == selected
	rReason, rMsg := "AllNodesReady", fmt.Sprintf("%d of %d selected nodes carry the link", ready, selected)
	switch {
	case !bound:
		rReason, rMsg = "NotBound", "agents realize the link only for a bound network"
	case selected == 0:
		rReason, rMsg = "NoNodesSelected", "the node selector matches no node"
	case ready < selected:
		rReason = "NodesPending"
	}
	apimeta.SetStatusCondition(&st.Conditions, metav1.Condition{
		Type: sdnv1alpha1.ProviderNetworkConditionRealized, Status: condStatus(realized),
		Reason: rReason, Message: rMsg, ObservedGeneration: pn.Generation,
	})

	if equalProviderNetworkStatus(&pn.Status, st) {
		return ctrl.Result{}, nil
	}
	pn.Status = *st
	if err := r.Status().Update(ctx, pn); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, fmt.Errorf("update ProviderNetwork status: %w", err)
	}
	return ctrl.Result{}, nil
}

func equalProviderNetworkStatus(a, b *sdnv1alpha1.ProviderNetworkStatus) bool {
	if a.VPCVNI != b.VPCVNI || a.Nodes != b.Nodes || len(a.Conditions) != len(b.Conditions) {
		return false
	}
	for i := range b.Conditions {
		c := apimeta.FindStatusCondition(a.Conditions, b.Conditions[i].Type)
		if c == nil || c.Status != b.Conditions[i].Status || c.Reason != b.Conditions[i].Reason ||
			c.Message != b.Conditions[i].Message || c.ObservedGeneration != b.Conditions[i].ObservedGeneration {
			return false
		}
	}
	return true
}

func condStatus(b bool) metav1.ConditionStatus {
	if b {
		return metav1.ConditionTrue
	}
	return metav1.ConditionFalse
}

// SetupWithManager watches networks, the VPCs they bind and the nodes they
// select.
func (r *ProviderNetworkReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sdnv1alpha1.ProviderNetwork{}).
		Watches(&sdnv1alpha1.VPC{}, handler.EnqueueRequestsFromMapFunc(r.networksOfVPC)).
		Watches(&corev1.Node{}, handler.EnqueueRequestsFromMapFunc(r.allNetworks)).
		Named("providernetwork").
		Complete(r)
}

// networksOfVPC maps a VPC to the network it names and the networks naming it.
func (r *ProviderNetworkReconciler) networksOfVPC(ctx context.Context, obj client.Object) []reconcile.Request {
	vpc, ok := obj.(*sdnv1alpha1.VPC)
	if !ok {
		return nil
	}
	var out []reconcile.Request
	if ref := vpc.Spec.ProviderNetworkRef; ref != nil {
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: ref.Name}})
	}
	var list sdnv1alpha1.ProviderNetworkList
	if err := r.List(ctx, &list); err != nil {
		return out
	}
	for i := range list.Items {
		if ref := list.Items[i].Spec.VPCRef; ref != nil && ref.Namespace == vpc.Namespace && ref.Name == vpc.Name {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: list.Items[i].Name}})
		}
	}
	return out
}

func (r *ProviderNetworkReconciler) allNetworks(ctx context.Context, _ client.Object) []reconcile.Request {
	var list sdnv1alpha1.ProviderNetworkList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	out := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: list.Items[i].Name}})
	}
	return out
}
