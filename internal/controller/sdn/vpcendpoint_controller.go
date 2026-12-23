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
	"net"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	"github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// VPCEndpointReconciler gives each VPCEndpoint a ServiceVIP in its VPC whose
// backends are the offered Service's default-network endpoints
// (docs/vpc-endpoints.md).
type VPCEndpointReconciler struct {
	client.Client
	// Reader is an uncached reader for address allocation; nil uses Client.
	Reader client.Reader
}

func (r *VPCEndpointReconciler) reader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

// Reconcile handles one VPCEndpoint.
func (r *VPCEndpointReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ep := &sdnv1alpha1.VPCEndpoint{}
	if err := r.Get(ctx, req.NamespacedName, ep); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.reapVIPs(ctx, req.Namespace, req.Name)
		}
		return ctrl.Result{}, err
	}

	// unresolved releases the address and reports why.
	unresolved := func(reason, msg string) (ctrl.Result, error) {
		if err := r.reapVIPs(ctx, ep.Namespace, ep.Name); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.report(ctx, ep, "", reason, msg)
	}

	vpc := &sdnv1alpha1.VPC{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: ep.Namespace, Name: ep.Spec.VPCRef.Name}, vpc); err != nil {
		if apierrors.IsNotFound(err) {
			return unresolved(sdnv1alpha1.VPCEndpointReasonVPCNotFound,
				fmt.Sprintf("VPC %q not found in namespace %q", ep.Spec.VPCRef.Name, ep.Namespace))
		}
		return ctrl.Result{}, err
	}
	if vpc.Status.VNI == 0 || len(vpc.Spec.CIDRs) == 0 {
		return ctrl.Result{}, r.report(ctx, ep, ep.Status.IP, sdnv1alpha1.VPCEndpointReasonVPCNotReady,
			fmt.Sprintf("VPC %q is not realized yet", vpc.Name))
	}

	offer := &sdnv1alpha1.EndpointService{}
	if err := r.Get(ctx, types.NamespacedName{Name: ep.Spec.EndpointServiceName}, offer); err != nil {
		if apierrors.IsNotFound(err) {
			return unresolved(sdnv1alpha1.VPCEndpointReasonEndpointServiceNotFound,
				fmt.Sprintf("EndpointService %q not found", ep.Spec.EndpointServiceName))
		}
		return ctrl.Result{}, err
	}
	ref := offer.Spec.ServiceRef
	svc := &corev1.Service{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, svc); err != nil {
		if apierrors.IsNotFound(err) {
			return unresolved(sdnv1alpha1.VPCEndpointReasonServiceNotFound,
				fmt.Sprintf("Service %s/%s not found", ref.Namespace, ref.Name))
		}
		return ctrl.Result{}, err
	}
	if svc.Spec.ClusterIP == corev1.ClusterIPNone || svc.Spec.Type == corev1.ServiceTypeExternalName {
		return unresolved(sdnv1alpha1.VPCEndpointReasonServiceHeadless,
			fmt.Sprintf("Service %s/%s has no cluster IP; an endpoint needs one address to stand for the Service", ref.Namespace, ref.Name))
	}

	svip, err := r.ensureVIP(ctx, ep, svc, vpc)
	if err != nil {
		return ctrl.Result{}, err
	}
	if svip == nil {
		if err := r.report(ctx, ep, "", sdnv1alpha1.VPCEndpointReasonAddressPending, "allocating an address"); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	if taken, err := ipHeldByPort(ctx, r.reader(), vpc, svip.Spec.IP); err != nil {
		return ctrl.Result{}, err
	} else if taken {
		if err := r.Delete(ctx, svip); err != nil && !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}

	backends, err := r.resolveBackends(ctx, svc, svip.Spec.IP)
	if err != nil {
		return ctrl.Result{}, err
	}
	phase := sdnv1alpha1.ServiceVIPPhasePending
	if len(backends) > 0 {
		phase = sdnv1alpha1.ServiceVIPPhaseReady
	}
	if !slices.EqualFunc(svip.Status.Backends, backends, backendEqual) || svip.Status.Phase != phase {
		svip.Status.Backends = backends
		svip.Status.Phase = phase
		if err := r.Status().Update(ctx, svip); err != nil {
			return ctrl.Result{}, err
		}
	}

	if len(backends) == 0 {
		return ctrl.Result{}, r.report(ctx, ep, svip.Spec.IP, sdnv1alpha1.VPCEndpointReasonNoBackends,
			fmt.Sprintf("Service %s/%s has no ready endpoint of the address family of %s", ref.Namespace, ref.Name, svip.Spec.IP))
	}
	return ctrl.Result{}, r.report(ctx, ep, svip.Spec.IP, sdnv1alpha1.VPCEndpointReasonReady, "")
}

// report writes status.ip and the Ready condition when either changed.
func (r *VPCEndpointReconciler) report(ctx context.Context, ep *sdnv1alpha1.VPCEndpoint, ip, reason, msg string) error {
	status := metav1.ConditionFalse
	if reason == sdnv1alpha1.VPCEndpointReasonReady {
		status = metav1.ConditionTrue
	}
	cur := meta.FindStatusCondition(ep.Status.Conditions, sdnv1alpha1.VPCEndpointConditionReady)
	if ep.Status.IP == ip && cur != nil && cur.Status == status && cur.Reason == reason &&
		cur.Message == msg && cur.ObservedGeneration == ep.Generation {
		return nil
	}
	ep.Status.IP = ip
	meta.SetStatusCondition(&ep.Status.Conditions, metav1.Condition{
		Type:               sdnv1alpha1.VPCEndpointConditionReady,
		Status:             status,
		Reason:             reason,
		Message:            msg,
		ObservedGeneration: ep.Generation,
	})
	return r.Status().Update(ctx, ep)
}

func endpointVIPLabels(ns, name string) client.MatchingLabels {
	return client.MatchingLabels{
		sdnv1alpha1.LabelEndpointNamespace: ns,
		sdnv1alpha1.LabelEndpointName:      name,
	}
}

// reapVIPs deletes every ServiceVIP of the endpoint.
func (r *VPCEndpointReconciler) reapVIPs(ctx context.Context, ns, name string) error {
	vips := &sdnv1alpha1.ServiceVIPList{}
	if err := r.List(ctx, vips, endpointVIPLabels(ns, name)); err != nil {
		return err
	}
	for i := range vips.Items {
		if err := r.Delete(ctx, &vips.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

// ensureVIP returns the endpoint's ServiceVIP, allocating one when absent; nil, nil means retry.
func (r *VPCEndpointReconciler) ensureVIP(ctx context.Context, ep *sdnv1alpha1.VPCEndpoint, svc *corev1.Service, vpc *sdnv1alpha1.VPC) (*sdnv1alpha1.ServiceVIP, error) {
	vips := &sdnv1alpha1.ServiceVIPList{}
	if err := r.reader().List(ctx, vips, endpointVIPLabels(ep.Namespace, ep.Name)); err != nil {
		return nil, err
	}
	svcRef := sdnv1alpha1.ServiceRef{Namespace: svc.Namespace, Name: svc.Name}
	ports := vipPorts(svc)
	affinity := string(svc.Spec.SessionAffinity)
	var keep *sdnv1alpha1.ServiceVIP
	for i := range vips.Items {
		v := &vips.Items[i]
		if keep == nil && v.Spec.VPCRef.Namespace == vpc.Namespace && v.Spec.VPCRef.Name == vpc.Name {
			keep = v
			continue
		}
		if err := r.Delete(ctx, v); err != nil && !apierrors.IsNotFound(err) {
			return nil, err
		}
	}
	if keep != nil {
		if keep.Spec.ServiceRef != svcRef || !slices.Equal(keep.Spec.Ports, ports) || keep.Spec.SessionAffinity != affinity {
			keep.Spec.ServiceRef = svcRef
			keep.Spec.Ports = ports
			keep.Spec.SessionAffinity = affinity
			if err := r.Update(ctx, keep); err != nil {
				return nil, err
			}
		}
		return keep, nil
	}

	ip, err := allocateVIP(ctx, r.reader(), vpc)
	if err != nil {
		return nil, err
	}
	svip := &sdnv1alpha1.ServiceVIP{
		ObjectMeta: metav1.ObjectMeta{
			Name: sdn.ServiceVIPName(vpc.Status.VNI, ip),
			Labels: map[string]string{
				sdnv1alpha1.LabelVPC:               vpc.Name,
				sdnv1alpha1.LabelVPCNamespace:      vpc.Namespace,
				sdnv1alpha1.LabelEndpointNamespace: ep.Namespace,
				sdnv1alpha1.LabelEndpointName:      ep.Name,
			},
		},
		Spec: sdnv1alpha1.ServiceVIPSpec{
			VPCRef:          sdnv1alpha1.VPCRef{Namespace: vpc.Namespace, Name: vpc.Name},
			IP:              ip,
			ServiceRef:      svcRef,
			Ports:           ports,
			SessionAffinity: affinity,
			EndpointRef:     &sdnv1alpha1.VPCEndpointRef{Namespace: ep.Namespace, Name: ep.Name},
		},
	}
	if err := r.Create(ctx, svip); err != nil {
		if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("create ServiceVIP: %w", err)
	}
	return svip, nil
}

// resolveBackends lists the Service's ready endpoint addresses of the VIP's family with per-port targets.
func (r *VPCEndpointReconciler) resolveBackends(ctx context.Context, svc *corev1.Service, vip string) ([]sdnv1alpha1.VIPBackend, error) {
	slicesList := &discoveryv1.EndpointSliceList{}
	if err := r.List(ctx, slicesList, client.InNamespace(svc.Namespace), client.MatchingLabels{
		discoveryv1.LabelServiceName: svc.Name,
	}); err != nil {
		return nil, err
	}
	family := discoveryv1.AddressTypeIPv6
	if ip := net.ParseIP(vip); ip != nil && ip.To4() != nil {
		family = discoveryv1.AddressTypeIPv4
	}

	var out []sdnv1alpha1.VIPBackend
	seen := map[string]bool{}
	for _, slice := range slicesList.Items {
		if slice.AddressType != family {
			continue
		}
		target := map[string]int32{}
		for _, sp := range slice.Ports {
			if sp.Port == nil {
				continue
			}
			name := ""
			if sp.Name != nil {
				name = *sp.Name
			}
			target[name] = *sp.Port
		}
		var bps []sdnv1alpha1.VIPBackendPort
		for _, vp := range vipPorts(svc) {
			if t, ok := target[vp.Name]; ok {
				bps = append(bps, sdnv1alpha1.VIPBackendPort{Protocol: vp.Protocol, Port: vp.Port, TargetPort: t})
			}
		}
		if len(bps) == 0 {
			continue
		}
		for _, e := range slice.Endpoints {
			ready := e.Conditions.Ready == nil || *e.Conditions.Ready
			if !ready && !svc.Spec.PublishNotReadyAddresses {
				continue
			}
			for _, a := range e.Addresses {
				ip := net.ParseIP(a)
				if ip == nil || seen[ip.String()] {
					continue
				}
				seen[ip.String()] = true
				out = append(out, sdnv1alpha1.VIPBackend{IP: ip.String(), Ports: bps})
			}
		}
	}
	slices.SortFunc(out, func(a, b sdnv1alpha1.VIPBackend) int { return strings.Compare(a.IP, b.IP) })
	return out, nil
}

// SetupWithManager wires the reconciler.
func (r *VPCEndpointReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// endpointsOf enqueues the VPCEndpoints that pass keep.
	endpointsOf := func(ctx context.Context, keep func(*sdnv1alpha1.VPCEndpoint) bool, opts ...client.ListOption) []ctrl.Request {
		eps := &sdnv1alpha1.VPCEndpointList{}
		if err := r.List(ctx, eps, opts...); err != nil {
			return nil
		}
		var reqs []ctrl.Request
		for i := range eps.Items {
			if keep(&eps.Items[i]) {
				reqs = append(reqs, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&eps.Items[i])})
			}
		}
		return reqs
	}
	// ofService enqueues the VPCEndpoints whose EndpointService offers the Service.
	ofService := func(ctx context.Context, ns, name string) []ctrl.Request {
		if name == "" {
			return nil
		}
		offers := &sdnv1alpha1.EndpointServiceList{}
		if err := r.List(ctx, offers); err != nil {
			return nil
		}
		names := map[string]bool{}
		for _, o := range offers.Items {
			if o.Spec.ServiceRef.Namespace == ns && o.Spec.ServiceRef.Name == name {
				names[o.Name] = true
			}
		}
		if len(names) == 0 {
			return nil
		}
		return endpointsOf(ctx, func(ep *sdnv1alpha1.VPCEndpoint) bool { return names[ep.Spec.EndpointServiceName] })
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&sdnv1alpha1.VPCEndpoint{}).
		Watches(&sdnv1alpha1.ServiceVIP{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			name := obj.GetLabels()[sdnv1alpha1.LabelEndpointName]
			if name == "" {
				return nil
			}
			return []ctrl.Request{{NamespacedName: types.NamespacedName{
				Namespace: obj.GetLabels()[sdnv1alpha1.LabelEndpointNamespace], Name: name,
			}}}
		})).
		Watches(&sdnv1alpha1.EndpointService{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return endpointsOf(ctx, func(ep *sdnv1alpha1.VPCEndpoint) bool { return ep.Spec.EndpointServiceName == obj.GetName() })
		})).
		Watches(&sdnv1alpha1.VPC{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return endpointsOf(ctx, func(ep *sdnv1alpha1.VPCEndpoint) bool { return ep.Spec.VPCRef.Name == obj.GetName() },
				client.InNamespace(obj.GetNamespace()))
		})).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return ofService(ctx, obj.GetNamespace(), obj.GetName())
		})).
		Watches(&discoveryv1.EndpointSlice{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return ofService(ctx, obj.GetNamespace(), obj.GetLabels()[discoveryv1.LabelServiceName])
		})).
		Watches(&sdnv1alpha1.Port{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			port, ok := obj.(*sdnv1alpha1.Port)
			if !ok || port.Spec.IP == "" {
				return nil
			}
			vips := &sdnv1alpha1.ServiceVIPList{}
			if err := r.List(ctx, vips, client.MatchingLabels{
				sdnv1alpha1.LabelVPC:          port.Spec.VPCRef.Name,
				sdnv1alpha1.LabelVPCNamespace: port.Spec.VPCRef.Namespace,
			}); err != nil {
				return nil
			}
			var reqs []ctrl.Request
			for i := range vips.Items {
				v := &vips.Items[i]
				if v.Spec.IP == port.Spec.IP && v.Spec.EndpointRef != nil {
					reqs = append(reqs, ctrl.Request{NamespacedName: types.NamespacedName{
						Namespace: v.Spec.EndpointRef.Namespace, Name: v.Spec.EndpointRef.Name,
					}})
				}
			}
			return reqs
		})).
		Named("vpcendpoint").
		Complete(r)
}
