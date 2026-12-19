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

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// ServiceVIPReconciler materializes a ServiceVIP per attached, non-headless
// Service (docs/services-in-vpc.md increment 2): the Service carries the
// sdn.cozystack.io/vpc annotation (the pod->Port idiom), authorization is the
// VPCBinding in the Service's namespace (the same gate pods use), and the VIP
// is allocated from the VPC's own address space. A ServiceVIPClaim in the
// Service's namespace attaches it the same way (docs/service-publish.md).
// Backends are the ready endpoints resolved through their Ports to VPC IPs,
// or, for a Service whose pods are all on the default network, those pods'
// fabric addresses.
type ServiceVIPReconciler struct {
	client.Client

	Scheme *runtime.Scheme

	// Reader reads live from the API server for ALLOCATION (never the lagging
	// informer cache — the VNI-duplicate lesson). Falls back to Client (tests).
	Reader client.Reader
}

// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;list;watch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=servicevips,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=servicevips/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=servicevipclaims,verbs=get;list;watch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=servicevipclaims/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sdn.cozystack.io,resources=securitygroups,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

func (r *ServiceVIPReconciler) reader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

// attachment is one VPC a Service is attached to: by its own annotation, by
// ServiceVIPClaims in its namespace, or both.
type attachment struct {
	vpcNS, vpcName string
	annotated      bool
	claims         []*sdnv1alpha1.ServiceVIPClaim
}

// attachmentsOf collects the VPCs the Service is attached to, keyed by VPC.
func (r *ServiceVIPReconciler) attachmentsOf(ctx context.Context, svcNS, svcName string, svc *corev1.Service) ([]*attachment, error) {
	byVPC := map[string]*attachment{}
	var out []*attachment
	at := func(ns, name string) *attachment {
		k := vpcKey(ns, name)
		if a := byVPC[k]; a != nil {
			return a
		}
		a := &attachment{vpcNS: ns, vpcName: name}
		byVPC[k] = a
		out = append(out, a)
		return a
	}
	if svc != nil {
		if ns, name, ok := serviceVPCRef(svc); ok {
			at(ns, name).annotated = true
		}
	}
	claims := &sdnv1alpha1.ServiceVIPClaimList{}
	if err := r.List(ctx, claims, client.InNamespace(svcNS)); err != nil {
		return nil, err
	}
	for i := range claims.Items {
		c := &claims.Items[i]
		if c.Spec.ServiceName != svcName || c.DeletionTimestamp != nil {
			continue
		}
		ns := c.Spec.VPCRef.Namespace
		if ns == "" {
			ns = c.Namespace
		}
		a := at(ns, c.Spec.VPCRef.Name)
		a.claims = append(a.claims, c)
	}
	return out, nil
}

// Reconcile is keyed on the Service (namespace/name).
func (r *ServiceVIPReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	svc := &corev1.Service{}
	err := r.Get(ctx, req.NamespacedName, svc)
	if apierrors.IsNotFound(err) {
		svc = nil
	} else if err != nil {
		return ctrl.Result{}, err
	}

	atts, err := r.attachmentsOf(ctx, req.Namespace, req.Name, svc)
	if err != nil {
		return ctrl.Result{}, err
	}

	// No Service, a deleting one, or a headless one: no VIP anywhere.
	if svc == nil || svc.DeletionTimestamp != nil || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		reason, msg := "ServiceNotFound", "the Service does not exist"
		if svc != nil && svc.Spec.ClusterIP == corev1.ClusterIPNone {
			reason, msg = "Headless", "a headless Service has no VIP"
		}
		for _, a := range atts {
			if err := r.reportClaims(ctx, a, nil, reason, msg); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.reapVIPs(ctx, req.Namespace, req.Name, nil); err != nil {
			return ctrl.Result{}, err
		}
		if svc != nil && svc.DeletionTimestamp == nil {
			return ctrl.Result{}, r.reportVIP(ctx, svc, "")
		}
		return ctrl.Result{}, nil
	}

	keep := map[string]bool{}
	annoIP := ""
	var result ctrl.Result
	for _, a := range atts {
		svip, res, err := r.reconcileAttachment(ctx, svc, a)
		if err != nil {
			return ctrl.Result{}, err
		}
		if res.Requeue {
			result.Requeue = true
		}
		if svip == nil {
			continue
		}
		keep[vpcKey(a.vpcNS, a.vpcName)] = true
		if a.annotated {
			annoIP = svip.Spec.IP
		}
	}
	// A detached VPC (annotation retargeted, claim deleted, binding gone)
	// loses its VIP; the kept ones were (re)allocated above.
	if err := r.reapVIPs(ctx, svc.Namespace, svc.Name, keep); err != nil {
		return ctrl.Result{}, err
	}
	return result, r.reportVIP(ctx, svc, annoIP)
}

// reconcileAttachment brings the Service's VIP in one VPC up to date and
// reports it on the attaching claims. A nil VIP means the Service is not
// (yet) attached there.
func (r *ServiceVIPReconciler) reconcileAttachment(ctx context.Context, svc *corev1.Service, a *attachment) (*sdnv1alpha1.ServiceVIP, ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Authorization: the same gate pods pass at CNI ADD — a VPCBinding in the
	// consumer namespace referencing the VPC. No binding, no attachment.
	if !r.bindingExists(ctx, svc.Namespace, a.vpcNS, a.vpcName) {
		logger.Info("service attached to a VPC without a VPCBinding; ignoring", "service", client.ObjectKeyFromObject(svc), "vpc", vpcKey(a.vpcNS, a.vpcName))
		return nil, ctrl.Result{}, r.reportClaims(ctx, a, nil, "NoBinding", "no VPCBinding in this namespace references the VPC")
	}

	vpc := &sdnv1alpha1.VPC{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: a.vpcNS, Name: a.vpcName}, vpc); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ctrl.Result{}, r.reportClaims(ctx, a, nil, "VPCNotFound", "the VPC does not exist")
		}
		return nil, ctrl.Result{}, err
	}
	if vpc.Status.VNI == 0 || len(vpc.Spec.CIDRs) == 0 {
		return nil, ctrl.Result{Requeue: true}, nil
	}

	svip, err := r.ensureVIP(ctx, svc, vpc)
	if err != nil {
		return nil, ctrl.Result{}, err
	}
	if svip == nil {
		return nil, ctrl.Result{Requeue: true}, nil
	}

	// Port always wins an IP conflict: a Port's address is pinned workload
	// identity; the VIP is the movable kind (nothing addresses it except
	// through a DNS answer we control). Live read — repair must not lag.
	if taken, err := r.ipHeldByPort(ctx, vpc, svip.Spec.IP); err != nil {
		return nil, ctrl.Result{}, err
	} else if taken {
		logger.Info("ServiceVIP yields its address to a Port", "vip", svip.Name, "ip", svip.Spec.IP)
		if err := r.Delete(ctx, svip); err != nil && !apierrors.IsNotFound(err) {
			return nil, ctrl.Result{}, err
		}
		return nil, ctrl.Result{Requeue: true}, nil
	}

	res, err := r.resolveBackends(ctx, svc, vpc)
	if err != nil {
		return nil, ctrl.Result{}, err
	}
	var groups []int32
	if res.network == sdnv1alpha1.VIPBackendNetworkDefault {
		if groups, err = r.vipGroups(ctx, vpc, res.pods); err != nil {
			return nil, ctrl.Result{}, err
		}
	}

	phase := sdnv1alpha1.ServiceVIPPhasePending
	if len(res.backends) > 0 {
		phase = sdnv1alpha1.ServiceVIPPhaseReady
	}
	conds := slices.Clone(svip.Status.Conditions)
	if res.dropped > 0 {
		setCond(&conds, sdnv1alpha1.ServiceVIPConditionMixedBackends, true, "DefaultNetworkDropped",
			fmt.Sprintf("%d default-network endpoints dropped: the Service also has backends in the VPC", res.dropped))
	} else {
		setCond(&conds, sdnv1alpha1.ServiceVIPConditionMixedBackends, false, "OneNetwork", "every backend is on one network")
	}
	if !slices.EqualFunc(svip.Status.Backends, res.backends, backendEqual) || svip.Status.Phase != phase ||
		svip.Status.BackendNetwork != res.network || !slices.Equal(svip.Status.Groups, groups) ||
		!conditionsEqual(svip.Status.Conditions, conds) {
		svip.Status.Backends = res.backends
		svip.Status.Phase = phase
		svip.Status.BackendNetwork = res.network
		svip.Status.Groups = groups
		svip.Status.Conditions = conds
		if err := r.Status().Update(ctx, svip); err != nil {
			if apierrors.IsConflict(err) {
				return svip, ctrl.Result{Requeue: true}, nil
			}
			return nil, ctrl.Result{}, fmt.Errorf("update ServiceVIP status: %w", err)
		}
		logger.Info("ServiceVIP reconciled", "vip", svip.Name, "ip", svip.Spec.IP, "backends", len(res.backends),
			"network", res.network, "groups", groups, "phase", phase)
	}
	return svip, ctrl.Result{}, r.reportClaims(ctx, a, svip, "", "")
}

// reportVIP sets the Service's vpc-ip annotation to ip, or removes it if ip is empty.
func (r *ServiceVIPReconciler) reportVIP(ctx context.Context, svc *corev1.Service, ip string) error {
	cur, has := svc.Annotations[sdnv1alpha1.AnnotationVPCIP]
	if (ip == "" && !has) || (ip != "" && cur == ip) {
		return nil
	}
	patch := client.MergeFrom(svc.DeepCopy())
	if ip == "" {
		delete(svc.Annotations, sdnv1alpha1.AnnotationVPCIP)
	} else {
		if svc.Annotations == nil {
			svc.Annotations = map[string]string{}
		}
		svc.Annotations[sdnv1alpha1.AnnotationVPCIP] = ip
	}
	if err := r.Patch(ctx, svc, patch); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("report VPC VIP on the Service: %w", err)
	}
	return nil
}

func backendEqual(a, b sdnv1alpha1.VIPBackend) bool {
	return a.IP == b.IP && slices.Equal(a.Ports, b.Ports)
}

func vpcKey(ns, name string) string { return ns + "/" + name }

// serviceVPCRef resolves the Service's VPC annotation ("[<owner-ns>/]<vpc>",
// defaulting to the Service's own namespace).
func serviceVPCRef(svc *corev1.Service) (ns, name string, ok bool) {
	anno := svc.Annotations[sdnv1alpha1.AnnotationVPC]
	if anno == "" {
		return "", "", false
	}
	ns, name = svc.Namespace, anno
	if owner, rest, found := strings.Cut(anno, "/"); found {
		ns, name = owner, rest
	}
	return ns, name, true
}

func (r *ServiceVIPReconciler) bindingExists(ctx context.Context, consumerNS, vpcNS, vpcName string) bool {
	bindings := &sdnv1alpha1.VPCBindingList{}
	if err := r.List(ctx, bindings, client.InNamespace(consumerNS)); err != nil {
		return false
	}
	for _, b := range bindings.Items {
		if b.Spec.VPCRef.Namespace == vpcNS && b.Spec.VPCRef.Name == vpcName {
			return true
		}
	}
	return false
}

// reapVIPs deletes every ServiceVIP labelled for the service, except ones
// belonging to a VPC in keep (nil reaps all).
func (r *ServiceVIPReconciler) reapVIPs(ctx context.Context, svcNS, svcName string, keep map[string]bool) error {
	vips := &sdnv1alpha1.ServiceVIPList{}
	if err := r.List(ctx, vips, client.MatchingLabels{
		sdnv1alpha1.LabelServiceNamespace: svcNS,
		sdnv1alpha1.LabelServiceName:      svcName,
	}); err != nil {
		return err
	}
	for i := range vips.Items {
		v := &vips.Items[i]
		if keep[vpcKey(v.Spec.VPCRef.Namespace, v.Spec.VPCRef.Name)] {
			continue
		}
		if err := r.Delete(ctx, v); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

// ensureVIP returns the service's ServiceVIP, allocating one when absent. A
// nil, nil return means allocation should be retried (transient collision).
func (r *ServiceVIPReconciler) ensureVIP(ctx context.Context, svc *corev1.Service, vpc *sdnv1alpha1.VPC) (*sdnv1alpha1.ServiceVIP, error) {
	vips := &sdnv1alpha1.ServiceVIPList{}
	if err := r.reader().List(ctx, vips, client.MatchingLabels{
		sdnv1alpha1.LabelServiceNamespace: svc.Namespace,
		sdnv1alpha1.LabelServiceName:      svc.Name,
	}); err != nil {
		return nil, err
	}
	for i := range vips.Items {
		v := &vips.Items[i]
		if v.Spec.VPCRef.Namespace == vpc.Namespace && v.Spec.VPCRef.Name == vpc.Name {
			// Keep the declared ports and affinity fresh (a Service change is
			// a spec update, not a reallocation).
			ports := vipPorts(svc)
			affinity := string(svc.Spec.SessionAffinity)
			if !slices.Equal(v.Spec.Ports, ports) || v.Spec.SessionAffinity != affinity {
				v.Spec.Ports = ports
				v.Spec.SessionAffinity = affinity
				if err := r.Update(ctx, v); err != nil {
					return nil, err
				}
			}
			return v, nil
		}
	}

	ip, err := r.allocateVIP(ctx, vpc)
	if err != nil {
		return nil, err
	}
	svip := &sdnv1alpha1.ServiceVIP{
		ObjectMeta: metav1.ObjectMeta{
			Name: vipName(vpc.Status.VNI, ip),
			Labels: map[string]string{
				sdnv1alpha1.LabelVPC:              vpc.Name,
				sdnv1alpha1.LabelVPCNamespace:     vpc.Namespace,
				sdnv1alpha1.LabelServiceNamespace: svc.Namespace,
				sdnv1alpha1.LabelServiceName:      svc.Name,
			},
		},
		Spec: sdnv1alpha1.ServiceVIPSpec{
			VPCRef:          sdnv1alpha1.VPCRef{Namespace: vpc.Namespace, Name: vpc.Name},
			IP:              ip,
			ServiceRef:      sdnv1alpha1.ServiceRef{Namespace: svc.Namespace, Name: svc.Name},
			Ports:           vipPorts(svc),
			SessionAffinity: string(svc.Spec.SessionAffinity),
		},
	}
	if err := r.Create(ctx, svip); err != nil {
		if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
			// The name encodes the (VNI, IP) claim: a concurrent allocator got
			// there first — AlreadyExists for a sibling VIP, Conflict (409)
			// from the aggregated registry's cross-kind check when a Port
			// holds the address. Requeue and walk again.
			return nil, nil
		}
		return nil, fmt.Errorf("create ServiceVIP: %w", err)
	}
	return svip, nil
}

func vipPorts(svc *corev1.Service) []sdnv1alpha1.VIPPort {
	var out []sdnv1alpha1.VIPPort
	for _, p := range svc.Spec.Ports {
		proto := string(p.Protocol)
		if proto == "" {
			proto = "TCP"
		}
		if proto != "TCP" && proto != "UDP" {
			continue // SCTP is out of scope for the datapath ct
		}
		out = append(out, sdnv1alpha1.VIPPort{Name: p.Name, Protocol: proto, Port: p.Port})
	}
	return out
}

// vipName mirrors the Port name convention (sv<vni>.<ip-with-dashes>): the
// name is an atomic claim on the address among ServiceVIPs, registry-validated
// to match spec.ip. Shared helper so the writers and the registry check can
// never drift.
func vipName(vni int32, ip string) string {
	return sdn.ServiceVIPName(vni, ip)
}

// allocateVIP picks a free address from the top of the VPC's first CIDR
// downward — the CNI's Port allocator walks from the bottom up, so the two
// kinds approach from opposite ends and collide only on a nearly-full pool.
// The free check is a LIVE union of both kinds (Ports and ServiceVIPs); the
// residual race is closed by the name claim (vs ServiceVIPs) and the
// Port-always-wins repair (vs Ports).
func (r *ServiceVIPReconciler) allocateVIP(ctx context.Context, vpc *sdnv1alpha1.VPC) (string, error) {
	_, ipnet, err := net.ParseCIDR(vpc.Spec.CIDRs[0])
	if err != nil {
		return "", fmt.Errorf("VPC %s/%s CIDR: %w", vpc.Namespace, vpc.Name, err)
	}

	used := map[string]bool{}
	ports := &sdnv1alpha1.PortList{}
	if err := r.reader().List(ctx, ports); err != nil {
		return "", err
	}
	for _, p := range ports.Items {
		if p.Spec.VPCRef.Namespace == vpc.Namespace && p.Spec.VPCRef.Name == vpc.Name {
			used[p.Spec.IP] = true
		}
	}
	vips := &sdnv1alpha1.ServiceVIPList{}
	if err := r.reader().List(ctx, vips); err != nil {
		return "", err
	}
	for _, v := range vips.Items {
		if v.Spec.VPCRef.Namespace == vpc.Namespace && v.Spec.VPCRef.Name == vpc.Name {
			used[v.Spec.IP] = true
		}
	}

	first, last := cidrRange(ipnet)
	// Skip the v4 broadcast address; start just below the top. The walk stops
	// above the network address and the reserved .1 (the gateway leg).
	candidate := prevIP(last)
	if candidate.To4() == nil {
		candidate = last // v6 has no broadcast; the top address is usable
	}
	floor := incIP(incIP(first)) // network address + the reserved .1
	for i := 0; i < 65536 && ipnet.Contains(candidate) && !candidate.Equal(floor); i++ {
		if !used[candidate.String()] {
			return candidate.String(), nil
		}
		candidate = prevIP(candidate)
	}
	return "", fmt.Errorf("no free address for a VIP in VPC %s/%s (%s)", vpc.Namespace, vpc.Name, vpc.Spec.CIDRs[0])
}

// ipHeldByPort live-checks whether a Port of the VPC holds ip.
func (r *ServiceVIPReconciler) ipHeldByPort(ctx context.Context, vpc *sdnv1alpha1.VPC, ip string) (bool, error) {
	ports := &sdnv1alpha1.PortList{}
	if err := r.reader().List(ctx, ports); err != nil {
		return false, err
	}
	for _, p := range ports.Items {
		if p.Spec.IP == ip && p.Spec.VPCRef.Namespace == vpc.Namespace && p.Spec.VPCRef.Name == vpc.Name {
			return true, nil
		}
	}
	return false, nil
}

// resolvedBackends is the outcome of resolveBackends.
type resolvedBackends struct {
	// network is VPC or Default: the network every backend is on.
	network string
	// backends are the ready endpoints with per-port targets.
	backends []sdnv1alpha1.VIPBackend
	// pods are the backend pods (namespace/name), Default network only.
	pods []types.NamespacedName
	// dropped counts default-network endpoints left out because the Service
	// also has backends in the VPC.
	dropped int
}

// resolveBackends maps the service's ready endpoints to backends with
// per-port targets. An endpoint whose pod has a Port in this VPC resolves to
// the Port's VPC IP (the VPC network). An endpoint whose pod has no Port in
// any VPC is a default-network pod and resolves to its own (fabric) address
// (docs/service-publish.md). A pod with a Port in another VPC is never a
// backend: publishing must not open a path into a VPC this namespace has no
// binding for. A VIP is on one network; VPC backends win when both exist.
func (r *ServiceVIPReconciler) resolveBackends(ctx context.Context, svc *corev1.Service, vpc *sdnv1alpha1.VPC) (resolvedBackends, error) {
	slicesList := &discoveryv1.EndpointSliceList{}
	if err := r.List(ctx, slicesList, client.InNamespace(svc.Namespace), client.MatchingLabels{
		discoveryv1.LabelServiceName: svc.Name,
	}); err != nil {
		return resolvedBackends{}, err
	}
	ports := &sdnv1alpha1.PortList{}
	if err := r.List(ctx, ports); err != nil {
		return resolvedBackends{}, err
	}
	portByPod := map[string]*sdnv1alpha1.Port{} // a Port of this VPC
	inAnyVPC := map[string]bool{}               // a pod with a Port anywhere
	for i := range ports.Items {
		p := &ports.Items[i]
		if p.Spec.PodName == "" {
			continue
		}
		key := p.Spec.PodNamespace + "/" + p.Spec.PodName
		inAnyVPC[key] = true
		if p.Spec.VPCRef.Namespace == vpc.Namespace && p.Spec.VPCRef.Name == vpc.Name {
			portByPod[key] = p
		}
	}

	var vpcOut, defOut []sdnv1alpha1.VIPBackend
	var defPods []types.NamespacedName
	seen := map[string]bool{}
	for _, slice := range slicesList.Items {
		// The slice's ports carry the resolved numeric target for each named
		// service port.
		target := map[string]int32{} // service port name -> target port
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
		for _, ep := range slice.Endpoints {
			ready := ep.Conditions.Ready == nil || *ep.Conditions.Ready
			if !ready && !svc.Spec.PublishNotReadyAddresses {
				continue
			}
			if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" {
				continue
			}
			key := ep.TargetRef.Namespace + "/" + ep.TargetRef.Name
			if port := portByPod[key]; port != nil {
				if port.Spec.IP == "" || seen[port.Spec.IP] {
					continue
				}
				seen[port.Spec.IP] = true
				vpcOut = append(vpcOut, sdnv1alpha1.VIPBackend{IP: port.Spec.IP, Ports: slices.Clone(bps)})
				continue
			}
			if inAnyVPC[key] {
				continue // a Port of another VPC: structurally not a backend
			}
			// A default-network pod: its endpoint address is its fabric IP.
			// Fabric IPs are v4; a v6 slice never yields a published backend.
			if slice.AddressType != discoveryv1.AddressTypeIPv4 || len(ep.Addresses) == 0 {
				continue
			}
			addr := ep.Addresses[0]
			if seen[addr] {
				continue
			}
			seen[addr] = true
			defOut = append(defOut, sdnv1alpha1.VIPBackend{IP: addr, Ports: slices.Clone(bps)})
			defPods = append(defPods, types.NamespacedName{Namespace: ep.TargetRef.Namespace, Name: ep.TargetRef.Name})
		}
	}
	byIP := func(a, b sdnv1alpha1.VIPBackend) int { return strings.Compare(a.IP, b.IP) }
	if len(vpcOut) > 0 || len(defOut) == 0 {
		slices.SortFunc(vpcOut, byIP)
		return resolvedBackends{network: sdnv1alpha1.VIPBackendNetworkVPC, backends: vpcOut, dropped: len(defOut)}, nil
	}
	if !vipHasV4(vpc) {
		return resolvedBackends{network: sdnv1alpha1.VIPBackendNetworkDefault}, nil
	}
	slices.SortFunc(defOut, byIP)
	return resolvedBackends{network: sdnv1alpha1.VIPBackendNetworkDefault, backends: defOut, pods: defPods}, nil
}

// vipHasV4 reports whether the VIP, allocated from the VPC's first CIDR, is
// v4: a published VIP needs the client's v4 fabric handle.
func vipHasV4(vpc *sdnv1alpha1.VPC) bool {
	ip, _, err := net.ParseCIDR(vpc.Spec.CIDRs[0])
	return err == nil && ip.To4() != nil
}

// vipGroups returns the SecurityGroup ids of the VPC whose podSelector matches
// every backend pod — the same rule a Port's membership follows, taken over
// all backends so that a backend a group does not cover cannot widen what the
// group admits. No backends, no groups.
func (r *ServiceVIPReconciler) vipGroups(ctx context.Context, vpc *sdnv1alpha1.VPC, pods []types.NamespacedName) ([]int32, error) {
	if len(pods) == 0 {
		return nil, nil
	}
	var podLabels []labels.Set
	for _, k := range pods {
		pod := &corev1.Pod{}
		if err := r.Get(ctx, k, pod); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, nil // the endpoint is ahead of the cache; the slice watch re-runs us
			}
			return nil, err
		}
		podLabels = append(podLabels, labels.Set(pod.Labels))
	}
	sgs := &sdnv1alpha1.SecurityGroupList{}
	if err := r.List(ctx, sgs, client.InNamespace(vpc.Namespace)); err != nil {
		return nil, err
	}
	var ids []int32
	for i := range sgs.Items {
		sg := &sgs.Items[i]
		if sg.Spec.VPCRef.Name != vpc.Name || sg.Status.ID == 0 {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&sg.Spec.PodSelector)
		if err != nil {
			continue
		}
		all := true
		for _, l := range podLabels {
			if !sel.Matches(l) {
				all = false
				break
			}
		}
		if all {
			ids = append(ids, sg.Status.ID)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// reportClaims writes the attachment's outcome on every claim that asked for
// it: the VIP and its network when attached, else the reason it is not.
func (r *ServiceVIPReconciler) reportClaims(ctx context.Context, a *attachment, svip *sdnv1alpha1.ServiceVIP, reason, msg string) error {
	for _, c := range a.claims {
		st := sdnv1alpha1.ServiceVIPClaimStatus{Conditions: slices.Clone(c.Status.Conditions)}
		if svip != nil {
			st.IP = svip.Spec.IP
			st.BackendNetwork = svip.Status.BackendNetwork
			setCond(&st.Conditions, sdnv1alpha1.ServiceVIPClaimConditionAttached, true, "Attached", "ServiceVIP "+svip.Name)
			if n := len(svip.Status.Backends); n > 0 {
				setCond(&st.Conditions, sdnv1alpha1.ServiceVIPClaimConditionBackendsResolved, true, "Resolved",
					fmt.Sprintf("%d backends on the %s network", n, svip.Status.BackendNetwork))
			} else {
				setCond(&st.Conditions, sdnv1alpha1.ServiceVIPClaimConditionBackendsResolved, false, "NoBackends",
					"no ready endpoint is a Port of this VPC or a default-network pod")
			}
		} else {
			setCond(&st.Conditions, sdnv1alpha1.ServiceVIPClaimConditionAttached, false, reason, msg)
			setCond(&st.Conditions, sdnv1alpha1.ServiceVIPClaimConditionBackendsResolved, false, reason, msg)
		}
		if st.IP == c.Status.IP && st.BackendNetwork == c.Status.BackendNetwork && conditionsEqual(st.Conditions, c.Status.Conditions) {
			continue
		}
		c.Status = st
		if err := r.Status().Update(ctx, c); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return fmt.Errorf("update ServiceVIPClaim status: %w", err)
		}
	}
	return nil
}

// SetupWithManager wires the reconciler: Services are the primary;
// EndpointSlices and owned ServiceVIPs requeue their Service.
func (r *ServiceVIPReconciler) SetupWithManager(mgr ctrl.Manager) error {
	toService := func(ns, name string) []ctrl.Request {
		if name == "" {
			return nil
		}
		return []ctrl.Request{{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}}
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}).
		Watches(&discoveryv1.EndpointSlice{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return toService(obj.GetNamespace(), obj.GetLabels()[discoveryv1.LabelServiceName])
		})).
		Watches(&sdnv1alpha1.VPCBinding{}, handler.EnqueueRequestsFromMapFunc(r.mapBinding)).
		Watches(&sdnv1alpha1.VPC{}, handler.EnqueueRequestsFromMapFunc(r.mapVPC)).
		Watches(&sdnv1alpha1.ServiceVIP{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return toService(obj.GetLabels()[sdnv1alpha1.LabelServiceNamespace], obj.GetLabels()[sdnv1alpha1.LabelServiceName])
		})).
		// A Port appearing on a VIP's address must re-trigger that VIP's
		// reconcile promptly — the Port-always-wins repair otherwise waits for
		// the Service to change. Map the Port to the Service of any same-VPC
		// ServiceVIP holding its IP.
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
				if v.Spec.IP == port.Spec.IP {
					reqs = append(reqs, toService(v.Labels[sdnv1alpha1.LabelServiceNamespace], v.Labels[sdnv1alpha1.LabelServiceName])...)
				}
			}
			return reqs
		})).
		Watches(&sdnv1alpha1.ServiceVIPClaim{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			c, ok := obj.(*sdnv1alpha1.ServiceVIPClaim)
			if !ok {
				return nil
			}
			return toService(c.Namespace, c.Spec.ServiceName)
		})).
		// A published VIP's groups follow SecurityGroup selectors and its
		// backend pods' labels, as a Port's membership does.
		Watches(&sdnv1alpha1.SecurityGroup{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			sg, ok := obj.(*sdnv1alpha1.SecurityGroup)
			if !ok {
				return nil
			}
			return r.publishedServices(ctx, client.MatchingLabels{
				sdnv1alpha1.LabelVPC:          sg.Spec.VPCRef.Name,
				sdnv1alpha1.LabelVPCNamespace: sg.Namespace,
			})
		})).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []ctrl.Request {
			return r.publishedServices(ctx, client.MatchingLabels{sdnv1alpha1.LabelServiceNamespace: obj.GetNamespace()})
		}), builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Named("servicevip").
		Complete(r)
}

// publishedServices enqueues the Services of the default-network ServiceVIPs
// matching opts.
func (r *ServiceVIPReconciler) publishedServices(ctx context.Context, opts ...client.ListOption) []ctrl.Request {
	vips := &sdnv1alpha1.ServiceVIPList{}
	if err := r.List(ctx, vips, opts...); err != nil {
		return nil
	}
	var out []ctrl.Request
	for i := range vips.Items {
		v := &vips.Items[i]
		if v.Status.BackendNetwork != sdnv1alpha1.VIPBackendNetworkDefault {
			continue
		}
		out = append(out, ctrl.Request{NamespacedName: types.NamespacedName{
			Namespace: v.Labels[sdnv1alpha1.LabelServiceNamespace], Name: v.Labels[sdnv1alpha1.LabelServiceName]}})
	}
	return out
}

// mapBinding enqueues the Services in the binding's namespace that name its VPC.
func (r *ServiceVIPReconciler) mapBinding(ctx context.Context, obj client.Object) []ctrl.Request {
	b, ok := obj.(*sdnv1alpha1.VPCBinding)
	if !ok {
		return nil
	}
	return r.servicesNaming(ctx, b.Spec.VPCRef.Namespace, b.Spec.VPCRef.Name, client.InNamespace(b.Namespace))
}

// mapVPC enqueues the Services, in any namespace, that name the VPC.
func (r *ServiceVIPReconciler) mapVPC(ctx context.Context, obj client.Object) []ctrl.Request {
	return r.servicesNaming(ctx, obj.GetNamespace(), obj.GetName())
}

// servicesNaming lists the Services attached to vpcNS/vpcName: by their vpc
// annotation, or by a ServiceVIPClaim naming them.
func (r *ServiceVIPReconciler) servicesNaming(ctx context.Context, vpcNS, vpcName string, opts ...client.ListOption) []ctrl.Request {
	var out []ctrl.Request
	svcs := &corev1.ServiceList{}
	if err := r.List(ctx, svcs, opts...); err == nil {
		for i := range svcs.Items {
			if ns, name, ok := serviceVPCRef(&svcs.Items[i]); ok && ns == vpcNS && name == vpcName {
				out = append(out, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&svcs.Items[i])})
			}
		}
	}
	claims := &sdnv1alpha1.ServiceVIPClaimList{}
	if err := r.List(ctx, claims, opts...); err == nil {
		for i := range claims.Items {
			c := &claims.Items[i]
			ns := c.Spec.VPCRef.Namespace
			if ns == "" {
				ns = c.Namespace
			}
			if ns == vpcNS && c.Spec.VPCRef.Name == vpcName {
				out = append(out, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: c.Namespace, Name: c.Spec.ServiceName}})
			}
		}
	}
	return out
}

// incIP returns the IP after ip (the CNI plugin has its own twin, nextIP).
func incIP(ip net.IP) net.IP {
	base := ip.To4()
	if base == nil {
		base = ip.To16()
	}
	out := make(net.IP, len(base))
	copy(out, base)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

// prevIP returns the IP before ip (the decrementing twin of the CNI's nextIP).
func prevIP(ip net.IP) net.IP {
	base := ip.To4()
	if base == nil {
		base = ip.To16()
	}
	out := make(net.IP, len(base))
	copy(out, base)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]--
		if out[i] != 0xff {
			break
		}
	}
	return out
}

// cidrRange returns the first (network) and last (v4: broadcast) addresses.
func cidrRange(ipnet *net.IPNet) (first, last net.IP) {
	first = ipnet.IP
	last = make(net.IP, len(first))
	copy(last, first)
	for i := range last {
		last[i] |= ^ipnet.Mask[i]
	}
	return first, last
}
