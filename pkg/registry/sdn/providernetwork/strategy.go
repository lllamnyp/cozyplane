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

package providernetwork

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/lllamnyp/cozyplane/api/sdn"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1validation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"
)

// GetAttrs returns labels.Set, fields.Set, and error in case the given runtime.Object is not a ProviderNetwork.
func GetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	pn, ok := obj.(*sdn.ProviderNetwork)
	if !ok {
		return nil, nil, errors.New("given object is not a ProviderNetwork")
	}
	return labels.Set(pn.Labels), SelectableFields(pn), nil
}

// MatchProviderNetwork is the filter used by the generic etcd backend to watch events
// from etcd to clients of the apiserver only interested in specific labels/fields.
func MatchProviderNetwork(label labels.Selector, fieldSel fields.Selector) storage.SelectionPredicate {
	return storage.SelectionPredicate{
		Label:    label,
		Field:    fieldSel,
		GetAttrs: GetAttrs,
	}
}

// SelectableFields returns a field set that represents the object.
func SelectableFields(obj *sdn.ProviderNetwork) fields.Set {
	return generic.ObjectMetaFieldsSet(&obj.ObjectMeta, false)
}

// Siblings lists the other ProviderNetworks, late-bound to the store (etcd.go).
// A nil List skips the cross-object checks (unit-test construction).
type Siblings struct {
	List func(ctx context.Context) ([]sdn.ProviderNetwork, error)
}

type providerNetworkStrategy struct {
	runtime.ObjectTyper
	names.NameGenerator
	siblings *Siblings
}

// NewStrategy creates and returns a providerNetworkStrategy instance.
func NewStrategy(typer runtime.ObjectTyper) providerNetworkStrategy {
	return providerNetworkStrategy{typer, names.SimpleNameGenerator, nil}
}

func (providerNetworkStrategy) NamespaceScoped() bool {
	return false
}

func (providerNetworkStrategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	// Status is owned by the controller via the /status subresource.
	pn := obj.(*sdn.ProviderNetwork)
	pn.Status = sdn.ProviderNetworkStatus{}
	pn.Generation = 1
}

func (providerNetworkStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	newPN := obj.(*sdn.ProviderNetwork)
	oldPN := old.(*sdn.ProviderNetwork)
	newPN.Status = oldPN.Status
	if !apiequality.Semantic.DeepEqual(newPN.Spec, oldPN.Spec) {
		newPN.Generation = oldPN.Generation + 1
	}
}

func (s providerNetworkStrategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	pn := obj.(*sdn.ProviderNetwork)
	errs := validateProviderNetwork(pn)
	if len(errs) == 0 {
		errs = append(errs, s.validateExclusive(ctx, pn)...)
	}
	return errs
}

func (s providerNetworkStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	newPN := obj.(*sdn.ProviderNetwork)
	oldPN := old.(*sdn.ProviderNetwork)
	errs := validateProviderNetwork(newPN)
	link := field.NewPath("spec", "link")
	// The segment a network names is its identity: moving it under live Ports
	// would silently re-home a VPC onto another wire. Replace the object.
	if newPN.Spec.Link.Interface != oldPN.Spec.Link.Interface {
		errs = append(errs, field.Invalid(link.Child("interface"), newPN.Spec.Link.Interface, "is immutable"))
	}
	if newPN.Spec.Link.VLANID != oldPN.Spec.Link.VLANID {
		errs = append(errs, field.Invalid(link.Child("vlanID"), newPN.Spec.Link.VLANID, "is immutable"))
	}
	if !apiequality.Semantic.DeepEqual(newPN.Spec.Subnet.CIDRs, oldPN.Spec.Subnet.CIDRs) {
		errs = append(errs, field.Invalid(field.NewPath("spec", "subnet", "cidrs"), newPN.Spec.Subnet.CIDRs,
			"is immutable: the VPC's addresses and its Port names derive from it"))
	}
	if len(errs) == 0 && !apiequality.Semantic.DeepEqual(newPN.Spec.VPCRef, oldPN.Spec.VPCRef) {
		errs = append(errs, s.validateExclusive(ctx, newPN)...)
	}
	return errs
}

// validateExclusive refuses a second network on the same segment, and a second
// network naming the same VPC. A VLAN is one broadcast domain: two networks on
// it would be one segment with two isolation stories (docs/vlan-vpc.md §4.2).
// The check is best-effort against concurrent creates; the agent realizes the
// oldest of two clashing networks only.
func (s providerNetworkStrategy) validateExclusive(ctx context.Context, pn *sdn.ProviderNetwork) field.ErrorList {
	if s.siblings == nil || s.siblings.List == nil {
		return nil
	}
	others, err := s.siblings.List(ctx)
	if err != nil {
		return field.ErrorList{field.InternalError(field.NewPath("spec"), fmt.Errorf("list ProviderNetworks: %w", err))}
	}
	var errs field.ErrorList
	for i := range others {
		o := &others[i]
		if o.Name == pn.Name {
			continue
		}
		if o.Spec.Link.Interface == pn.Spec.Link.Interface && o.Spec.Link.VLANID == pn.Spec.Link.VLANID {
			errs = append(errs, field.Duplicate(field.NewPath("spec", "link"),
				fmt.Sprintf("%s VLAN %d is already declared by ProviderNetwork %q", pn.Spec.Link.Interface, pn.Spec.Link.VLANID, o.Name)))
		}
		if pn.Spec.VPCRef != nil && o.Spec.VPCRef != nil && *o.Spec.VPCRef == *pn.Spec.VPCRef {
			errs = append(errs, field.Duplicate(field.NewPath("spec", "vpcRef"),
				fmt.Sprintf("VPC %s/%s is already backed by ProviderNetwork %q", pn.Spec.VPCRef.Namespace, pn.Spec.VPCRef.Name, o.Name)))
		}
	}
	return errs
}

// validateProviderNetwork rejects a network the agents could not realize or the
// CNI could not allocate from. The aggregated apiserver applies no structural
// schema, so this is the only validation layer.
func validateProviderNetwork(pn *sdn.ProviderNetwork) field.ErrorList {
	var errs field.ErrorList
	// The name becomes a node label key's name part.
	for _, msg := range validation.IsDNS1123Label(pn.Name) {
		errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), pn.Name, msg))
	}

	link := field.NewPath("spec", "link")
	if msg := validateIfName(pn.Spec.Link.Interface); msg != "" {
		errs = append(errs, field.Invalid(link.Child("interface"), pn.Spec.Link.Interface, msg))
	}
	if v := pn.Spec.Link.VLANID; v < 0 || v > 4094 {
		errs = append(errs, field.Invalid(link.Child("vlanID"), v, "must be 1..4094, or 0 for untagged"))
	}
	errs = append(errs, metav1validation.ValidateLabelSelector(&pn.Spec.Link.NodeSelector,
		metav1validation.LabelSelectorValidationOptions{}, link.Child("nodeSelector"))...)

	if m := pn.Spec.MTU; m != 0 && (m < 576 || m > 65535) {
		errs = append(errs, field.Invalid(field.NewPath("spec", "mtu"), m,
			"must be 0 (the parent link's MTU) or between 576 and 65535"))
	}

	errs = append(errs, validateSubnet(&pn.Spec.Subnet, field.NewPath("spec", "subnet"))...)

	if ref := pn.Spec.VPCRef; ref != nil {
		p := field.NewPath("spec", "vpcRef")
		if ref.Namespace == "" {
			errs = append(errs, field.Required(p.Child("namespace"), "the VPC's namespace is required"))
		}
		if ref.Name == "" {
			errs = append(errs, field.Required(p.Child("name"), "the VPC's name is required"))
		}
	}
	return errs
}

// validateIfName mirrors the kernel's dev_valid_name. The subinterface name
// "<interface>.<vid>" need not fit IFNAMSIZ: the agent picks a shorter one
// when it does not.
func validateIfName(name string) string {
	switch {
	case name == "":
		return "the parent interface is required"
	case len(name) > 15:
		return "an interface name is at most 15 bytes"
	case name == "." || name == "..":
		return "not a valid interface name"
	case strings.ContainsAny(name, "/: \t\n"):
		return "an interface name contains no '/', ':' or whitespace"
	}
	return ""
}

func validateSubnet(sub *sdn.ProviderNetworkSubnet, p *field.Path) field.ErrorList {
	var errs field.ErrorList
	cidrs := p.Child("cidrs")
	if len(sub.CIDRs) != 1 {
		// One family, one prefix: the datapath's first increment is IPv4 only
		// and a dual-stack Port would need a requested address per family.
		return append(errs, field.Invalid(cidrs, sub.CIDRs, "exactly one IPv4 CIDR is supported"))
	}
	ip, ipnet, err := net.ParseCIDR(sub.CIDRs[0])
	if err != nil {
		return append(errs, field.Invalid(cidrs.Index(0), sub.CIDRs[0], "not a valid CIDR"))
	}
	if ip.To4() == nil {
		return append(errs, field.Invalid(cidrs.Index(0), sub.CIDRs[0], "IPv6 provider networks are not supported yet"))
	}
	if !ip.Equal(ipnet.IP) || ipnet.String() != sub.CIDRs[0] {
		return append(errs, field.Invalid(cidrs.Index(0), sub.CIDRs[0],
			"must be in canonical form (e.g. "+ipnet.String()+")"))
	}
	if ones, _ := ipnet.Mask.Size(); ones > 30 {
		return append(errs, field.Invalid(cidrs.Index(0), sub.CIDRs[0], "must leave room for a gateway and a host (/30 or wider)"))
	}

	inSubnet := func(path *field.Path, s string) net.IP {
		a := net.ParseIP(s).To4()
		switch {
		case a == nil:
			errs = append(errs, field.Invalid(path, s, "not an IPv4 address"))
			return nil
		case !ipnet.Contains(a):
			errs = append(errs, field.Invalid(path, s, "outside "+ipnet.String()))
			return nil
		case a.Equal(ipnet.IP) || a.Equal(Broadcast(ipnet)):
			errs = append(errs, field.Invalid(path, s, "the network and broadcast addresses are not host addresses"))
			return nil
		}
		return a
	}

	if sub.Gateway == "" {
		errs = append(errs, field.Required(p.Child("gateway"), "the external router's address is required"))
	} else {
		inSubnet(p.Child("gateway"), sub.Gateway)
	}
	for i, r := range sub.AllocationRanges {
		rp := p.Child("allocationRanges").Index(i)
		start := inSubnet(rp.Child("start"), r.Start)
		end := inSubnet(rp.Child("end"), r.End)
		if start != nil && end != nil && bytes.Compare(start, end) > 0 {
			errs = append(errs, field.Invalid(rp.Child("end"), r.End, "must not precede start"))
		}
	}
	for i, x := range sub.ExcludeIPs {
		inSubnet(p.Child("excludeIPs").Index(i), x)
	}
	return errs
}

// Broadcast returns the last address of an IPv4 network.
func Broadcast(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	out := make(net.IP, 4)
	for i := range out {
		out[i] = ip[i] | ^n.Mask[len(n.Mask)-4+i]
	}
	return out
}

// WarningsOnCreate returns warnings for the creation of the given object.
func (providerNetworkStrategy) WarningsOnCreate(ctx context.Context, obj runtime.Object) []string {
	return nil
}

func (providerNetworkStrategy) AllowCreateOnUpdate() bool {
	return false
}

func (providerNetworkStrategy) AllowUnconditionalUpdate() bool {
	return false
}

func (providerNetworkStrategy) Canonicalize(obj runtime.Object) {
}

// WarningsOnUpdate returns warnings for the given update.
func (providerNetworkStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}

// providerNetworkStatusStrategy updates status but preserves spec.
type providerNetworkStatusStrategy struct {
	providerNetworkStrategy
}

// NewStatusStrategy creates a strategy for the ProviderNetwork status subresource.
func NewStatusStrategy(strategy providerNetworkStrategy) providerNetworkStatusStrategy {
	return providerNetworkStatusStrategy{strategy}
}

func (providerNetworkStatusStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	newPN := obj.(*sdn.ProviderNetwork)
	oldPN := old.(*sdn.ProviderNetwork)
	newPN.Spec = oldPN.Spec
}

func (providerNetworkStatusStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	return field.ErrorList{}
}

func (providerNetworkStatusStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}
