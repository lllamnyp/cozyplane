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

package portclaim

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"

	"github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/sdnref"
)

// GetAttrs returns labels.Set, fields.Set, and error in case the given runtime.Object is not a PortClaim.
func GetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	pc, ok := obj.(*sdn.PortClaim)
	if !ok {
		return nil, nil, errors.New("given object is not a PortClaim")
	}
	return labels.Set(pc.Labels), SelectableFields(pc), nil
}

// MatchPortClaim is the filter used by the generic etcd backend to watch events.
func MatchPortClaim(label labels.Selector, fieldSel fields.Selector) storage.SelectionPredicate {
	return storage.SelectionPredicate{
		Label:    label,
		Field:    fieldSel,
		GetAttrs: GetAttrs,
	}
}

// SelectableFields returns a field set that represents the object.
func SelectableFields(obj *sdn.PortClaim) fields.Set {
	return generic.ObjectMetaFieldsSet(&obj.ObjectMeta, true)
}

type portClaimStrategy struct {
	runtime.ObjectTyper
	names.NameGenerator
}

// NewStrategy creates and returns a portClaimStrategy instance.
func NewStrategy(typer runtime.ObjectTyper) portClaimStrategy {
	return portClaimStrategy{typer, names.SimpleNameGenerator}
}

func (portClaimStrategy) NamespaceScoped() bool {
	return true
}

// PrepareForCreate clears status, sets generation 1, defaults the VPC namespace to the claim's, and adds the Port finalizer.
func (portClaimStrategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	pc := obj.(*sdn.PortClaim)
	pc.Status = sdn.PortClaimStatus{}
	pc.Generation = 1
	if pc.Spec.VPCRef != nil && pc.Spec.VPCRef.Namespace == "" {
		pc.Spec.VPCRef.Namespace = pc.Namespace
		if pc.Spec.VPCRef.Namespace == "" {
			pc.Spec.VPCRef.Namespace, _ = genericapirequest.NamespaceFrom(ctx)
		}
	}
	if !slices.Contains(pc.Finalizers, sdnv1alpha1.FinalizerPortClaim) {
		pc.Finalizers = append(pc.Finalizers, sdnv1alpha1.FinalizerPortClaim)
	}
}

func (portClaimStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	newPC := obj.(*sdn.PortClaim)
	oldPC := old.(*sdn.PortClaim)
	newPC.Status = oldPC.Status
	if !apiequality.Semantic.DeepEqual(newPC.Spec, oldPC.Spec) {
		newPC.Generation = oldPC.Generation + 1
	}
}

func (portClaimStrategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	pc := obj.(*sdn.PortClaim)
	errs := validateSpec(&pc.Spec)
	if ref := pc.Spec.ParentRef; ref != nil && ref.Name == pc.Name {
		errs = append(errs, field.Invalid(field.NewPath("spec", "parentRef", "name"), ref.Name, "a claim cannot be its own parent"))
	}
	return errs
}

// validateSpec checks the VPC reference and the canonical form of a requested MAC and IP.
func validateSpec(spec *sdn.PortClaimSpec) field.ErrorList {
	var errs field.ErrorList
	p := field.NewPath("spec")
	if spec.VPCRef != nil && spec.VPCRef.Name == "" {
		errs = append(errs, field.Required(p.Child("vpcRef", "name"), "the VPC name is required"))
	}
	if spec.VPCRef == nil && spec.IP != "" {
		errs = append(errs, field.Forbidden(p.Child("ip"), "a default-network claim takes its address from the cluster pool"))
	}
	if ref := spec.ParentRef; ref != nil {
		pp := p.Child("parentRef")
		if ref.Name == "" {
			errs = append(errs, field.Required(pp.Child("name"), "the parent PortClaim name is required"))
		}
		if spec.VPCRef == nil {
			errs = append(errs, field.Forbidden(pp, "a default-network claim cannot be a secondary address"))
		}
		if spec.MAC != "" {
			errs = append(errs, field.Forbidden(p.Child("mac"), "a secondary address uses its interface's MAC"))
		}
		if len(spec.SecurityGroups) != 0 {
			errs = append(errs, field.Forbidden(p.Child("securityGroups"), "a secondary address takes its parent's SecurityGroups"))
		}
	}
	if spec.VPCRef == nil && len(spec.SecurityGroups) != 0 {
		errs = append(errs, field.Forbidden(p.Child("securityGroups"), "SecurityGroups belong to a VPC"))
	}
	errs = append(errs, sdnref.ValidateSecurityGroups(spec.SecurityGroups, p.Child("securityGroups"))...)
	if spec.MAC != "" {
		if msg := ValidateMAC(spec.MAC); msg != "" {
			errs = append(errs, field.Invalid(p.Child("mac"), spec.MAC, msg))
		}
	}
	if spec.IP != "" {
		if ip := net.ParseIP(spec.IP); ip == nil || ip.String() != spec.IP {
			errs = append(errs, field.Invalid(p.Child("ip"), spec.IP, "must be an IP address in canonical form"))
		}
	}
	return errs
}

// ValidateMAC returns why mac cannot be an interface MAC, or "" if it can.
func ValidateMAC(mac string) string {
	hw, err := net.ParseMAC(mac)
	switch {
	case err != nil || len(hw) != 6:
		return "must be a 48-bit MAC address"
	case hw.String() != mac:
		return "must be in canonical form (lower-case, colon-separated)"
	case hw[0]&0x01 != 0:
		return "must be a unicast address"
	case slices.Equal(hw, make(net.HardwareAddr, 6)):
		return "must not be all zeros"
	case mac == sdnv1alpha1.GatewayMAC:
		return "is reserved for the pod's gateway"
	}
	return ""
}

// WarningsOnCreate returns warnings for the creation of the given object.
func (portClaimStrategy) WarningsOnCreate(ctx context.Context, obj runtime.Object) []string {
	return nil
}

func (portClaimStrategy) AllowCreateOnUpdate() bool {
	return false
}

func (portClaimStrategy) AllowUnconditionalUpdate() bool {
	return false
}

func (portClaimStrategy) Canonicalize(obj runtime.Object) {
}

// ValidateUpdate keeps the spec immutable but for its SecurityGroups.
func (portClaimStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	newPC := obj.(*sdn.PortClaim)
	oldPC := old.(*sdn.PortClaim)
	pinned := newPC.Spec
	pinned.SecurityGroups = oldPC.Spec.SecurityGroups
	if !apiequality.Semantic.DeepEqual(pinned, oldPC.Spec) {
		return field.ErrorList{field.Forbidden(field.NewPath("spec"), "immutable but for securityGroups")}
	}
	return validateSpec(&newPC.Spec)
}

// WarningsOnUpdate returns warnings for the given update.
func (portClaimStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}

// portClaimStatusStrategy updates status and preserves spec.
type portClaimStatusStrategy struct {
	portClaimStrategy
}

// NewStatusStrategy creates a strategy for the PortClaim status subresource.
func NewStatusStrategy(strategy portClaimStrategy) portClaimStatusStrategy {
	return portClaimStatusStrategy{strategy}
}

func (portClaimStatusStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	newPC := obj.(*sdn.PortClaim)
	oldPC := old.(*sdn.PortClaim)
	newPC.Spec = oldPC.Spec
}

// ValidateUpdate keeps pinned status addresses and MAC from changing; status.ips may only gain a family.
func (portClaimStatusStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	newPC := obj.(*sdn.PortClaim)
	oldPC := old.(*sdn.PortClaim)
	var errs field.ErrorList
	p := field.NewPath("status")
	if oldPC.Status.IP != "" && newPC.Status.IP != oldPC.Status.IP {
		errs = append(errs, field.Forbidden(p.Child("ip"), "immutable once pinned"))
	}
	if len(newPC.Status.IPs) < len(oldPC.Status.IPs) || !slices.Equal(newPC.Status.IPs[:len(oldPC.Status.IPs)], oldPC.Status.IPs) {
		errs = append(errs, field.Forbidden(p.Child("ips"), "pinned addresses may not change; only a new family may be added"))
	}
	families := map[bool]bool{}
	for i, s := range newPC.Status.IPs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			errs = append(errs, field.Invalid(p.Child("ips").Index(i), s, "not an IP address"))
			continue
		}
		if families[a.Is4()] {
			errs = append(errs, field.Invalid(p.Child("ips").Index(i), s, "at most one address per family"))
		}
		families[a.Is4()] = true
	}
	if len(newPC.Status.IPs) > 0 && newPC.Status.IP != newPC.Status.IPs[0] {
		errs = append(errs, field.Invalid(p.Child("ip"), newPC.Status.IP, "must be the first of status.ips"))
	}
	if oldPC.Status.MAC != "" && newPC.Status.MAC != oldPC.Status.MAC {
		errs = append(errs, field.Forbidden(p.Child("mac"), "immutable once pinned"))
	}
	return errs
}

func (portClaimStatusStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}
