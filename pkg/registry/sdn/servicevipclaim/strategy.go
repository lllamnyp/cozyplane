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

package servicevipclaim

import (
	"context"
	"errors"

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"

	"github.com/lllamnyp/cozyplane/api/sdn"
)

// GetAttrs returns labels.Set, fields.Set, and error in case the given runtime.Object is not a ServiceVIPClaim.
func GetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	c, ok := obj.(*sdn.ServiceVIPClaim)
	if !ok {
		return nil, nil, errors.New("given object is not a ServiceVIPClaim")
	}
	return labels.Set(c.Labels), SelectableFields(c), nil
}

// MatchServiceVIPClaim is the filter used by the generic etcd backend to watch events.
func MatchServiceVIPClaim(label labels.Selector, fieldSel fields.Selector) storage.SelectionPredicate {
	return storage.SelectionPredicate{
		Label:    label,
		Field:    fieldSel,
		GetAttrs: GetAttrs,
	}
}

// SelectableFields returns a field set that represents the object.
func SelectableFields(obj *sdn.ServiceVIPClaim) fields.Set {
	return generic.ObjectMetaFieldsSet(&obj.ObjectMeta, true)
}

type serviceVIPClaimStrategy struct {
	runtime.ObjectTyper
	names.NameGenerator
}

// NewStrategy creates and returns a serviceVIPClaimStrategy instance.
func NewStrategy(typer runtime.ObjectTyper) serviceVIPClaimStrategy {
	return serviceVIPClaimStrategy{typer, names.SimpleNameGenerator}
}

func (serviceVIPClaimStrategy) NamespaceScoped() bool {
	return true
}

// PrepareForCreate clears status, sets generation 1 and defaults the VPC namespace to the claim's.
func (serviceVIPClaimStrategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	c := obj.(*sdn.ServiceVIPClaim)
	c.Status = sdn.ServiceVIPClaimStatus{}
	c.Generation = 1
	if c.Spec.VPCRef.Namespace == "" {
		c.Spec.VPCRef.Namespace = c.Namespace
		if c.Spec.VPCRef.Namespace == "" {
			c.Spec.VPCRef.Namespace, _ = genericapirequest.NamespaceFrom(ctx)
		}
	}
}

func (serviceVIPClaimStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	newC := obj.(*sdn.ServiceVIPClaim)
	oldC := old.(*sdn.ServiceVIPClaim)
	newC.Status = oldC.Status
	if !apiequality.Semantic.DeepEqual(newC.Spec, oldC.Spec) {
		newC.Generation = oldC.Generation + 1
	}
}

func (serviceVIPClaimStrategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	return validateSpec(&obj.(*sdn.ServiceVIPClaim).Spec)
}

// validateSpec requires a VPC and a Service name that can name a Service.
func validateSpec(spec *sdn.ServiceVIPClaimSpec) field.ErrorList {
	var errs field.ErrorList
	p := field.NewPath("spec")
	if spec.VPCRef.Name == "" {
		errs = append(errs, field.Required(p.Child("vpcRef", "name"), "the VPC name is required"))
	}
	if spec.ServiceName == "" {
		errs = append(errs, field.Required(p.Child("serviceName"), "the Service name is required"))
	} else {
		for _, msg := range validation.IsDNS1035Label(spec.ServiceName) {
			errs = append(errs, field.Invalid(p.Child("serviceName"), spec.ServiceName, msg))
		}
	}
	return errs
}

// WarningsOnCreate returns warnings for the creation of the given object.
func (serviceVIPClaimStrategy) WarningsOnCreate(ctx context.Context, obj runtime.Object) []string {
	return nil
}

func (serviceVIPClaimStrategy) AllowCreateOnUpdate() bool {
	return false
}

func (serviceVIPClaimStrategy) AllowUnconditionalUpdate() bool {
	return false
}

func (serviceVIPClaimStrategy) Canonicalize(obj runtime.Object) {
}

// ValidateUpdate keeps the spec immutable: retargeting is a new claim.
func (serviceVIPClaimStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	newC := obj.(*sdn.ServiceVIPClaim)
	oldC := old.(*sdn.ServiceVIPClaim)
	if !apiequality.Semantic.DeepEqual(newC.Spec, oldC.Spec) {
		return field.ErrorList{field.Forbidden(field.NewPath("spec"), "immutable")}
	}
	return nil
}

// WarningsOnUpdate returns warnings for the given update.
func (serviceVIPClaimStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}

// serviceVIPClaimStatusStrategy updates status and preserves spec.
type serviceVIPClaimStatusStrategy struct {
	serviceVIPClaimStrategy
}

// NewStatusStrategy creates a strategy for the ServiceVIPClaim status subresource.
func NewStatusStrategy(strategy serviceVIPClaimStrategy) serviceVIPClaimStatusStrategy {
	return serviceVIPClaimStatusStrategy{strategy}
}

func (serviceVIPClaimStatusStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	newC := obj.(*sdn.ServiceVIPClaim)
	oldC := old.(*sdn.ServiceVIPClaim)
	newC.Spec = oldC.Spec
}

// ValidateUpdate accepts any status the controller writes.
func (serviceVIPClaimStatusStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	return nil
}

func (serviceVIPClaimStatusStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}
