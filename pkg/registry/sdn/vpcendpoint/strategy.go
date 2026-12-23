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

package vpcendpoint

import (
	"context"
	"errors"

	"github.com/lllamnyp/cozyplane/api/sdn"
	"github.com/lllamnyp/cozyplane/pkg/registry/sdn/authz"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"
)

// ConnectVerb is the virtual verb on an EndpointService, checked in the VPCEndpoint's namespace, that gates creating the endpoint.
const ConnectVerb = "connect"

// GetAttrs returns labels.Set, fields.Set, and error in case the given runtime.Object is not a VPCEndpoint.
func GetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	o, ok := obj.(*sdn.VPCEndpoint)
	if !ok {
		return nil, nil, errors.New("given object is not a VPCEndpoint")
	}
	return labels.Set(o.Labels), SelectableFields(o), nil
}

// MatchVPCEndpoint is the label and field filter of the VPCEndpoint store.
func MatchVPCEndpoint(label labels.Selector, fieldSel fields.Selector) storage.SelectionPredicate {
	return storage.SelectionPredicate{
		Label:    label,
		Field:    fieldSel,
		GetAttrs: GetAttrs,
	}
}

// SelectableFields returns the field set of a namespaced VPCEndpoint.
func SelectableFields(obj *sdn.VPCEndpoint) fields.Set {
	return generic.ObjectMetaFieldsSet(&obj.ObjectMeta, true)
}

type strategy struct {
	runtime.ObjectTyper
	names.NameGenerator
	authz authorizer.Authorizer
}

// NewStrategy creates the VPCEndpoint strategy; a nil auth skips the connect-verb check.
func NewStrategy(typer runtime.ObjectTyper, auth authorizer.Authorizer) strategy {
	return strategy{typer, names.SimpleNameGenerator, auth}
}

func (strategy) NamespaceScoped() bool { return true }

func (strategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	o := obj.(*sdn.VPCEndpoint)
	o.Status = sdn.VPCEndpointStatus{}
	o.Generation = 1
}

func (strategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	n, o := obj.(*sdn.VPCEndpoint), old.(*sdn.VPCEndpoint)
	n.Status = o.Status
	if !apiequality.Semantic.DeepEqual(n.Spec, o.Spec) {
		n.Generation = o.Generation + 1
	}
}

func (s strategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	ep := obj.(*sdn.VPCEndpoint)
	spec := ep.Spec
	p := field.NewPath("spec")
	var errs field.ErrorList
	if spec.VPCRef.Name == "" {
		errs = append(errs, field.Required(p.Child("vpcRef", "name"), "the VPC name is required"))
	}
	if spec.EndpointServiceName == "" {
		return append(errs, field.Required(p.Child("endpointServiceName"), "the EndpointService name is required"))
	}
	if err := authz.CheckResourceVerb(ctx, s.authz, ConnectVerb, "endpointservices", "EndpointService", ep.Namespace, spec.EndpointServiceName, p.Child("endpointServiceName")); err != nil {
		errs = append(errs, err)
	}
	return errs
}

func (strategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	n, o := obj.(*sdn.VPCEndpoint), old.(*sdn.VPCEndpoint)
	p := field.NewPath("spec")
	var errs field.ErrorList
	if n.Spec.VPCRef != o.Spec.VPCRef {
		errs = append(errs, field.Invalid(p.Child("vpcRef"), n.Spec.VPCRef, "is immutable"))
	}
	if n.Spec.EndpointServiceName != o.Spec.EndpointServiceName {
		errs = append(errs, field.Invalid(p.Child("endpointServiceName"), n.Spec.EndpointServiceName, "is immutable"))
	}
	return errs
}

func (strategy) WarningsOnCreate(ctx context.Context, obj runtime.Object) []string { return nil }
func (strategy) AllowCreateOnUpdate() bool                                         { return false }
func (strategy) AllowUnconditionalUpdate() bool                                    { return false }
func (strategy) Canonicalize(obj runtime.Object)                                   {}
func (strategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}

// statusStrategy updates status and preserves spec.
type statusStrategy struct {
	strategy
}

// NewStatusStrategy creates the strategy for the /status subresource.
func NewStatusStrategy(s strategy) statusStrategy {
	return statusStrategy{s}
}

func (statusStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	obj.(*sdn.VPCEndpoint).Spec = old.(*sdn.VPCEndpoint).Spec
}

func (statusStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	return nil
}

func (statusStrategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}
