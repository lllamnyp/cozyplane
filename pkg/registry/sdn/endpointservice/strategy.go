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

package endpointservice

import (
	"context"
	"errors"

	"github.com/lllamnyp/cozyplane/api/sdn"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"
)

// GetAttrs returns labels.Set, fields.Set, and error in case the given runtime.Object is not an EndpointService.
func GetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	o, ok := obj.(*sdn.EndpointService)
	if !ok {
		return nil, nil, errors.New("given object is not an EndpointService")
	}
	return labels.Set(o.Labels), SelectableFields(o), nil
}

// MatchEndpointService is the label and field filter of the EndpointService store.
func MatchEndpointService(label labels.Selector, fieldSel fields.Selector) storage.SelectionPredicate {
	return storage.SelectionPredicate{
		Label:    label,
		Field:    fieldSel,
		GetAttrs: GetAttrs,
	}
}

// SelectableFields returns the field set of a cluster-scoped EndpointService.
func SelectableFields(obj *sdn.EndpointService) fields.Set {
	return generic.ObjectMetaFieldsSet(&obj.ObjectMeta, false)
}

type strategy struct {
	runtime.ObjectTyper
	names.NameGenerator
}

// NewStrategy creates and returns the EndpointService strategy.
func NewStrategy(typer runtime.ObjectTyper) strategy {
	return strategy{typer, names.SimpleNameGenerator}
}

func (strategy) NamespaceScoped() bool { return false }

func (strategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	obj.(*sdn.EndpointService).Generation = 1
}

func (strategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	n, o := obj.(*sdn.EndpointService), old.(*sdn.EndpointService)
	if !apiequality.Semantic.DeepEqual(n.Spec, o.Spec) {
		n.Generation = o.Generation + 1
	}
}

func (strategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	var errs field.ErrorList
	ref := obj.(*sdn.EndpointService).Spec.ServiceRef
	p := field.NewPath("spec", "serviceRef")
	if ref.Namespace == "" {
		errs = append(errs, field.Required(p.Child("namespace"), "the Service namespace is required"))
	}
	if ref.Name == "" {
		errs = append(errs, field.Required(p.Child("name"), "the Service name is required"))
	}
	return errs
}

func (s strategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	n, o := obj.(*sdn.EndpointService), old.(*sdn.EndpointService)
	if n.Spec.ServiceRef != o.Spec.ServiceRef {
		return field.ErrorList{field.Invalid(field.NewPath("spec", "serviceRef"), n.Spec.ServiceRef, "is immutable")}
	}
	return nil
}

func (strategy) WarningsOnCreate(ctx context.Context, obj runtime.Object) []string { return nil }
func (strategy) AllowCreateOnUpdate() bool                                         { return false }
func (strategy) AllowUnconditionalUpdate() bool                                    { return false }
func (strategy) Canonicalize(obj runtime.Object)                                   {}
func (strategy) WarningsOnUpdate(ctx context.Context, obj, old runtime.Object) []string {
	return nil
}
