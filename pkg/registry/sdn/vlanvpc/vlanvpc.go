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

// Package vlanvpc holds the registry check that keeps cozyplane's own
// north-south and overlay-only objects away from a VLAN-backed VPC
// (docs/vlan-vpc.md §4.4). Such a VPC's boundary is the external network's
// router: there is no cozyplane egress for a gateway, a NAT, a route or a
// floating address to attach to, and peering would put overlay sources on a
// segment that does not route them back.
package vlanvpc

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"

	"github.com/lllamnyp/cozyplane/api/sdn"
)

// Guard is a late-bound handle to VPC storage. The stores that consult it are
// built before (or alongside) the VPC store, so the getter is filled in after
// construction (see internal/setup/sdn). A nil Guard or getter checks nothing:
// that is the unit-test construction of the strategies.
type Guard struct {
	// GetVPC returns the VPC, or a NotFound error.
	GetVPC func(ctx context.Context, namespace, name string) (*sdn.VPC, error)
}

// StoreVPCGetter adapts the VPC registry store into Guard.GetVPC.
func StoreVPCGetter(store *genericregistry.Store) func(ctx context.Context, namespace, name string) (*sdn.VPC, error) {
	return func(ctx context.Context, namespace, name string) (*sdn.VPC, error) {
		obj, err := store.Get(genericapirequest.WithNamespace(ctx, namespace), name, &metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		vpc, ok := obj.(*sdn.VPC)
		if !ok {
			return nil, fmt.Errorf("unexpected object %T in the VPC store", obj)
		}
		return vpc, nil
	}
}

// Refuse returns a Forbidden error when namespace/name is a VLAN-backed VPC,
// naming what was refused. A VPC that does not exist (yet) is not refused:
// the referring objects may be created before their VPC, as everywhere else in
// the group. A VPC created VLAN-backed later is still safe, because the
// datapath's VLAN arm runs before every overlay north-south path and never
// consults their maps. A lookup failure fails closed.
func (g *Guard) Refuse(ctx context.Context, namespace, name string, path *field.Path, what string) *field.Error {
	if g == nil || g.GetVPC == nil || name == "" {
		return nil
	}
	vpc, err := g.GetVPC(ctx, namespace, name)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return field.InternalError(path, fmt.Errorf("look up VPC %s/%s: %w", namespace, name, err))
	}
	if vpc.Spec.ProviderNetworkRef == nil {
		return nil
	}
	return field.Forbidden(path, fmt.Sprintf(
		"VPC %s/%s is backed by ProviderNetwork %q: its boundary is the external network's router, "+
			"so a %s cannot attach to it (docs/vlan-vpc.md §4.4)",
		namespace, name, vpc.Spec.ProviderNetworkRef.Name, what))
}

// StaticGuard returns a Guard over a fixed set of VPCs, for tests of the
// strategies that consult it.
func StaticGuard(vpcs ...*sdn.VPC) *Guard {
	return &Guard{GetVPC: func(_ context.Context, namespace, name string) (*sdn.VPC, error) {
		for _, v := range vpcs {
			if v.Namespace == namespace && v.Name == name {
				return v, nil
			}
		}
		return nil, apierrors.NewNotFound(sdn.Resource("vpcs"), name)
	}}
}
