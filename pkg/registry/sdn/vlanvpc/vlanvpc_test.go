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

package vlanvpc

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/lllamnyp/cozyplane/api/sdn"
)

func TestRefuse(t *testing.T) {
	vlan := &sdn.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: "t", Name: "legacy"},
		Spec:       sdn.VPCSpec{ProviderNetworkRef: &sdn.ProviderNetworkRef{Name: "vlan139"}},
	}
	overlay := &sdn.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "t", Name: "app"}}
	g := StaticGuard(vlan, overlay)
	p := field.NewPath("spec", "vpcRef")
	ctx := context.Background()

	if err := g.Refuse(ctx, "t", "legacy", p, "VPCGateway"); err == nil || err.Type != field.ErrorTypeForbidden {
		t.Fatalf("VLAN VPC: want Forbidden, got %v", err)
	}
	if err := g.Refuse(ctx, "t", "app", p, "VPCGateway"); err != nil {
		t.Fatalf("overlay VPC refused: %v", err)
	}
	if err := g.Refuse(ctx, "t", "missing", p, "VPCGateway"); err != nil {
		t.Fatalf("missing VPC refused: %v", err)
	}
	if err := g.Refuse(ctx, "other", "legacy", p, "VPCGateway"); err != nil {
		t.Fatalf("same name in another namespace refused: %v", err)
	}

	var nilGuard *Guard
	if err := nilGuard.Refuse(ctx, "t", "legacy", p, "VPCGateway"); err != nil {
		t.Fatalf("nil guard checked something: %v", err)
	}

	broken := &Guard{GetVPC: func(context.Context, string, string) (*sdn.VPC, error) {
		return nil, errors.New("etcd down")
	}}
	if err := broken.Refuse(ctx, "t", "legacy", p, "VPCGateway"); err == nil || err.Type != field.ErrorTypeInternal {
		t.Fatalf("lookup failure must fail closed, got %v", err)
	}
}
