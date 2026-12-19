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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/lllamnyp/cozyplane/api/sdn"
	"github.com/lllamnyp/cozyplane/api/sdn/install"
)

func newStrategyForTest(t *testing.T) serviceVIPClaimStrategy {
	t.Helper()
	scheme := runtime.NewScheme()
	install.Install(scheme)
	return NewStrategy(scheme)
}

func claim(vpc, svc string) *sdn.ServiceVIPClaim {
	return &sdn.ServiceVIPClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "pg", Namespace: "team-a"},
		Spec:       sdn.ServiceVIPClaimSpec{VPCRef: sdn.VPCRef{Name: vpc}, ServiceName: svc},
	}
}

func TestPrepareForCreate(t *testing.T) {
	s := newStrategyForTest(t)
	c := claim("vpc", "pg-rw")
	c.Status.IP = "10.0.0.9"
	s.PrepareForCreate(context.Background(), c)
	if c.Status.IP != "" {
		t.Errorf("status not cleared: %+v", c.Status)
	}
	if c.Spec.VPCRef.Namespace != "team-a" {
		t.Errorf("vpcRef.namespace = %q, want the claim's namespace", c.Spec.VPCRef.Namespace)
	}
}

func TestValidate(t *testing.T) {
	s := newStrategyForTest(t)
	cases := []struct {
		name     string
		vpc, svc string
		errs     int
	}{
		{"valid", "vpc", "pg-rw", 0},
		{"no vpc", "", "pg-rw", 1},
		{"no service", "vpc", "", 1},
		{"service name not a label", "vpc", "Pg.rw", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if errs := s.Validate(context.Background(), claim(tc.vpc, tc.svc)); len(errs) != tc.errs {
				t.Errorf("errors = %v, want %d", errs, tc.errs)
			}
		})
	}
}

func TestValidateUpdateKeepsSpec(t *testing.T) {
	s := newStrategyForTest(t)
	old := claim("vpc", "pg-rw")
	if errs := s.ValidateUpdate(context.Background(), claim("vpc", "pg-rw"), old); len(errs) != 0 {
		t.Errorf("unchanged spec refused: %v", errs)
	}
	if errs := s.ValidateUpdate(context.Background(), claim("other", "pg-rw"), old); len(errs) != 1 {
		t.Errorf("retarget accepted: %v", errs)
	}
}

func TestStatusUpdateKeepsSpec(t *testing.T) {
	s := NewStatusStrategy(newStrategyForTest(t))
	old := claim("vpc", "pg-rw")
	upd := claim("other", "pg-rw")
	upd.Status.IP = "10.0.0.254"
	s.PrepareForUpdate(context.Background(), upd, old)
	if upd.Spec.VPCRef.Name != "vpc" || upd.Status.IP != "10.0.0.254" {
		t.Errorf("status update = %+v, want the old spec and the new status", upd)
	}
}
