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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/lllamnyp/cozyplane/api/sdn"
	"github.com/lllamnyp/cozyplane/api/sdn/install"
)

type recordingAuthorizer struct {
	allow bool
	calls int
	last  authorizer.Attributes
}

func (a *recordingAuthorizer) Authorize(_ context.Context, attrs authorizer.Attributes) (authorizer.Decision, string, error) {
	a.calls++
	a.last = attrs
	if a.allow {
		return authorizer.DecisionAllow, "", nil
	}
	return authorizer.DecisionDeny, "no connect verb", nil
}

func endpoint(ns, vpc, offer string) *sdn.VPCEndpoint {
	return &sdn.VPCEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: ns},
		Spec:       sdn.VPCEndpointSpec{VPCRef: sdn.LocalVPCRef{Name: vpc}, EndpointServiceName: offer},
	}
}

func TestCreateRequiresConnectVerbInTheEndpointNamespace(t *testing.T) {
	scheme := runtime.NewScheme()
	install.Install(scheme)
	ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "tenant-admin"})
	ep := endpoint("team-a", "vpc-a", "kube-apiserver")

	denied := &recordingAuthorizer{}
	if errs := NewStrategy(scheme, denied).Validate(ctx, ep); len(errs) == 0 {
		t.Fatal("create without the connect verb should be rejected")
	}
	a := denied.last
	if a.GetVerb() != ConnectVerb || a.GetResource() != "endpointservices" || a.GetNamespace() != "team-a" || a.GetName() != "kube-apiserver" {
		t.Errorf("checked verb=%s on %s %s/%s, want connect on endpointservices team-a/kube-apiserver",
			a.GetVerb(), a.GetResource(), a.GetNamespace(), a.GetName())
	}

	if errs := NewStrategy(scheme, &recordingAuthorizer{allow: true}).Validate(ctx, ep); len(errs) != 0 {
		t.Fatalf("create with the connect verb should pass, got %v", errs)
	}
}

func TestCreateRequiresBothReferences(t *testing.T) {
	scheme := runtime.NewScheme()
	install.Install(scheme)
	s := NewStrategy(scheme, nil)
	if errs := s.Validate(context.Background(), endpoint("team-a", "", "kube-apiserver")); len(errs) != 1 {
		t.Errorf("missing vpcRef.name: got %v", errs)
	}
	if errs := s.Validate(context.Background(), endpoint("team-a", "vpc-a", "")); len(errs) != 1 {
		t.Errorf("missing endpointServiceName: got %v", errs)
	}
}

func TestReferencesAreImmutable(t *testing.T) {
	scheme := runtime.NewScheme()
	install.Install(scheme)
	denied := &recordingAuthorizer{}
	s := NewStrategy(scheme, denied)
	old := endpoint("team-a", "vpc-a", "kube-apiserver")

	if errs := s.ValidateUpdate(context.Background(), endpoint("team-a", "vpc-b", "kube-apiserver"), old); len(errs) != 1 {
		t.Errorf("changing vpcRef: got %v", errs)
	}
	if errs := s.ValidateUpdate(context.Background(), endpoint("team-a", "vpc-a", "object-storage"), old); len(errs) != 1 {
		t.Errorf("changing endpointServiceName: got %v", errs)
	}
	labelled := old.DeepCopy()
	labelled.Labels = map[string]string{"a": "b"}
	if errs := s.ValidateUpdate(context.Background(), labelled, old); len(errs) != 0 || denied.calls != 0 {
		t.Errorf("a metadata update must pass without an authorization check, got %v after %d checks", errs, denied.calls)
	}
}
