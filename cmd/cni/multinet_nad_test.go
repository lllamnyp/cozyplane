package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func nadTestClient(t *testing.T, code int, body string) rest.Interface {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return cs.Discovery().RESTClient()
}

func TestNADConfigFromReportsTheAPIRefusal(t *testing.T) {
	rc := nadTestClient(t, http.StatusForbidden, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"network-attachment-definitions.k8s.cni.cncf.io \"vpc-a\" is forbidden: User \"system:serviceaccount:cozy-cozyplane:cozyplane-agent\" cannot get resource","reason":"Forbidden","code":403}`)
	_, err := nadConfigFrom(context.Background(), rc, "tenant-a", "vpc-a")
	if err == nil || !strings.Contains(err.Error(), "is forbidden") {
		t.Fatalf("want the server's Forbidden message, got %v", err)
	}
}

func TestNADConfigFromNotFound(t *testing.T) {
	rc := nadTestClient(t, http.StatusNotFound, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"not found","reason":"NotFound","code":404}`)
	_, err := nadConfigFrom(context.Background(), rc, "tenant-a", "vpc-a")
	if err == nil || err.Error() != "NetworkAttachmentDefinition tenant-a/vpc-a not found" {
		t.Fatalf("got %v", err)
	}
}

func TestNADConfigFromReadsSpecConfig(t *testing.T) {
	rc := nadTestClient(t, http.StatusOK, `{"spec":{"config":"{\"type\":\"cozyplane\",\"vpc\":\"vpc-a\"}"}}`)
	got, err := nadConfigFrom(context.Background(), rc, "tenant-a", "vpc-a")
	if err != nil || got != `{"type":"cozyplane","vpc":"vpc-a"}` {
		t.Fatalf("got %q, %v", got, err)
	}
}
