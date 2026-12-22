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

package responder

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// clusterDNS is a cluster DNS server on 127.0.0.1 answering PTR queries from a mutable table.
type clusterDNS struct {
	port string

	mu  sync.Mutex
	ptr map[string]string // arpa name -> target
}

func newClusterDNS(t *testing.T) *clusterDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &clusterDNS{ptr: map[string]string{}}
	_, c.port, _ = net.SplitHostPort(pc.LocalAddr().String())
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(c.serve)}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return c
}

// set makes the server answer ip's PTR query with target.
func (c *clusterDNS) set(t *testing.T, ip, target string) {
	t.Helper()
	arpa, err := dns.ReverseAddr(ip)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ptr[arpa] = target
}

func (c *clusterDNS) serve(w dns.ResponseWriter, req *dns.Msg) {
	q := req.Question[0]
	c.mu.Lock()
	target, ok := c.ptr[q.Name]
	c.mu.Unlock()
	m := new(dns.Msg)
	m.SetReply(req)
	if !ok || q.Qtype != dns.TypePTR {
		m.Rcode = dns.RcodeNameError
	} else {
		m.Answer = append(m.Answer, &dns.PTR{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 5}, Ptr: target})
	}
	_ = w.WriteMsg(m)
}

// services serves ClusterIPs for the kube-dns and kubernetes Services.
func services(dnsIPs, apiIPs []string) ServiceIPs {
	parse := func(ss []string) []net.IP {
		var out []net.IP
		for _, s := range ss {
			out = append(out, net.ParseIP(s))
		}
		return out
	}
	return func(ns, name string) []net.IP {
		switch ns + "/" + name {
		case "kube-system/kube-dns":
			return parse(dnsIPs)
		case "default/kubernetes":
			return parse(apiIPs)
		}
		return nil
	}
}

// The domain comes from cluster DNS's PTR answer for the kubernetes Service, whatever the domain is.
func TestDetectClusterDomain(t *testing.T) {
	c := newClusterDNS(t)
	c.set(t, "10.96.0.1", "kubernetes.default.svc.cozy.local.")
	got, err := DetectClusterDomain(context.Background(), services([]string{"127.0.0.1"}, []string{"10.96.0.1"}), c.port)
	if err != nil || got != "cozy.local" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A v6-only kubernetes ClusterIP is looked up under ip6.arpa.
func TestDetectClusterDomainIPv6ClusterIP(t *testing.T) {
	c := newClusterDNS(t)
	c.set(t, "fd00:10:96::1", "kubernetes.default.svc.cluster.local.")
	got, err := DetectClusterDomain(context.Background(), services([]string{"127.0.0.1"}, []string{"fd00:10:96::1"}), c.port)
	if err != nil || got != "cluster.local" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// On dual-stack, an address that does not answer is skipped for the next one.
func TestDetectClusterDomainTriesEveryAddress(t *testing.T) {
	c := newClusterDNS(t)
	c.set(t, "fd00:10:96::1", "kubernetes.default.svc.cluster.local.")
	got, err := DetectClusterDomain(context.Background(),
		services([]string{"127.0.0.2", "127.0.0.1"}, []string{"10.96.0.1", "fd00:10:96::1"}), c.port)
	if err != nil || got != "cluster.local" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// No answer, a missing Service, or a PTR naming something else is an error, never a guessed domain.
func TestDetectClusterDomainFailures(t *testing.T) {
	c := newClusterDNS(t)
	for _, tc := range []struct {
		name     string
		ptr      string
		dns, api []string
		want     string
	}{
		{name: "no reverse zone", dns: []string{"127.0.0.1"}, api: []string{"10.96.0.1"}, want: "NXDOMAIN"},
		{name: "no kube-dns", api: []string{"10.96.0.1"}, want: "kube-system/kube-dns"},
		{name: "no kubernetes", dns: []string{"127.0.0.1"}, want: "default/kubernetes"},
		{name: "foreign PTR", ptr: "api.example.org.", dns: []string{"127.0.0.1"}, api: []string{"10.96.0.1"}, want: "api.example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.ptr != "" {
				c.set(t, "10.96.0.1", tc.ptr)
			}
			got, err := DetectClusterDomain(context.Background(), services(tc.dns, tc.api), c.port)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, %v; want an error mentioning %q", got, err, tc.want)
			}
		})
	}
}
