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
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ServiceIPs returns a Service's ClusterIPs; empty when the Service is unknown.
type ServiceIPs func(namespace, name string) []net.IP

// DetectClusterDomain asks each kube-system/kube-dns address on dnsPort for the PTR of each default/kubernetes address.
func DetectClusterDomain(ctx context.Context, svcIPs ServiceIPs, dnsPort string) (string, error) {
	servers := svcIPs("kube-system", "kube-dns")
	if len(servers) == 0 {
		return "", errors.New("service kube-system/kube-dns has no ClusterIP")
	}
	targets := svcIPs("default", "kubernetes")
	if len(targets) == 0 {
		return "", errors.New("service default/kubernetes has no ClusterIP")
	}
	var errs []error
	for _, s := range servers {
		for _, ip := range targets {
			domain, err := ClusterDomain(ctx, net.JoinHostPort(s.String(), dnsPort), ip, "kubernetes", "default")
			if err == nil {
				return domain, nil
			}
			errs = append(errs, err)
		}
	}
	return "", errors.Join(errs...)
}

// ClusterDomain returns the zone following "<name>.<namespace>.svc." in server's PTR answer for a Service's ClusterIP.
func ClusterDomain(ctx context.Context, server string, clusterIP net.IP, name, namespace string) (string, error) {
	arpa, err := dns.ReverseAddr(clusterIP.String())
	if err != nil {
		return "", err
	}
	m := new(dns.Msg)
	m.SetQuestion(arpa, dns.TypePTR)
	c := &dns.Client{Timeout: 2 * time.Second}
	r, _, err := c.ExchangeContext(ctx, m, server)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.ExchangeContext(ctx, m, server)
	}
	if err != nil {
		return "", fmt.Errorf("PTR %s @%s: %w", arpa, server, err)
	}
	if r.Rcode != dns.RcodeSuccess {
		return "", fmt.Errorf("PTR %s @%s: %s", arpa, server, dns.RcodeToString[r.Rcode])
	}
	prefix := name + "." + namespace + ".svc."
	var got []string
	for _, rr := range r.Answer {
		ptr, ok := rr.(*dns.PTR)
		if !ok {
			continue
		}
		target := strings.ToLower(ptr.Ptr)
		if domain := strings.TrimSuffix(strings.TrimPrefix(target, prefix), "."); strings.HasPrefix(target, prefix) && domain != "" {
			return domain, nil
		}
		got = append(got, ptr.Ptr)
	}
	return "", fmt.Errorf("PTR %s @%s: no %s<domain> answer (got %v)", arpa, server, prefix, got)
}
