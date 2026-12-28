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
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

const (
	nodeUpstream = "192.0.2.1:53"
	clientA      = "10.244.1.5" // fabric IPs
	clientB      = "10.244.1.6"
	clientC      = "10.244.1.7"
	serverA      = "10.244.2.9"
)

// forwardingResolver has three VPCs with the same CIDR: vpc-a names servers of
// its own, vpc-b an outside one, vpc-c none. Each server answers with its own
// address, so an answer tells who was asked.
func forwardingResolver(t *testing.T, silent ...string) (*Resolver, *[]string) {
	t.Helper()
	vpcC := sdnv1alpha1.VPCRef{Namespace: "team-c", Name: "vpc-c"}
	vpc := func(ref sdnv1alpha1.VPCRef, servers ...string) *sdnv1alpha1.VPC {
		return &sdnv1alpha1.VPC{
			ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name},
			Spec:       sdnv1alpha1.VPCSpec{CIDRs: []string{"10.0.0.0/24"}, DNSServers: servers},
		}
	}
	port := func(ref sdnv1alpha1.VPCRef, ip string) *sdnv1alpha1.Port {
		return &sdnv1alpha1.Port{Spec: sdnv1alpha1.PortSpec{VPCRef: ref, IP: ip}}
	}
	st := &fakeState{
		ports: map[string]*sdnv1alpha1.Port{
			clientA: port(vpcA, "10.0.0.5"),
			clientB: port(vpcB, "10.0.0.5"),
			clientC: port(vpcC, "10.0.0.5"),
			serverA: port(vpcA, "10.0.0.53"),
		},
		vpcs: map[sdnv1alpha1.VPCRef]*sdnv1alpha1.VPC{
			vpcA: vpc(vpcA, "10.0.0.53", "10.0.0.54"),
			vpcB: vpc(vpcB, "198.51.100.53"),
			vpcC: vpc(vpcC),
		},
		fabric: map[string]string{
			"team-a/vpc-a/10.0.0.53": serverA,
			"team-a/vpc-a/10.0.0.54": "10.244.3.9",
		},
	}
	asked := &[]string{}
	r := &Resolver{Domain: "cluster.local", Upstreams: []string{nodeUpstream}, State: st}
	r.exchange = func(req *dns.Msg, proto, addr string, _ time.Duration) (*dns.Msg, error) {
		*asked = append(*asked, proto+" "+addr)
		if slices.Contains(silent, addr) {
			return nil, errors.New("i/o timeout")
		}
		host, _, _ := net.SplitHostPort(addr)
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = []dns.RR{addrRecord(req.Question[0].Name, dns.TypeA, net.ParseIP(host))}
		return m, nil
	}
	return r, asked
}

func TestForwardToVPCServers(t *testing.T) {
	const outside = "198.51.100.53:53"
	cases := []struct {
		name   string
		from   string
		silent []string
		asked  []string
		rcode  int
	}{
		{name: "in-VPC server through its fabric address", from: clientA, asked: []string{serverA + ":53"}},
		{name: "another VPC, another server", from: clientB, asked: []string{outside}},
		{name: "no servers: the node's", from: clientC, asked: []string{nodeUpstream}},
		{name: "the server itself: the node's, not a loop", from: serverA, asked: []string{nodeUpstream}},
		{name: "silent server: the next one", from: clientA, silent: []string{serverA + ":53"},
			asked: []string{serverA + ":53", "10.244.3.9:53"}},
		{name: "all silent: SERVFAIL, never the node's", from: clientB, silent: []string{outside},
			asked: []string{outside}, rcode: dns.RcodeServerFailure},
	}
	for _, c := range cases {
		for _, proto := range []string{"udp", "tcp"} {
			t.Run(c.name+"/"+proto, func(t *testing.T) {
				r, asked := forwardingResolver(t, c.silent...)
				req := new(dns.Msg)
				req.SetQuestion("app.corp.example.", dns.TypeA)
				w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP(c.from), Port: 40000}}
				if proto == "tcp" {
					w.remote = &net.TCPAddr{IP: net.ParseIP(c.from), Port: 40000}
				}
				r.ServeDNS(w, req)

				want := make([]string, len(c.asked))
				for i, a := range c.asked {
					want[i] = proto + " " + a
				}
				if !slices.Equal(*asked, want) {
					t.Fatalf("asked %v, want %v", *asked, want)
				}
				if w.msg == nil || w.msg.Rcode != c.rcode || w.msg.Id != req.Id {
					t.Fatalf("reply = %v, want rcode %d and id %d", w.msg, c.rcode, req.Id)
				}
			})
		}
	}
}

// A server address no pod holds is not dialled from the node, where it could be
// somebody else's; neither is the node's resolver.
func TestForwardServerWithoutPod(t *testing.T) {
	r, asked := forwardingResolver(t)
	r.State.(*fakeState).fabric = nil
	if m := query(t, r, clientA, "app.corp.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", m.Rcode)
	}
	r.State.(*fakeState).vpcs[vpcA].Spec.DNSServers = []string{"10.1.0.53", "127.0.0.1"}
	if m := query(t, r, clientA, "app.corp.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("private address outside the VPC: rcode = %d, want SERVFAIL", m.Rcode)
	}
	// With a public pod CIDR the fabric address of another VPC's pod is public.
	r.State.(*fakeState).ports["203.0.113.7"] = r.State.PortByFabricIP(clientB)
	r.State.(*fakeState).vpcs[vpcA].Spec.DNSServers = []string{"203.0.113.7"}
	if m := query(t, r, clientA, "app.corp.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("pod of another VPC: rcode = %d, want SERVFAIL", m.Rcode)
	}
	r.State.(*fakeState).vpcs = nil
	if m := query(t, r, clientA, "app.corp.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("unknown VPC: rcode = %d, want SERVFAIL", m.Rcode)
	}
	if len(*asked) != 0 {
		t.Fatalf("asked %v, want nobody", *asked)
	}
}

// Servers that send a query back to the cluster DNS address make a chain, which
// ends at the VPC's limit and leaves other VPCs alone.
func TestForwardLoopEnds(t *testing.T) {
	r, asked := forwardingResolver(t)
	answer := r.exchange
	depth := 0
	r.exchange = func(req *dns.Msg, proto, addr string, timeout time.Duration) (*dns.Msg, error) {
		if addr == nodeUpstream {
			return answer(req, proto, addr, timeout)
		}
		if timeout != vpcServersTimeout {
			t.Fatalf("timeout = %v, want %v", timeout, vpcServersTimeout)
		}
		if depth++; depth == maxInFlight {
			if m := query(t, r, clientC, "app.corp.example", dns.TypeA); m.Rcode != dns.RcodeSuccess {
				t.Fatalf("another VPC: rcode = %d, want an answer", m.Rcode)
			}
		}
		return query(t, r, clientB, "app.corp.example", dns.TypeA), nil
	}
	if m := query(t, r, clientB, "app.corp.example", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", m.Rcode)
	}
	if depth != maxInFlight || len(r.inFlight) != 0 || len(*asked) != 1 {
		t.Fatalf("depth %d, in flight %v, asked %v", depth, r.inFlight, *asked)
	}
}

func TestClusterNamesAreNotForwarded(t *testing.T) {
	r, asked := forwardingResolver(t)
	if m := query(t, r, clientA, "secret.team-b.svc.cluster.local", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", m.Rcode)
	}
	if len(*asked) != 0 {
		t.Fatalf("asked %v, want nobody", *asked)
	}
}

// The real exchange, over both transports.
func TestExchange(t *testing.T) {
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for proto, srv := range map[string]*dns.Server{
		"udp": {PacketConn: pc, Handler: h},
		"tcp": {Listener: l, Handler: h},
	} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
		addr := l.Addr().String()
		if proto == "udp" {
			addr = pc.LocalAddr().String()
		}
		req := new(dns.Msg)
		req.SetQuestion("app.corp.example.", dns.TypeA)
		if in, err := exchange(req, proto, addr, time.Second); err != nil || in.Id != req.Id {
			t.Fatalf("%s: reply %v, error %v", proto, in, err)
		}
	}
}
