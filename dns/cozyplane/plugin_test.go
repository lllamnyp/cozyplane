package cozyplane

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	_ "github.com/coredns/coredns/plugin/bufsize"
	_ "github.com/coredns/coredns/plugin/errors"
	_ "github.com/coredns/coredns/plugin/forward"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/responder"
)

const (
	podA    = "127.0.1.1" // fabric addresses, one pod per VPC
	podB    = "127.0.2.1"
	podA6   = "::1"
	unknown = "127.0.3.1"
)

// fakeState has VPCs a and b, and the Service team-a/web attached to a.
type fakeState struct{ responder.State }

func (fakeState) PortByFabricIP(ip string) *sdnv1alpha1.Port {
	vpc, ok := map[string]string{podA: "a", podA6: "a", podB: "b"}[ip]
	if !ok {
		return nil
	}
	p := &sdnv1alpha1.Port{}
	p.Spec.VPCRef = sdnv1alpha1.VPCRef{Namespace: "team-a", Name: vpc}
	return p
}

func (fakeState) Service(ns, name string) *corev1.Service {
	if ns != "team-a" || name != "web" {
		return nil
	}
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Annotations: map[string]string{sdnv1alpha1.AnnotationVPC: "a"}},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.9"},
	}
}

func (fakeState) Peers(sdnv1alpha1.VPCRef) []sdnv1alpha1.VPCRef { return nil }

func (fakeState) ServiceVIPFor(string, string, sdnv1alpha1.VPCRef) net.IP {
	return net.ParseIP("10.0.0.200")
}

func (fakeState) EndpointVIPFor(string, string, sdnv1alpha1.VPCRef) net.IP { return nil }

// upstream numbers its answers, holds slow* until release is closed, and answers big. with 3 kB and mid. with 1.6 kB.
type upstream struct {
	addr    string
	queries atomic.Int64
	held    atomic.Int64
	release chan struct{}
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{release: make(chan struct{})}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeNS { // forward's health check
			_ = w.WriteMsg(m)
			return
		}
		n := u.queries.Add(1)
		if strings.HasPrefix(q.Name, "slow") {
			u.held.Add(1)
			<-u.release
		}
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 300}
		if records := map[string]int{"big.example.": 15, "mid.example.": 8}[q.Name]; records > 0 {
			for i := range records {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr, Txt: []string{fmt.Sprint(i, strings.Repeat("x", 200))}})
			}
			size := dns.MinMsgSize
			if o := r.IsEdns0(); o != nil {
				size = int(o.UDPSize())
			}
			if w.RemoteAddr().Network() == "udp" {
				m.Truncate(size)
			}
		} else {
			m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, byte(n))}}
		}
		_ = w.WriteMsg(m)
	})
	u.addr = freeAddr(t)
	pc, err := net.ListenPacket("udp", u.addr)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", u.addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
		go func() { _ = s.ActivateAndServe() }()
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return u
}

// freeAddr returns a loopback address whose port is free for both TCP and UDP.
func freeAddr(t *testing.T) string {
	t.Helper()
	for range 100 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		_ = l.Close()
		if err == nil {
			_ = pc.Close()
			return l.Addr().String()
		}
	}
	t.Fatal("no free port")
	return ""
}

// serve starts CoreDNS on two ports, with extra directives added to the block.
func serve(t *testing.T, u *upstream, extra string) (addrs [2]string) {
	t.Helper()
	watch = func(context.Context, string) (responder.State, string, error) {
		return fakeState{}, "cluster.local", nil
	}
	dnsserver.Directives = append([]string{"cache"}, Directives...)
	dnsserver.Quiet = true
	for i := range addrs {
		addrs[i] = freeAddr(t)
	}
	_, p0, _ := net.SplitHostPort(addrs[0])
	_, p1, _ := net.SplitHostPort(addrs[1])
	in, err := caddy.Start(caddy.CaddyfileInput{ServerTypeName: "dns", Contents: fmt.Appendf(nil, `.:%s .:%s {
  errors
  bufsize 1232
  cozyplane {
    listen 127.0.0.1,::1
  }
  forward . %s
  %s
}`, p0, p1, u.addr, extra)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.ShutdownCallbacks(); _ = in.Stop() })
	return addrs
}

func ask(t *testing.T, src, server, network, qname string, qtype, edns uint16) *dns.Msg {
	t.Helper()
	d := &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(src)}}
	if network == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	if edns > 0 {
		m.SetEdns0(edns, false)
	}
	r, _, err := (&dns.Client{Net: network, Dialer: d, Timeout: 5 * time.Second}).Exchange(m, server)
	if err != nil {
		t.Fatalf("%s asks for %s: %v", src, qname, err)
	}
	return r
}

func addr(t *testing.T, m *dns.Msg) string {
	t.Helper()
	if len(m.Answer) != 1 {
		t.Fatalf("want one answer, got %v", m)
	}
	return m.Answer[0].(*dns.A).A.String()
}

func TestVPCsDoNotShareACache(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	a := addr(t, ask(t, podA, s[0], "udp", "example.com.", dns.TypeA, 0))
	if again := addr(t, ask(t, podA, s[1], "udp", "example.com.", dns.TypeA, 0)); again != a {
		t.Errorf("a's second query, on the other port: got %s, want %s from its cache", again, a)
	}
	b := addr(t, ask(t, podB, s[0], "udp", "example.com.", dns.TypeA, 0))
	if b == a || u.queries.Load() != 2 {
		t.Errorf("b got %s after a got %s, with %d upstream queries; want its own", b, a, u.queries.Load())
	}
}

// The stock cache in front of the plugin is shared: b sees a's answers, cluster names included.
func TestStockCacheIsShared(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "cache")
	ask(t, podA, s[0], "udp", "web.team-a.svc.cluster.local.", dns.TypeA, 0)
	if m := ask(t, podB, s[0], "udp", "web.team-a.svc.cluster.local.", dns.TypeA, 0); m.Rcode != dns.RcodeSuccess {
		t.Errorf("rcode %s: the stock cache now separates clients; the plugin could use it directly", dns.RcodeToString[m.Rcode])
	}
}

func TestClusterNames(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	const web = "web.team-a.svc.cluster.local."
	for _, network := range []string{"udp", "tcp"} {
		if got := addr(t, ask(t, podA, s[0], network, web, dns.TypeA, 0)); got != "10.0.0.200" {
			t.Errorf("%s: a got %s", network, got)
		}
		if m := ask(t, podB, s[0], network, web, dns.TypeA, 0); m.Rcode != dns.RcodeNameError {
			t.Errorf("%s: b got %s, want NXDOMAIN", network, dns.RcodeToString[m.Rcode])
		}
		if m := ask(t, unknown, s[0], network, "example.com.", dns.TypeA, 0); m.Rcode != dns.RcodeRefused {
			t.Errorf("%s: a stranger got %s, want REFUSED", network, dns.RcodeToString[m.Rcode])
		}
	}
	if n := u.queries.Load(); n != 0 {
		t.Errorf("%d queries reached the upstream, want none", n)
	}
}

func TestReplySize(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	for edns, limit := range map[uint16]int{0: 512, 4096: 1232} {
		if m := ask(t, podA, s[0], "udp", "big.example.", dns.TypeTXT, edns); !m.Truncated || m.Len() > limit {
			t.Errorf("EDNS %d: %d bytes, truncated %v; want at most %d, truncated", edns, m.Len(), m.Truncated, limit)
		}
	}
	if m := ask(t, podA, s[0], "tcp", "big.example.", dns.TypeTXT, 0); m.Truncated || len(m.Answer) != 15 {
		t.Errorf("tcp: %d answers, truncated %v; want 15", len(m.Answer), m.Truncated)
	}
}

func TestOneVPCCannotTakeAllUpstreamSlots(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	const n = maxInflight + 50
	codes := make(chan int, n)
	for i := range n {
		go func() {
			d := &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(podA)}}
			m := new(dns.Msg)
			m.SetQuestion(fmt.Sprintf("slow%d.example.", i), dns.TypeA)
			r, _, err := (&dns.Client{Dialer: d, Timeout: 5 * time.Second}).Exchange(m, s[0])
			if err != nil {
				codes <- -1
				return
			}
			codes <- r.Rcode
		}()
		// One at a time, so that no socket buffer overflows.
		for u.held.Load() < int64(min(i+1, maxInflight)) {
			time.Sleep(50 * time.Microsecond)
		}
	}
	for range n - maxInflight {
		if c := <-codes; c != dns.RcodeServerFailure {
			t.Fatalf("query over the limit: rcode %d, want SERVFAIL", c)
		}
	}
	addr(t, ask(t, podB, s[0], "udp", "example.com.", dns.TypeA, 0))
	if h := u.held.Load(); h > maxInflight {
		t.Errorf("%d queries held upstream, want at most %d", h, maxInflight)
	}
	close(u.release)
	for range maxInflight {
		if c := <-codes; c != dns.RcodeSuccess {
			t.Errorf("query within the limit: rcode %d", c)
		}
	}
	addr(t, ask(t, podA, s[0], "udp", "after.example.", dns.TypeA, 0))
}

func TestExpire(t *testing.T) {
	c := &Cozyplane{vpcs: map[sdnv1alpha1.VPCRef]*tenant{}}
	now := time.Now()
	for vpc, at := range map[string]time.Time{"idle": now, "busy": now.Add(idleAfter)} {
		if _, err := c.tenant(sdnv1alpha1.VPCRef{Name: vpc}, at); err != nil {
			t.Fatal(err)
		}
	}
	c.expire(now.Add(idleAfter + time.Minute))
	if len(c.vpcs) != 1 || c.vpcs[sdnv1alpha1.VPCRef{Name: "busy"}] == nil {
		t.Errorf("left %v, want only busy", c.vpcs)
	}
}

func TestIPv6(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	_, port, _ := net.SplitHostPort(s[0])
	if got := addr(t, ask(t, podA6, net.JoinHostPort("::1", port), "udp", "web.team-a.svc.cluster.local.", dns.TypeA, 0)); got != "10.0.0.200" {
		t.Errorf("got %s", got)
	}
}

func TestCachedAnswerIsTruncatedForUDP(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	if m := ask(t, podA, s[0], "tcp", "mid.example.", dns.TypeTXT, 0); len(m.Answer) != 8 {
		t.Fatalf("%d answers, want 8", len(m.Answer))
	}
	if m := ask(t, podA, s[0], "udp", "mid.example.", dns.TypeTXT, 4096); !m.Truncated || m.Len() > 1232 {
		t.Errorf("%d bytes, truncated %v; want at most 1232, truncated", m.Len(), m.Truncated)
	}
	if n := u.queries.Load(); n != 1 {
		t.Errorf("%d upstream queries, want 1", n)
	}
}

func TestNodeAddressesAreServed(t *testing.T) {
	old := nodeAddresses
	t.Cleanup(func() { nodeAddresses = old })
	nodeAddresses = func(node string) ([]string, error) { return []string{"192.0.2.1", node}, nil }
	c := caddy.NewTestController("dns", "cozyplane {\n node fd00::1\n}")
	if err := setup(c); err != nil {
		t.Fatal(err)
	}
	if got := dnsserver.GetConfig(c).ListenHosts; len(got) != 2 || got[0] != "192.0.2.1" || got[1] != "fd00::1" {
		t.Errorf("listens on %v", got)
	}
}

func TestLargeAnswersAreNotCached(t *testing.T) {
	u := newUpstream(t)
	s := serve(t, u, "")
	for want := int64(1); want <= 2; want++ {
		if m := ask(t, podA, s[0], "tcp", "big.example.", dns.TypeTXT, 0); len(m.Answer) != 15 {
			t.Fatalf("%d answers, want 15", len(m.Answer))
		}
		if n := u.queries.Load(); n != want {
			t.Errorf("%d upstream queries, want %d", n, want)
		}
	}
}

func TestCacheIsBounded(t *testing.T) {
	var upstream int
	h, err := newCache(plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		upstream++
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 1)}}
		return dns.RcodeSuccess, w.WriteMsg(m)
	}))
	if err != nil {
		t.Fatal(err)
	}
	const names = 4 * cacheEntries
	for range 2 {
		for i := range names {
			r := new(dns.Msg)
			r.SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA)
			if _, err := h.ServeDNS(context.Background(), &test.ResponseWriter{}, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if hits := 2*names - upstream; hits == 0 || hits > cacheEntries {
		t.Errorf("%d answers came from the cache, want 1 to %d", hits, cacheEntries)
	}
}

// A TXT record of empty strings takes 16 times as much memory as space on the wire.
func TestMemoryOfAFullCache(t *testing.T) {
	const documented = 10 << 20 // docs/vpc-dns.md §5
	for _, strs := range []int{1100, (maxCached - 300) / 16} {
		lim := &limiter{next: plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(r)
			hdr := dns.RR_Header{Name: r.Question[0].Name, Rrtype: r.Question[0].Qtype, Class: dns.ClassINET, Ttl: 300}
			if r.Question[0].Qtype == dns.TypeTXT {
				m.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: make([]string, strs)}}
			} else {
				// A negative answer whose SOA is followed by padding.
				hdr.Rrtype = dns.TypeSOA
				m.Rcode = dns.RcodeNameError
				m.Ns = []dns.RR{&dns.SOA{Hdr: hdr, Ns: "ns.", Mbox: "m.", Minttl: 300}}
				hdr.Rrtype = dns.TypeTXT
				m.Ns = append(m.Ns, &dns.TXT{Hdr: hdr, Txt: make([]string, max(0, strs-20))})
			}
			return dns.RcodeSuccess, w.WriteMsg(m)
		})}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		h, err := newCache(lim)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 8 * cacheEntries {
			for _, qtype := range []uint16{dns.TypeTXT, dns.TypeA} {
				r := new(dns.Msg)
				r.SetQuestion(fmt.Sprintf("n%d.example.", i), qtype)
				w := &test.ResponseWriter{}
				if _, err := h.ServeDNS(context.WithValue(t.Context(), clientKey{}, dns.ResponseWriter(w)), w, r); err != nil {
					t.Fatal(err)
				}
			}
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		t.Logf("answers of %d empty strings: %d kB", strs, used>>10)
		if used > documented {
			t.Errorf("answers of %d empty strings: the cache takes %d bytes, want at most %d", strs, used, documented)
		}
		runtime.KeepAlive(h)
	}
}

func TestCachesPerNodeAreBounded(t *testing.T) {
	c := &Cozyplane{vpcs: map[sdnv1alpha1.VPCRef]*tenant{}}
	now := time.Now()
	vpc := func(i int) sdnv1alpha1.VPCRef { return sdnv1alpha1.VPCRef{Name: fmt.Sprint(i)} }
	get := func(i int) plugin.Handler {
		now = now.Add(time.Millisecond)
		h, err := c.tenant(vpc(i), now)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	first := get(0)
	get(1)
	idle := c.vpcs[vpc(1)]
	limiter := idle.limiter
	for i := 2; i < 3*maxCaches; i++ {
		get(i)
		if get(0) != first {
			t.Fatal("the busiest VPC lost its cache")
		}
	}
	n := 0
	for _, t := range c.vpcs {
		if t.cache != nil {
			n++
		}
	}
	if n != maxCaches {
		t.Errorf("%d caches, want %d", n, maxCaches)
	}
	if idle.cache != nil || get(1) == nil || c.vpcs[vpc(1)].limiter != limiter {
		t.Error("an evicted VPC must get a new cache and keep its limiter")
	}
}

func TestReadiness(t *testing.T) {
	path := t.TempDir() + "/ready.sock"
	if Probe(path) == nil {
		t.Error("ready with nothing listening")
	}
	var absent atomic.Bool
	r := &readiness{noVPCs: func() (bool, error) { return absent.Load(), nil }}
	if err := r.listen(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if Probe(path) == nil {
		t.Error("ready before the cluster's state is known")
	}
	absent.Store(true)
	if err := Probe(path); err != nil {
		t.Errorf("without the tenant API there is nothing to wait for: %v", err)
	}
	absent.Store(false)
	r.serving.Store(true)
	if err := Probe(path); err != nil {
		t.Errorf("serving: %v", err)
	}
}

func TestParse(t *testing.T) {
	for in, ok := range map[string]bool{
		"cozyplane {\n listen 10.0.0.1,fd00::1\n domain cozy.local\n ready /run/s\n}": true,
		"cozyplane":                             false,
		"cozyplane {\n node n1\n listen ::1\n}": false,
		"cozyplane {\n listen eth0\n}":          false,
		"cozyplane {\n listen ::1\n nope x\n}":  false,
	} {
		cfg, err := parse(caddy.NewTestController("dns", in))
		if (err == nil) != ok {
			t.Errorf("%q: error %v", in, err)
		}
		if ok && (len(cfg.listen) != 2 || cfg.domain != "cozy.local" || cfg.ready != "/run/s") {
			t.Errorf("%q: got %+v", in, cfg)
		}
	}
}
