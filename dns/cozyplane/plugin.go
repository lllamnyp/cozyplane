// Package cozyplane is the CoreDNS plugin that gives each VPC its own view of DNS (docs/vpc-dns.md).
package cozyplane

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	_ "github.com/coredns/coredns/plugin/cache" // registers the directive newCache uses
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/responder"
)

// Directives is the plugin order of cozyplane-dns.
var Directives = []string{"bufsize", "errors", "cozyplane", "forward"}

const (
	name = "cozyplane"

	// maxInflight bounds the queries of one VPC waiting for an upstream.
	maxInflight = 256
	// cacheEntries bounds a VPC's positive answers, and separately its negative ones.
	cacheEntries = 1024
	// maxCached is the largest answer kept, in bytes of memory.
	maxCached = 4096
	// maxCaches bounds the VPCs that have a cache at one time.
	maxCaches = 32
	// idleAfter is how long an unused VPC keeps its cache; no entry lives longer.
	idleAfter = time.Hour
)

// Cozyplane answers cluster names for the querying pod's VPC and passes other names on through that VPC's cache.
type Cozyplane struct {
	Next     plugin.Handler
	resolver *responder.Resolver

	mu   sync.Mutex
	vpcs map[sdnv1alpha1.VPCRef]*tenant
}

// tenant is what one VPC does not share with the others.
type tenant struct {
	limiter  *limiter
	cache    plugin.Handler // in front of limiter; nil after eviction
	lastUsed time.Time
}

func (c *Cozyplane) Name() string { return name }

// ServeDNS implements plugin.Handler.
func (c *Cozyplane) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if len(r.Question) != 1 {
		return dns.RcodeRefused, nil
	}
	state := request.Request{W: w, Req: r}
	// The datapath gives a query its pod's fabric address as source; anyone else dialed the node directly.
	port := c.resolver.State.PortByFabricIP(state.IP())
	if port == nil {
		return dns.RcodeRefused, nil
	}
	if m := c.resolver.Answer(r, port); m != nil {
		state.SizeAndDo(m)
		return dns.RcodeSuccess, w.WriteMsg(state.Scrub(m))
	}
	h, err := c.tenant(port.Spec.VPCRef, time.Now())
	if err != nil {
		return dns.RcodeServerFailure, err
	}
	return h.ServeDNS(context.WithValue(ctx, clientKey{}, w), w, r)
}

// tenant returns the handler of names outside the cluster domain for vpc.
func (c *Cozyplane) tenant(vpc sdnv1alpha1.VPCRef, now time.Time) (plugin.Handler, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.vpcs[vpc]
	if t == nil {
		t = &tenant{limiter: &limiter{next: c.Next}}
		c.vpcs[vpc] = t
	}
	t.lastUsed = now
	if t.cache == nil {
		h, err := newCache(t.limiter)
		if err != nil {
			return nil, plugin.Error(name, err)
		}
		c.evict()
		t.cache = h
	}
	return t.cache, nil
}

// evict makes room for one more cache by dropping the least recently used one. The VPC's limiter stays, so its queries in flight still count.
func (c *Cozyplane) evict() {
	var oldest *tenant
	n := 0
	for _, t := range c.vpcs {
		if t.cache == nil {
			continue
		}
		n++
		if oldest == nil || t.lastUsed.Before(oldest.lastUsed) {
			oldest = t
		}
	}
	if n >= maxCaches {
		oldest.cache = nil
	}
}

// expire drops the caches of VPCs that have not queried for idleAfter.
func (c *Cozyplane) expire(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for vpc, t := range c.vpcs {
		if now.Sub(t.lastUsed) > idleAfter {
			delete(c.vpcs, vpc)
		}
	}
}

// newCache returns CoreDNS's cache plugin in front of next. Its size can be set only through its own directive.
func newCache(next plugin.Handler) (plugin.Handler, error) {
	setup, err := caddy.DirectiveAction("dns", "cache")
	if err != nil {
		return nil, err
	}
	c := caddy.NewTestController("dns", fmt.Sprintf("cache . {\n success %d\n denial %d\n}", cacheEntries, cacheEntries))
	if err := setup(c); err != nil {
		return nil, err
	}
	plugins := dnsserver.GetConfig(c).Plugin
	if len(plugins) != 1 {
		return nil, fmt.Errorf("the cache directive added %d plugins, want 1", len(plugins))
	}
	return plugins[0](next), nil
}

// clientKey is the context key of the client's writer, by which an answer can bypass the cache.
type clientKey struct{}

// limiter sits behind a VPC's cache: it bounds what the VPC sends upstream and what it stores.
type limiter struct {
	next     plugin.Handler
	inflight atomic.Int64
}

func (l *limiter) Name() string { return name }

func (l *limiter) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	defer l.inflight.Add(-1)
	if l.inflight.Add(1) > maxInflight {
		return dns.RcodeServerFailure, nil
	}
	if client, ok := ctx.Value(clientKey{}).(dns.ResponseWriter); ok {
		w = &smallOnly{ResponseWriter: w, client: client}
	}
	return plugin.NextOrFailure(name, l.next, ctx, w, r)
}

// smallOnly writes an answer larger than maxCached past the cache, straight to the client.
type smallOnly struct {
	dns.ResponseWriter
	client dns.ResponseWriter
}

func (w *smallOnly) WriteMsg(m *dns.Msg) error {
	if memSize(m) > maxCached {
		return w.client.WriteMsg(m)
	}
	return w.ResponseWriter.WriteMsg(m)
}
