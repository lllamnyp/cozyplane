// cozyplane-dns is CoreDNS with the cozyplane plugin: the per-node resolver for VPC pods (docs/vpc-dns.md).
//
// "cozyplane-dns probe SOCKET" is its readiness probe.
package main

import (
	"fmt"
	"os"
	"runtime/debug"
	"strconv"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/coremain"

	_ "github.com/coredns/coredns/plugin/bufsize"
	_ "github.com/coredns/coredns/plugin/errors"
	_ "github.com/coredns/coredns/plugin/forward"

	"github.com/lllamnyp/cozyplane/dns/cozyplane"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "probe" {
		if err := cozyplane.Probe(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// Collect garbage harder near the container's limit instead of being killed at it.
	if limit, err := strconv.ParseInt(os.Getenv("MEMORY_LIMIT"), 10, 64); err == nil && limit > 0 {
		debug.SetMemoryLimit(limit / 10 * 9)
	}
	dnsserver.Directives = cozyplane.Directives
	coremain.Run()
}
