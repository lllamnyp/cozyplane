// cozyplane-dns is CoreDNS with the cozyplane plugin: the per-node resolver for VPC pods (docs/vpc-dns.md).
//
// "cozyplane-dns probe SOCKET" is its readiness probe.
package main

import (
	"fmt"
	"os"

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
	dnsserver.Directives = cozyplane.Directives
	coremain.Run()
}
